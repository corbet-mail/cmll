// SPDX-FileCopyrightText: 2027 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! [`cmll::Watch`] against a scripted server (what a real one does not do on demand) and against a
//! real one.

use crate::fake::{Fake, Reply, Request, methods, reply, session, status};
use crate::stalwart::{Server, tools};
use cmll::{AccountId, Client, Error, Pace, Set, States, Value};
use serde_json::{Map, json};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const NO_TIME: Duration = Duration::ZERO;
const LONG: Duration = Duration::from_secs(60);

fn fast() -> Pace {
    Pace {
        ping: Duration::from_secs(1),
        poll: Duration::from_millis(100),
        pause: Duration::from_millis(50),
        longest_pause: Duration::from_millis(400),
    }
}

fn state_event(account: &str, state: &str) -> String {
    format!(
        "event: state\ndata: {{\"@type\":\"StateChange\",\"changed\":{{\"{account}\":{{\"Email\":\"{state}\"}}}}}}\n\n"
    )
}

/// What a scripted server does with its nth try at the event stream (from 0).
type Script = Box<dyn FnMut(usize) -> Reply + std::marker::Send>;

/// A server with an event source; `now` is the state it answers a question with.
fn server(now: Arc<Mutex<String>>, mut script: Script) -> Fake {
    let mut tries = 0;
    Fake::new(move |request: &Request, base| {
        if request.path == "/.well-known/jmap" {
            let mut s = session(base, json!({}));
            s["eventSourceUrl"] = json!(format!(
                "{base}/events?types={{types}}&closeafter={{closeafter}}&ping={{ping}}"
            ));
            reply(s)
        } else if request.path.starts_with("/events") {
            tries += 1;
            script(tries - 1)
        } else {
            let state = now.lock().unwrap().clone();
            methods(request, |name, _| {
                (
                    name.to_owned(),
                    json!({"state": state, "list": [], "notFound": []}),
                )
            })
        }
    })
}

fn connections(fake: &Fake) -> usize {
    let requests = fake.requests();
    requests
        .iter()
        .filter(|r| r.path.starts_with("/events"))
        .count()
}

/// A watch in a thread of its own, so that one that never gives fails its test and does not hang it.
/// The thread ends after an error, or when the test no longer listens.
fn watching(client: Client, account: AccountId, pace: Pace) -> Receiver<cmll::Result<States>> {
    let (send, states) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut watch = client.watch(&[account], &["Email"], pace);
        loop {
            let got = watch.wait();
            let failed = got.is_err();
            if send.send(got).is_err() || failed {
                return;
            }
        }
    });
    states
}

fn answer(from: &Receiver<cmll::Result<States>>) -> cmll::Result<States> {
    from.recv_timeout(Duration::from_secs(20))
        .expect("the watch gives nothing")
}

fn account() -> AccountId {
    AccountId::new("a1")
}

fn only(from: &Receiver<cmll::Result<States>>) -> String {
    let states = answer(from).unwrap();
    assert_eq!(states.len(), 1, "{states:?}");
    states[&account()]["Email"].clone()
}

#[test]
fn the_first_wait_gives_all_and_later_ones_what_differs() {
    let now = Arc::new(Mutex::new("s1".to_owned()));
    let fake = server(
        now,
        Box::new(|_| Reply::Events {
            parts: vec![
                // Said again, another account, another type: none of it is news.
                (NO_TIME, state_event("a1", "s1")),
                (NO_TIME, state_event("a2", "x")),
                (
                    NO_TIME,
                    "event: state\ndata: {\"changed\":{\"a1\":{\"Mailbox\":\"x\"}}}\n\n".into(),
                ),
                (NO_TIME, "event: ping\ndata: {\"interval\": 1}\n\n".into()),
                (Duration::from_millis(100), state_event("a1", "s2")),
                (Duration::from_millis(100), state_event("a1", "s3")),
            ],
            hold: LONG,
        }),
    );
    let states = watching(fake.client(), account(), fast());
    assert_eq!(only(&states), "s1");
    assert_eq!(only(&states), "s2");
    assert_eq!(only(&states), "s3");
    assert_eq!(connections(&fake), 1);
    let asked = fake.requests();
    let open = asked
        .iter()
        .find(|r| r.path.starts_with("/events"))
        .unwrap();
    assert_eq!(open.path, "/events?types=Email&closeafter=no&ping=1");
    assert!(open.header("authorization").is_some());
}

#[test]
fn pings_keep_a_connection_and_silence_ends_it() {
    let now = Arc::new(Mutex::new("s1".to_owned()));
    let changed = now.clone();
    let fake = server(
        now,
        Box::new(move |n| {
            if n == 0 {
                // Pings for longer than the silence that is borne (2 s), then nothing. The change
                // that follows is in no event: only asking again finds it.
                let ping = (
                    Duration::from_millis(900),
                    "event: ping\ndata: {\"interval\": 1}\n\n".to_owned(),
                );
                *changed.lock().unwrap() = "s1".into();
                let later = changed.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(3000));
                    *later.lock().unwrap() = "s2".into();
                });
                Reply::Events {
                    parts: vec![ping; 4],
                    hold: LONG,
                }
            } else {
                Reply::Events {
                    parts: Vec::new(),
                    hold: LONG,
                }
            }
        }),
    );
    // The limit of the login is for a whole answer. It must not end the stream.
    let login = fake.login().timeout(Duration::from_secs(3));
    let states = watching(Client::connect(&login).unwrap(), account(), fast());
    only(&states);
    let started = Instant::now();
    assert_eq!(only(&states), "s2");
    // 3.6 s of pings, then 2 s of silence.
    assert!(
        started.elapsed() >= Duration::from_millis(5400),
        "{:?}",
        started.elapsed()
    );
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(connections(&fake), 2);
}

#[test]
fn pauses_grow_while_the_connection_is_lost_and_stay_below_the_longest() {
    let now = Arc::new(Mutex::new("s1".to_owned()));
    let times = Arc::new(Mutex::new(Vec::new()));
    let (seen, set) = (times.clone(), now.clone());
    let fake = server(
        now,
        Box::new(move |n| {
            seen.lock().unwrap().push(Instant::now());
            match n {
                // A stream that ends at once is no better than none.
                0..6 => Reply::Events {
                    parts: Vec::new(),
                    hold: NO_TIME,
                },
                6 => Reply::Drop,
                7 => status(503),
                _ => {
                    *set.lock().unwrap() = "s2".into();
                    Reply::Events {
                        parts: Vec::new(),
                        hold: LONG,
                    }
                }
            }
        }),
    );
    let states = watching(fake.client(), account(), fast());
    assert_eq!(only(&states), "s1");
    assert_eq!(only(&states), "s2");
    let times = times.lock().unwrap();
    assert_eq!(times.len(), 9);
    let gaps: Vec<u128> = times
        .windows(2)
        .map(|w| (w[1] - w[0]).as_millis())
        .collect();
    for (gap, least) in gaps.iter().zip([50, 100, 200, 400, 400, 400, 400, 400]) {
        assert!(*gap >= least, "{gaps:?}");
    }
    // Without the ceiling the eighth would be 6.4 s.
    assert!(gaps.iter().all(|g| *g < 2000), "{gaps:?}");
}

#[test]
fn what_is_shared_with_us_is_also_asked_for_while_listening() {
    // The account `a2` of this server is not our own; its state changes, and no event says so.
    for (poll, heard) in [(Duration::from_millis(100), true), (LONG, false)] {
        let shared = Arc::new(Mutex::new("t1".to_owned()));
        let state = shared.clone();
        let fake = Fake::new(move |request: &Request, base| {
            if request.path == "/.well-known/jmap" {
                let mut s = session(base, json!({}));
                s["eventSourceUrl"] = json!(format!("{base}/events"));
                reply(s)
            } else if request.path.starts_with("/events") {
                let ping = (
                    Duration::from_millis(100),
                    "event: ping\ndata: {}\n\n".to_owned(),
                );
                Reply::Events {
                    parts: vec![ping; 30],
                    hold: LONG,
                }
            } else {
                let theirs = request.json()["methodCalls"][0][1]["accountId"] == "a2";
                let state = match theirs {
                    true => state.lock().unwrap().clone(),
                    false => "s1".to_owned(),
                };
                methods(request, |name, _| {
                    (
                        name.to_owned(),
                        json!({"state": state, "list": [], "notFound": []}),
                    )
                })
            }
        });
        let client = fake.client();
        let (send, states) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let both = [AccountId::new("a1"), AccountId::new("a2")];
            let pace = Pace { poll, ..fast() };
            let mut watch = client.watch(&both, &["Email"], pace);
            while send.send(watch.wait()).is_ok() {}
        });
        assert_eq!(answer(&states).unwrap().len(), 2);
        *shared.lock().unwrap() = "t2".into();
        let next = states.recv_timeout(Duration::from_millis(1500));
        assert_eq!(next.is_ok(), heard, "{poll:?}");
        if let Ok(next) = next {
            let next = next.unwrap();
            assert_eq!(next.len(), 1, "{next:?}");
            assert_eq!(next[&AccountId::new("a2")]["Email"], "t2");
        }
        // Our own is asked for once, when the stream opens.
        let mine = fake
            .requests()
            .iter()
            .filter(|r| r.path == "/api/" && r.json()["methodCalls"][0][1]["accountId"] == "a1")
            .count();
        assert_eq!(mine, 1, "{poll:?}");
    }
}

#[test]
fn without_an_event_source_it_asks_now_and_then() {
    for (named, answer) in [(false, 404), (true, 404), (true, 502)] {
        let now = Arc::new(Mutex::new("s1".to_owned()));
        let state = now.clone();
        let fake = Fake::new(move |request: &Request, base| {
            if request.path == "/.well-known/jmap" {
                let mut s = session(base, json!({}));
                if named {
                    s["eventSourceUrl"] = json!(format!("{base}/events"));
                }
                reply(s)
            } else if request.path.starts_with("/events") {
                status(answer)
            } else {
                let state = state.lock().unwrap().clone();
                methods(request, |name, _| {
                    (
                        name.to_owned(),
                        json!({"state": state, "list": [], "notFound": []}),
                    )
                })
            }
        });
        let pace = Pace {
            poll: Duration::from_millis(200),
            ..fast()
        };
        let states = watching(fake.client(), account(), pace);
        assert_eq!(only(&states), "s1");
        std::thread::sleep(Duration::from_millis(900));
        *now.lock().unwrap() = "s2".into();
        assert_eq!(only(&states), "s2");
        // About one question in 200 ms, not one after the other.
        let questions = fake.requests().iter().filter(|r| r.path == "/api/").count();
        assert!(
            (3..=10).contains(&questions),
            "{named} {answer}: {questions}"
        );
    }
}

#[test]
fn a_refused_login_and_an_account_that_is_gone_are_not_waited_out() {
    let now = Arc::new(Mutex::new("s1".to_owned()));
    let fake = server(now, Box::new(|_| status(401)));
    let e = answer(&watching(fake.client(), account(), fast())).unwrap_err();
    assert!(matches!(e, Error::Unauthorized { status: 401 }), "{e}");
    assert_eq!(connections(&fake), 1);

    let gone = Fake::new(|request: &Request, base| {
        if request.path == "/.well-known/jmap" {
            reply(session(base, json!({})))
        } else {
            methods(request, |_, _| {
                ("error".into(), json!({"type": "accountNotFound"}))
            })
        }
    });
    let e = answer(&watching(gone.client(), account(), fast())).unwrap_err();
    assert!(matches!(e, Error::Method(_)), "{e}");
}

fn mail(inbox: &str, subject: &str) -> Value {
    json!({"mailboxIds": {inbox: true}, "subject": subject, "keywords": {}})
}

fn create(value: Value) -> Set {
    let mut create = Map::new();
    create.insert("k".into(), value);
    Set {
        create,
        ..Set::default()
    }
}

#[test]
fn a_real_server_pushes_and_is_found_again_after_a_restart() {
    let Some(t) = tools("a_real_server_pushes_and_is_found_again_after_a_restart") else {
        return;
    };
    let mut server = Server::start(&t, "");
    let client = server.client("one");
    let a = client.account(&Server::address("one")).unwrap();
    let inbox = cmll::mail::folders(&client, &a)
        .unwrap()
        .by_role("inbox")
        .unwrap()
        .id
        .clone();

    // Nothing is asked for again within this test (`poll`), and the ping is too long to matter:
    // what arrives, arrives by push.
    let pace = Pace {
        poll: LONG,
        pause: Duration::from_millis(200),
        longest_pause: Duration::from_secs(1),
        ..Pace::default()
    };
    let states = watching(server.client("one"), a.clone(), pace);
    let next = || answer(&states).unwrap()[&a]["Email"].clone();
    let now = || client.get(&a, "Email", &[], &[]).unwrap().state;
    assert_eq!(next(), now());

    let made = client
        .set(&a, "Email", create(mail(&inbox, "one")))
        .unwrap();
    let id = made.created_id("k").unwrap().to_owned();
    assert_eq!(next(), now());

    // A mark is a change too.
    let mut update = Map::new();
    update.insert(id, json!({"keywords/$notify": true}));
    client
        .set(
            &a,
            "Email",
            Set {
                update,
                ..Set::default()
            },
        )
        .unwrap();
    assert_eq!(next(), now());

    // The server goes away and comes back: the watch connects again and hears of the next change.
    server.restart(&t);
    client
        .set(&a, "Email", create(mail(&inbox, "two")))
        .unwrap();
    let wanted = now();
    let end = Instant::now() + Duration::from_secs(60);
    while next() != wanted {
        assert!(
            Instant::now() < end,
            "the change after the restart was not heard"
        );
    }
}
