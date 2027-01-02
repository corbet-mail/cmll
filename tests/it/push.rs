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

/// The accounts a request asks about, one per method call.
fn asked(request: &Request) -> Vec<String> {
    request.json()["methodCalls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c[1]["accountId"].as_str().unwrap().to_owned())
        .collect()
}

/// A server whose accounts `a2` and `a3` are not our own and change without an event; `limit` is
/// how many method calls it takes in one request.
fn sharing(theirs: Arc<Mutex<String>>, parts: Vec<(Duration, String)>, limit: usize) -> Fake {
    Fake::new(move |request: &Request, base| {
        if request.path == "/.well-known/jmap" {
            let mut s = session(base, json!({"maxCallsInRequest": limit}));
            s["accounts"]["a3"] = s["accounts"]["a2"].clone();
            s["eventSourceUrl"] = json!(format!("{base}/events"));
            reply(s)
        } else if request.path.starts_with("/events") {
            Reply::Events {
                parts: parts.clone(),
                hold: LONG,
            }
        } else {
            let theirs = theirs.lock().unwrap().clone();
            methods(request, |name, args| {
                let state = match args["accountId"] == "a1" {
                    true => "s1".to_owned(),
                    false => theirs.clone(),
                };
                (
                    name.to_owned(),
                    json!({"state": state, "list": [], "notFound": []}),
                )
            })
        }
    })
}

/// A watch on all three accounts of [`sharing`].
fn watching_all(fake: &Fake, types: &'static [&str], pace: Pace) -> Receiver<cmll::Result<States>> {
    let client = fake.client();
    let (send, states) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let all = ["a1", "a2", "a3"].map(AccountId::new);
        let mut watch = client.watch(&all, types, pace);
        while send.send(watch.wait()).is_ok() {}
    });
    states
}

fn questions(fake: &Fake) -> Vec<Vec<String>> {
    let requests = fake.requests();
    requests
        .iter()
        .filter(|r| r.path == "/api/")
        .map(asked)
        .collect()
}

#[test]
fn what_is_shared_with_us_is_also_asked_for_while_listening() {
    // No event says that the shared accounts changed, and no ping comes that would be a chance to
    // ask: the question has to go out on its own time. Not at all if that time is far off.
    for (poll, heard) in [(Duration::from_millis(200), true), (LONG, false)] {
        let theirs = Arc::new(Mutex::new("t1".to_owned()));
        let fake = sharing(theirs.clone(), Vec::new(), 16);
        let pace = Pace {
            ping: Duration::from_secs(30),
            poll,
            ..fast()
        };
        let states = watching_all(&fake, &["Email"], pace);
        assert_eq!(answer(&states).unwrap().len(), 3);
        *theirs.lock().unwrap() = "t2".into();
        let next = states.recv_timeout(Duration::from_millis(1500));
        assert_eq!(next.is_ok(), heard, "{poll:?}");
        if let Ok(next) = next {
            let next = next.unwrap();
            assert_eq!(next.len(), 2, "{next:?}");
            assert_eq!(next[&AccountId::new("a2")]["Email"], "t2");
            assert_eq!(next[&AccountId::new("a3")]["Email"], "t2");
        }
        // The stream stays open through it.
        assert_eq!(connections(&fake), 1, "{poll:?}");
        // First all in one request, then only those that are not pushed, in one request.
        let questions = questions(&fake);
        assert_eq!(questions[0], ["a1"], "{poll:?}");
        assert!(
            questions[1..].iter().all(|q| q == &["a2", "a3"]),
            "{questions:?}"
        );
        assert_eq!(questions.len() > 2, heard, "{questions:?}");
    }
}

#[test]
fn a_question_is_on_time_also_while_events_keep_coming() {
    let theirs = Arc::new(Mutex::new("t1".to_owned()));
    // An event every 30 ms: never quiet for as long as `poll`.
    let ping = (
        Duration::from_millis(30),
        "event: ping\ndata: {}\n\n".to_owned(),
    );
    let fake = sharing(theirs.clone(), vec![ping; 100], 16);
    let pace = Pace {
        poll: Duration::from_millis(300),
        ..fast()
    };
    let states = watching_all(&fake, &["Email"], pace);
    answer(&states).unwrap();
    *theirs.lock().unwrap() = "t2".into();
    let next = states.recv_timeout(Duration::from_millis(1500));
    assert_eq!(next.expect("heard").unwrap().len(), 2);
    // Not at every event.
    std::thread::sleep(Duration::from_millis(900));
    let count = questions(&fake).len();
    assert!((3..=8).contains(&count), "{count}");
}

/// A server with an event source and the accounts `a1` to `a3`; `answer` says what an account's
/// state is at the nth request (from 0), `Err` with the error type it refuses with. Its events are
/// `parts`, once; `hold` keeps each connection open that long after them.
fn scripted(
    parts: Vec<(Duration, String)>,
    hold: Duration,
    answer: impl Fn(usize, &str) -> Result<&'static str, &'static str>
    + std::marker::Send
    + Sync
    + 'static,
) -> Fake {
    let (mut requests, mut connections) = (0, 0);
    Fake::new(move |request: &Request, base| {
        if request.path == "/.well-known/jmap" {
            let mut s = session(base, json!({}));
            s["accounts"]["a3"] = s["accounts"]["a2"].clone();
            s["eventSourceUrl"] = json!(format!("{base}/events"));
            reply(s)
        } else if request.path.starts_with("/events") {
            connections += 1;
            Reply::Events {
                parts: if connections == 1 {
                    parts.clone()
                } else {
                    Vec::new()
                },
                hold,
            }
        } else {
            let n = requests;
            requests += 1;
            methods(request, |name, args| {
                match answer(n, args["accountId"].as_str().unwrap()) {
                    Ok(state) => (
                        name.to_owned(),
                        json!({"state": state, "list": [], "notFound": []}),
                    ),
                    Err(kind) => ("error".into(), json!({"type": kind})),
                }
            })
        }
    })
}

/// What the next wait gives, as account and state; nothing must take 20 s.
fn given(watch: &mut cmll::Watch<'_>) -> Vec<(String, String)> {
    let states = watch
        .wait_for(Duration::from_secs(20))
        .unwrap()
        .expect("the watch gives nothing");
    states
        .iter()
        .map(|(a, types)| (a.as_str().to_owned(), types["Email"].clone()))
        .collect()
}

fn pairs(all: &[(&str, &str)]) -> Vec<(String, String)> {
    all.iter()
        .map(|(a, s)| ((*a).to_owned(), (*s).to_owned()))
        .collect()
}

#[test]
fn an_account_that_refuses_ends_only_its_own_watching() {
    // `a2` refuses from the start (as a shared calendar does), `a3` from the second time it is
    // asked about. The first request asks about our own `a1`, the second about the shared ones.
    let fake = scripted(
        vec![(Duration::from_millis(300), state_event("a1", "s2"))],
        LONG,
        |n, account| match account {
            "a1" => Ok("s1"),
            "a2" => Err("accountNotSupportedByMethod"),
            _ if n <= 1 => Ok("u1"),
            _ => Err("accountNotFound"),
        },
    );
    let client = fake.client();
    let all = ["a1", "a2", "a3"].map(AccountId::new);
    let pace = Pace {
        poll: Duration::from_millis(100),
        ..fast()
    };
    let mut watch = client.watch(&all, &["Email"], pace);
    assert_eq!(given(&mut watch), pairs(&[("a1", "s1"), ("a3", "u1")]));
    assert_eq!(
        watch.left_out(),
        [(AccountId::new("a2"), "accountNotSupportedByMethod".into())]
    );
    assert_eq!(given(&mut watch), pairs(&[("a1", "s2")]));
    assert_eq!(watch.left_out().len(), 2);
    assert_eq!(watch.left_out()[1].0, AccountId::new("a3"));
    // Neither is asked about again.
    let asked_after = fake.requests().len();
    assert!(
        watch
            .wait_for(Duration::from_millis(500))
            .unwrap()
            .is_none()
    );
    assert_eq!(fake.requests().len(), asked_after);
}

#[test]
fn a_change_seen_before_a_failure_is_still_given() {
    // Both accounts are shared with us, so a question that fails ends the round. After the
    // connection was lost, it finds `a2` changed and `a3` out of order, and from then on nothing
    // is answered any more.
    let fake = scripted(Vec::new(), NO_TIME, |n, account| match (account, n) {
        ("a2", 0) => Ok("s1"),
        ("a2", 1) => Ok("s2"),
        (_, 0) => Ok("t1"),
        _ => Err("serverUnavailable"),
    });
    let client = fake.client();
    let both = ["a2", "a3"].map(AccountId::new);
    let pace = Pace {
        poll: LONG,
        ..fast()
    };
    let mut watch = client.watch(&both, &["Email"], pace);
    assert_eq!(given(&mut watch), pairs(&[("a2", "s1"), ("a3", "t1")]));
    assert_eq!(given(&mut watch), pairs(&[("a2", "s2")]));
    // Out of order is not a refusal.
    assert!(watch.left_out().is_empty());

    // A pushed change, and the question that is due right after it fails.
    let fake = scripted(
        vec![(Duration::from_millis(100), state_event("a2", "s2"))],
        LONG,
        |n, account| match (account, n) {
            ("a2", 0) => Ok("s1"),
            (_, 0) => Ok("t1"),
            _ => Err("serverUnavailable"),
        },
    );
    let client = fake.client();
    let pace = Pace {
        poll: Duration::from_millis(600),
        ..fast()
    };
    let mut watch = client.watch(&both, &["Email"], pace);
    assert_eq!(given(&mut watch), pairs(&[("a2", "s1"), ("a3", "t1")]));
    let mut seen = Vec::new();
    let end = Instant::now() + Duration::from_secs(3);
    while Instant::now() < end {
        if let Some(states) = watch.wait_for(Duration::from_millis(500)).unwrap() {
            seen.extend(states.keys().map(|a| a.as_str().to_owned()));
            if states.contains_key(&AccountId::new("a2")) {
                break;
            }
        }
    }
    assert_eq!(seen, ["a2"]);
    // With no account of our own there is nothing to keep the stream for: the failed question
    // counts like any other failure, and the connection is made anew after a pause.
    assert!(
        watch
            .wait_for(Duration::from_millis(1500))
            .unwrap()
            .is_none()
    );
    assert!(connections(&fake) > 1);
}

#[test]
fn a_shared_account_that_is_out_of_order_does_not_end_the_listening_for_our_own() {
    // `a2` never answers properly; `a1`, our own, is pushed twice, long after that showed.
    let fake = scripted(
        vec![
            (Duration::from_millis(300), state_event("a1", "s2")),
            (Duration::from_millis(300), state_event("a1", "s3")),
        ],
        LONG,
        |_, account| match account {
            "a1" => Ok("s1"),
            _ => Err("serverUnavailable"),
        },
    );
    let client = fake.client();
    let both = ["a1", "a2"].map(AccountId::new);
    let pace = Pace {
        poll: Duration::from_millis(100),
        ..fast()
    };
    let mut watch = client.watch(&both, &["Email"], pace);
    assert_eq!(given(&mut watch), pairs(&[("a1", "s1")]));
    assert_eq!(given(&mut watch), pairs(&[("a1", "s2")]));
    assert_eq!(given(&mut watch), pairs(&[("a1", "s3")]));
    // One stream through all of it, the shared account asked again and again, and still watched.
    assert_eq!(connections(&fake), 1);
    // Again, but at its time, not at once.
    let asked = questions(&fake).len();
    assert!((4..20).contains(&asked), "{asked}");
    assert!(watch.left_out().is_empty());
}

#[test]
fn an_account_of_our_own_is_never_left_out() {
    let fake = scripted(Vec::new(), LONG, |_, account| match account {
        "a1" => Err("forbidden"),
        _ => Ok("t1"),
    });
    let client = fake.client();
    let both = ["a1", "a2"].map(AccountId::new);
    let mut watch = client.watch(&both, &["Email"], fast());
    let e = watch.wait_for(Duration::from_secs(20)).unwrap_err();
    assert!(matches!(e, Error::Method(_)), "{e}");
    assert!(watch.left_out().is_empty());
}

#[test]
fn a_wait_with_a_limit_ends_and_the_watch_goes_on() {
    let now = Arc::new(Mutex::new("s1".to_owned()));
    let fake = server(
        now,
        Box::new(|_| Reply::Events {
            parts: vec![(Duration::from_millis(900), state_event("a1", "s2"))],
            hold: LONG,
        }),
    );
    let client = fake.client();
    let mut watch = client.watch(&[account()], &["Email"], fast());
    assert_eq!(given(&mut watch), pairs(&[("a1", "s1")]));
    let started = Instant::now();
    assert!(
        watch
            .wait_for(Duration::from_millis(200))
            .unwrap()
            .is_none()
    );
    let waited = started.elapsed();
    assert!((200..800).contains(&waited.as_millis()), "{waited:?}");
    assert_eq!(given(&mut watch), pairs(&[("a1", "s2")]));
    assert_eq!(connections(&fake), 1);
}

#[test]
fn a_request_holds_no_more_calls_than_the_server_takes() {
    let fake = sharing(Arc::new(Mutex::new("t1".to_owned())), Vec::new(), 3);
    let pace = Pace {
        poll: LONG,
        ..fast()
    };
    let states = watching_all(&fake, &["Email", "Mailbox"], pace);
    let first = answer(&states).unwrap();
    assert!(first.values().all(|types| types.len() == 2), "{first:?}");
    assert_eq!(
        questions(&fake),
        [vec!["a1", "a1"], vec!["a2", "a2", "a3"], vec!["a3"]]
    );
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

#[test]
fn a_real_server_is_asked_for_what_is_shared() {
    let Some(t) = tools("a_real_server_is_asked_for_what_is_shared") else {
        return;
    };
    let server = Server::start(&t, "");
    let (owner, reader) = (server.client("two"), server.client("one"));
    let theirs = owner.account(&Server::address("two")).unwrap();
    let mine = reader.account(&Server::address("one")).unwrap();
    let inbox = cmll::mail::folders(&owner, &theirs)
        .unwrap()
        .by_role("inbox")
        .unwrap()
        .id
        .clone();
    let mut update = Map::new();
    let rights = json!({"mayReadItems": true});
    update.insert(inbox.clone(), json!({"shareWith": {mine.as_str(): rights}}));
    let shared = Set {
        update,
        ..Set::default()
    };
    owner.set(&theirs, "Mailbox", shared).unwrap();

    let both = [mine, theirs.clone()];
    let watcher = server.client("one");
    let pace = Pace {
        poll: Duration::from_millis(500),
        ..Pace::default()
    };
    let (send, states) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut watch = watcher.watch(&both, &["Email"], pace);
        while send.send(watch.wait()).is_ok() {}
    });
    assert_eq!(answer(&states).unwrap().len(), 2);
    owner
        .set(&theirs, "Email", create(mail(&inbox, "for both")))
        .unwrap();
    let now = owner.get(&theirs, "Email", &[], &[]).unwrap().state;
    assert_eq!(answer(&states).unwrap()[&theirs]["Email"], now);
}
