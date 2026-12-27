// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Splitting, paging and the judging of answers, against a scripted server.

use crate::fake::{Fake, Request, methods, reply};
use cmll::{AccountId, Call, Error, Set, capability};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

fn account() -> AccountId {
    AccountId::new("a1")
}

fn args(request: &Request) -> Value {
    request.json()["methodCalls"][0][1].clone()
}

fn ids(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("id{i}")).collect()
}

/// Answers gets (the id `gone` is not found) and sets (every object succeeds), with a state that moves.
fn store(limits: Value) -> Fake {
    let state = AtomicUsize::new(0);
    Fake::with_session(limits, move |r| {
        methods(r, |method, a| {
            let before = format!("s{}", state.load(Ordering::SeqCst));
            if method.ends_with("/get") {
                let wanted = a["ids"].as_array().unwrap();
                let (gone, there): (Vec<_>, Vec<_>) =
                    wanted.iter().partition(|id| id.as_str() == Some("gone"));
                let list: Vec<Value> = there.iter().map(|id| json!({ "id": id })).collect();
                return (
                    method.into(),
                    json!({"state": before, "list": list, "notFound": gone}),
                );
            }
            if a["ifInState"].as_str().is_some_and(|s| s != before) {
                return ("error".into(), json!({"type": "stateMismatch"}));
            }
            let after = format!("s{}", state.fetch_add(1, Ordering::SeqCst) + 1);
            let keys = |k: &str| -> serde_json::Map<String, Value> {
                a[k].as_object()
                    .map(|m| {
                        m.keys()
                            .map(|k| (k.clone(), json!({"id": format!("new-{k}")})))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            (
                method.into(),
                json!({"oldState": before, "newState": after, "created": keys("create"),
                       "updated": keys("update"), "destroyed": a["destroy"]}),
            )
        })
    })
}

#[test]
fn a_long_get_is_split_by_count_and_size() {
    let fake = store(json!({"maxObjectsInGet": 3}));
    let mut wanted = ids(7);
    wanted.push("gone".into());
    let got = fake
        .client()
        .get(&account(), "Email", &wanted, &["id"])
        .unwrap();
    assert_eq!((got.list.len(), got.not_found.len()), (7, 1));
    assert_eq!(got.state, "s0");
    let sizes: Vec<usize> = fake
        .api_requests()
        .iter()
        .map(|r| args(r)["ids"].as_array().unwrap().len())
        .collect();
    assert_eq!(sizes, [3, 3, 2]);
    assert_eq!(args(&fake.api_requests()[0])["properties"], json!(["id"]));

    let fake = store(json!({"maxSizeRequest": 2000}));
    fake.client()
        .get(&account(), "Email", &ids(300), &[])
        .unwrap();
    assert!(fake.api_requests().len() > 1);
    assert!(fake.api_requests().iter().all(|r| r.body.len() <= 2000));
    assert!(args(&fake.api_requests()[0]).get("properties").is_none());

    let fake = store(json!({}));
    assert!(
        fake.client()
            .get(&account(), "Email", &[], &[])
            .unwrap()
            .list
            .is_empty()
    );
    assert_eq!(args(&fake.api_requests()[0])["ids"], json!([]));
}

#[test]
fn a_long_change_is_split_and_holds_the_state() {
    let fake = store(json!({"maxObjectsInSet": 2}));
    let change = Set {
        create: [("c1".to_owned(), json!({})), ("c2".into(), json!({}))]
            .into_iter()
            .collect(),
        update: [("u1".to_owned(), json!({})), ("u2".into(), json!({}))]
            .into_iter()
            .collect(),
        destroy: vec!["d1".into()],
        if_in_state: Some("s0".into()),
        ..Set::default()
    };
    let answer = fake.client().set(&account(), "Email", change).unwrap();
    assert_eq!(
        (
            answer.created.len(),
            answer.updated.len(),
            answer.destroyed.len()
        ),
        (2, 2, 1)
    );
    assert_eq!(
        (answer.old_state.as_deref(), answer.new_state.as_str()),
        (Some("s0"), "s3")
    );
    assert_eq!(answer.created_id("c2"), Some("new-c2"));
    assert!(answer.complete());
    let states: Vec<Value> = fake
        .api_requests()
        .iter()
        .map(|r| args(r)["ifInState"].clone())
        .collect();
    assert_eq!(states, ["s0", "s1", "s2"].map(|s| json!(s)));
}

#[test]
fn a_part_that_fails_is_reported() {
    let count = AtomicUsize::new(0);
    let fake = Fake::with_session(json!({"maxObjectsInSet": 1}), move |r| {
        let n = count.fetch_add(1, Ordering::SeqCst);
        methods(r, |method, a| match n {
            0 => (
                method.into(),
                json!({"newState": "s1", "destroyed": a["destroy"]}),
            ),
            _ => ("error".into(), json!({"type": "stateMismatch"})),
        })
    });
    let change = Set {
        destroy: vec!["a".into(), "b".into()],
        if_in_state: Some("s0".into()),
        ..Set::default()
    };
    let e = fake.client().set(&account(), "Email", change).unwrap_err();
    let Error::Partial { done, cause } = e else {
        panic!("{e}")
    };
    assert_eq!(done.destroyed, ["a"]);
    assert!(matches!(*cause, Error::StateMismatch { .. }));
}

#[test]
fn creation_ids_are_not_split() {
    let fake = store(json!({"maxObjectsInSet": 1}));
    let change = Set {
        create: [
            ("top".to_owned(), json!({"name": "a"})),
            ("sub".into(), json!({"name": "b", "parentId": "#top"})),
        ]
        .into_iter()
        .collect(),
        ..Set::default()
    };
    let e = fake
        .client()
        .set(&account(), "Mailbox", change)
        .unwrap_err();
    assert!(matches!(e, Error::Limit(_)), "{e}");
    assert!(fake.api_requests().is_empty());
}

#[test]
fn a_request_over_the_call_limit_is_not_sent() {
    let fake = store(json!({"maxCallsInRequest": 1, "maxSizeRequest": 200}));
    let client = fake.client();
    let call = |id: &str| Call::new("Email/get", json!({"ids": []}), id);
    let e = client
        .call(&[capability::CORE], &[call("a"), call("b")])
        .unwrap_err();
    assert!(matches!(e, Error::Limit(_)));
    let big = Call::new("Email/get", json!({"ids": ["x".repeat(300)]}), "a");
    assert!(matches!(
        client.call(&[capability::CORE], &[big]),
        Err(Error::Limit(_))
    ));
    assert!(fake.api_requests().is_empty());
}

#[test]
fn stored_objects_are_named_with_their_capability() {
    let fake = store(json!({}));
    let client = fake.client();
    for (object, capability) in [
        ("Email", capability::MAIL),
        ("x:Account", capability::STALWART),
        ("ContactCard", capability::CONTACTS),
    ] {
        client.get(&account(), object, &[], &[]).unwrap();
        let using = fake.api_requests().last().unwrap().json()["using"].clone();
        assert_eq!(using, json!([capability::CORE, capability]));
    }
}

#[test]
fn answers_that_lack_something_are_errors() {
    let bad: [(&str, Value); 6] = [
        ("Email/get", json!({"state": "s"})),
        ("Email/get", json!({"state": "s", "list": []})),
        ("Email/get", json!({"list": [{"id": "x"}]})),
        ("Email/query", json!({})),
        (
            "Email/changes",
            json!({"newState": "n", "created": [], "updated": []}),
        ),
        ("Email/set", json!({"newState": "n"})),
    ];
    for (method, answer) in bad {
        let fake = Fake::with_session(json!({}), move |r| {
            methods(r, |m, _| (m.into(), answer.clone()))
        });
        let client = fake.client();
        let a = account();
        let one = ["x".to_owned()];
        let e = match method {
            "Email/get" => client.get(&a, "Email", &one, &[]).unwrap_err(),
            "Email/query" => client
                .ids(&a, "Email", Value::Null, Value::Null)
                .unwrap_err(),
            "Email/changes" => client.changes(&a, "Email", "s").unwrap_err(),
            _ => {
                let change = Set {
                    destroy: one.to_vec(),
                    ..Set::default()
                };
                client.set(&a, "Email", change).unwrap_err()
            }
        };
        assert!(matches!(e, Error::Protocol(_)), "{method}: {e}");
    }
    // A call without an answer, and an answer that is no JSON.
    let fake = Fake::with_session(json!({}), |_| reply(json!({"methodResponses": []})));
    let e = fake
        .client()
        .ids(&account(), "Email", Value::Null, Value::Null)
        .unwrap_err();
    assert!(matches!(e, Error::Protocol(_)), "{e}");
    let fake = Fake::with_session(json!({}), |_| crate::fake::body("<html>"));
    let e = fake
        .client()
        .get(&account(), "Email", &[], &[])
        .unwrap_err();
    assert!(matches!(e, Error::Protocol(_)), "{e}");
}

#[test]
fn method_errors_are_typed() {
    let fake = Fake::with_session(json!({}), |r| {
        methods(r, |m, _| match m {
            "Email/set" => ("error".into(), json!({"type": "stateMismatch"})),
            _ => ("error".into(), json!({"type": "cannotCalculateChanges"})),
        })
    });
    let client = fake.client();
    let e = client.set(&account(), "Email", Set::default()).unwrap_err();
    assert!(matches!(e, Error::StateMismatch { .. }), "{e}");
    let e = client.changes(&account(), "Email", "old").unwrap_err();
    assert!(
        matches!(&e, Error::Method(m) if m.kind == "cannotCalculateChanges"),
        "{e}"
    );
}

#[test]
fn refused_objects_keep_their_reason() {
    let fake = Fake::with_session(json!({}), |r| {
        methods(r, |m, _| {
            (
                m.into(),
                json!({"newState": "n", "notCreated": {"c": {"type": "invalidProperties",
                    "properties": ["name"], "description": "someone@example.org"}}}),
            )
        })
    });
    let change = Set {
        create: [("c".to_owned(), json!({}))].into_iter().collect(),
        ..Set::default()
    };
    let answer = fake.client().set(&account(), "Mailbox", change).unwrap();
    assert!(!answer.complete());
    assert_eq!(answer.not_created["c"].kind, "invalidProperties");
    assert_eq!(answer.not_created["c"].properties, ["name"]);
    assert!(!format!("{answer:?}").contains("example.org"));
}

#[test]
fn changes_are_followed_to_the_end_and_merged() {
    let fake = Fake::with_session(json!({}), |r| {
        methods(r, |m, a| {
            let page = match a["sinceState"].as_str().unwrap() {
                "0" => json!({"newState": "1", "hasMoreChanges": true,
                    "created": ["short", "new"], "updated": ["old"], "destroyed": []}),
                _ => json!({"newState": "2", "hasMoreChanges": false,
                    "created": [], "updated": ["new", "kept"], "destroyed": ["short", "old"]}),
            };
            (m.into(), page)
        })
    });
    let c = fake.client().changes(&account(), "Email", "0").unwrap();
    assert_eq!((c.old_state.as_str(), c.new_state.as_str()), ("0", "2"));
    assert_eq!(c.created, ["new"]);
    assert_eq!(c.updated, ["kept"]);
    assert_eq!(c.destroyed, ["old"]);
}

/// A query over a list that the test changes while it is read.
fn moving(list: Arc<Mutex<Vec<String>>>) -> Fake {
    Fake::with_session(json!({}), move |r| {
        methods(r, |m, a| {
            let list = list.lock().unwrap();
            let start = match a["anchor"].as_str() {
                Some(anchor) => match list.iter().position(|x| x == anchor) {
                    Some(at) => at + a["anchorOffset"].as_u64().unwrap() as usize,
                    None => return ("error".into(), json!({"type": "anchorNotFound"})),
                },
                None => 0,
            };
            let limit = a["limit"].as_u64().unwrap() as usize;
            let page: Vec<&String> = list.iter().skip(start).take(limit).collect();
            (m.into(), json!({ "ids": page }))
        })
    })
}

#[test]
fn ids_are_complete_while_the_list_moves() {
    let list = Arc::new(Mutex::new(ids(20)));
    let fake = moving(list.clone());
    let mut pages = 0;
    let got = fake
        .client()
        .ids_paged(
            &account(),
            "Email",
            Value::Null,
            Value::Null,
            4,
            &mut |page| {
                let mut list = list.lock().unwrap();
                pages += 1;
                // Early ones leave (the rest moves up), the anchor and the one before it leave, new ones arrive.
                match pages {
                    1 => {
                        list.remove(0);
                        list.remove(0);
                    }
                    2 => list.retain(|x| x != &page[3] && x != &page[2]),
                    3 => list.push("late".into()),
                    _ => {}
                }
                Ok(())
            },
        )
        .unwrap();
    let unique: HashSet<&String> = got.iter().collect();
    assert_eq!(unique.len(), got.len(), "a repeat");
    for id in list.lock().unwrap().iter() {
        assert!(got.contains(id), "{id} is missing");
    }
}

#[test]
fn every_anchor_gone_starts_again() {
    let list = Arc::new(Mutex::new(ids(6)));
    let fake = moving(list.clone());
    let mut first = true;
    let got = fake
        .client()
        .ids_paged(
            &account(),
            "Email",
            Value::Null,
            Value::Null,
            3,
            &mut |page| {
                if std::mem::take(&mut first) {
                    list.lock().unwrap().retain(|x| !page.contains(x));
                }
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(got, ["id3", "id4", "id5"]);
}

#[test]
fn a_query_that_ignores_the_anchor_is_an_error() {
    let fake = Fake::with_session(json!({}), |r| {
        methods(r, |m, _| (m.into(), json!({"ids": ["a", "b"]})))
    });
    let e = fake
        .client()
        .ids(&account(), "Email", Value::Null, Value::Null)
        .unwrap_err();
    assert!(matches!(e, Error::Protocol(_)), "{e}");
}

#[test]
fn a_type_too_large_for_one_answer_is_read_in_parts() {
    let fake = Fake::with_session(json!({"maxObjectsInGet": 2}), |r| {
        methods(r, |m, a| match m {
            "Mailbox/query" if a["anchor"].is_null() => (m.into(), json!({"ids": ["a", "b", "c"]})),
            "Mailbox/query" => (m.into(), json!({"ids": []})),
            _ if a["ids"].is_null() => ("error".into(), json!({"type": "requestTooLarge"})),
            _ => {
                let list: Vec<Value> = a["ids"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|id| json!({ "id": id }))
                    .collect();
                (
                    m.into(),
                    json!({"state": "s", "list": list, "notFound": []}),
                )
            }
        })
    });
    let got = fake
        .client()
        .get_all(&account(), "Mailbox", &["id"])
        .unwrap();
    assert_eq!(got.list.len(), 3);
}

#[test]
fn a_cut_list_is_not_taken_for_all() {
    // The first answer holds `maxObjectsInGet` of three objects, without saying that it was cut.
    let server = |has_query: bool| {
        Fake::with_session(json!({"maxObjectsInGet": 2}), move |r| {
            methods(r, |m, a| match m {
                "x:Domain/query" if !has_query => {
                    ("error".into(), json!({"type": "unknownMethod"}))
                }
                "x:Domain/query" if a["anchor"].is_null() => {
                    (m.into(), json!({"ids": ["a", "b", "c"]}))
                }
                "x:Domain/query" => (m.into(), json!({"ids": []})),
                _ => {
                    let ids = a["ids"]
                        .as_array()
                        .cloned()
                        .unwrap_or(vec![json!("a"), json!("b")]);
                    let list: Vec<Value> = ids.iter().map(|id| json!({ "id": id })).collect();
                    (m.into(), json!({"list": list, "notFound": []}))
                }
            })
        })
    };
    let fake = server(true);
    let got = fake.client().get_all(&account(), "x:Domain", &[]).unwrap();
    assert_eq!(got.list.len(), 3);
    let fake = server(false);
    let e = fake
        .client()
        .get_all(&account(), "x:Domain", &[])
        .unwrap_err();
    assert!(matches!(e, Error::Limit(_)), "{e}");
}

#[test]
fn a_server_that_loses_its_anchors_ends_the_reading() {
    // No anchor is ever found; and: the second id is never found as an anchor.
    for lost in ["", "b"] {
        let fake = Fake::with_session(json!({}), move |r| {
            methods(r, |m, a| match a["anchor"].as_str() {
                Some(anchor) if lost.is_empty() || anchor == lost => {
                    ("error".into(), json!({"type": "anchorNotFound"}))
                }
                Some(_) => (m.into(), json!({"ids": ["b"]})),
                None => (m.into(), json!({"ids": ["a", "b"]})),
            })
        });
        let e = fake
            .client()
            .ids(&account(), "Email", Value::Null, Value::Null)
            .unwrap_err();
        assert!(matches!(e, Error::Protocol(_)), "{e}");
        assert!(fake.api_requests().len() < 100);
    }
}

#[test]
fn arguments_that_are_no_object_are_refused() {
    for args in [json!("text"), json!(["list"]), json!(7), Value::Null] {
        for object in ["Blob", "x:Domain", "Email"] {
            let args = args.clone();
            let fake = Fake::with_session(json!({}), move |r| {
                methods(r, |m, _| (m.into(), args.clone()))
            });
            let client = fake.client();
            let e = client.get_all(&account(), object, &[]).unwrap_err();
            assert!(matches!(e, Error::Protocol(_)), "{e}");
            let e = client.get(&account(), object, &ids(1), &[]).unwrap_err();
            assert!(matches!(e, Error::Protocol(_)), "{e}");
        }
    }
}

#[test]
fn a_failed_implicit_answer_is_not_complete() {
    for (name, args) in [
        ("error", json!({"type": "forbidden"})),
        (
            "Email/set",
            json!({"notUpdated": {"e": {"type": "notFound"}}}),
        ),
    ] {
        let fake = Fake::with_session(json!({}), move |_| {
            reply(json!({"methodResponses": [
                ["EmailSubmission/set", {"newState": "n", "destroyed": ["s"]}, "0"],
                [name, args, "0"],
            ]}))
        });
        let change = Set {
            destroy: vec!["s".into()],
            ..Set::default()
        };
        let answer = fake
            .client()
            .set(&account(), "EmailSubmission", change)
            .unwrap();
        assert!(!answer.complete(), "{name}");
    }
}

#[test]
fn debug_holds_none_of_the_servers_words() {
    let fake = Fake::with_session(json!({}), |_| {
        reply(json!({"methodResponses": [
            ["Email/set", {"newState": "n", "notDestroyed":
                {"s": {"type": "forbidden", "properties": ["private-word"]}}}, "0"],
            ["private-word", {}, "0"],
        ]}))
    });
    let change = Set {
        destroy: vec!["s".into()],
        ..Set::default()
    };
    let answer = fake.client().set(&account(), "Email", change).unwrap();
    assert_eq!(answer.not_destroyed["s"].properties, ["private-word"]);
    let shown = format!("{answer:?} {:?}", answer.implicit);
    assert!(!shown.contains("private-word"), "{shown}");
}

#[test]
fn an_import_is_split_and_every_email_is_answered_for() {
    let fake = Fake::with_session(json!({"maxObjectsInSet": 2}), |r| {
        methods(r, |m, a| {
            let mut created = serde_json::Map::new();
            let mut refused = serde_json::Map::new();
            for key in a["emails"].as_object().unwrap().keys() {
                if key == "bad" {
                    refused.insert(key.clone(), json!({"type": "invalidEmail"}));
                } else if key != "lost" {
                    created.insert(key.clone(), json!({"id": format!("id-{key}")}));
                }
            }
            (
                m.into(),
                json!({"newState": "n", "created": created, "notCreated": refused}),
            )
        })
    });
    let emails = |keys: &[&str]| -> serde_json::Map<String, Value> {
        keys.iter().map(|k| ((*k).to_owned(), json!({}))).collect()
    };
    let client = fake.client();
    let answer = cmll::mail::import(&client, &account(), emails(&["a", "bad", "c"])).unwrap();
    assert_eq!(answer.created_id("c"), Some("id-c"));
    assert_eq!(answer.not_created["bad"].kind, "invalidEmail");
    assert_eq!(fake.api_requests().len(), 2);
    let e = cmll::mail::import(&client, &account(), emails(&["a", "lost"])).unwrap_err();
    assert!(matches!(e, Error::Protocol(_)), "{e}");
}

#[test]
fn a_refusal_in_the_second_part_of_a_set_is_kept() {
    let fake = Fake::with_session(json!({"maxObjectsInSet": 1}), |r| {
        methods(r, |m, a| {
            let id = a["destroy"][0].as_str().unwrap();
            let mut answer = json!({"oldState": "a", "newState": "b"});
            if id == "second" {
                answer["notDestroyed"] = json!({"second": {"type": "forbidden"}});
            } else {
                answer["destroyed"] = json!([id]);
            }
            (m.to_owned(), answer)
        })
    });
    let change = Set {
        destroy: vec!["first".into(), "second".into()],
        ..Set::default()
    };
    let answer = fake.client().set(&account(), "Email", change).unwrap();
    assert_eq!(answer.destroyed, ["first"]);
    assert_eq!(answer.not_destroyed["second"].kind, "forbidden");
    assert!(!answer.complete());
}

#[test]
fn a_type_that_is_free_text_does_not_reach_the_error() {
    let fake = Fake::with_session(json!({}), |r| {
        methods(r, |_, _| {
            (
                "error".into(),
                json!({"type": "no mail for private@example.net"}),
            )
        })
    });
    let e = fake
        .client()
        .get(&account(), "Email", &ids(1), &[])
        .unwrap_err();
    let text = format!("{e} {e:?}");
    assert!(text.contains("unnamedError"), "{text}");
    assert!(!text.contains("private"), "{text}");
}

#[test]
fn a_blob_without_its_digest_is_an_error() {
    let fake = Fake::new(|r, base| {
        if r.path == "/.well-known/jmap" {
            let mut s = crate::fake::session(base, json!({}));
            s["capabilities"][capability::BLOB] = json!({});
            return reply(s);
        }
        methods(r, |m, _| {
            (
                m.to_owned(),
                json!({"state": "s", "list": [{"id": "B1"}], "notFound": []}),
            )
        })
    });
    let e = cmll::mail::digests(&fake.client(), &account(), &["B1".into()]).unwrap_err();
    assert!(matches!(e, Error::Protocol(_)), "{e}");
}

#[test]
fn an_answer_to_another_question_is_an_error() {
    // The second is one answer too many, beside the right one.
    let answers = [
        json!([["Core/echo", {}, "e"], ["Core/echo", {}, "never-asked"]]),
        json!([["Core/other", {}, "e"]]),
    ];
    for responses in answers {
        let sent = responses.clone();
        let fake = Fake::with_session(json!({}), move |_| {
            reply(json!({"methodResponses": sent, "sessionState": "s"}))
        });
        let call = Call::new("Core/echo", json!({}), "e");
        let e = fake
            .client()
            .call(&[capability::CORE], &[call])
            .unwrap_err();
        assert!(matches!(e, Error::Protocol(_)), "{responses}: {e}");
    }
}

#[test]
fn a_submission_that_changes_mail_names_the_mail_capability() {
    let fake = store(json!({}));
    let client = fake.client();
    for extra in [
        "onSuccessUpdateEmail",
        "onSuccessDestroyEmail",
        "somethingElse",
    ] {
        let mut change = Set::default();
        change.create.insert("s".into(), json!({"emailId": "e"}));
        change.extra.insert(extra.into(), json!(["#s"]));
        client.set(&account(), "EmailSubmission", change).unwrap();
    }
    let named: Vec<bool> = fake
        .api_requests()
        .iter()
        .map(|r| {
            let using = r.json()["using"].clone();
            using.as_array().unwrap().contains(&json!(capability::MAIL))
        })
        .collect();
    assert_eq!(named, [true, true, false]);
}

#[test]
fn an_object_named_by_creation_id_is_answered_for_under_its_id() {
    for (updated, destroyed) in [("updated", "destroyed"), ("notUpdated", "notDestroyed")] {
        let fake = Fake::with_session(json!({}), move |r| {
            methods(r, |m, _| {
                let mut answer = json!({"newState": "n",
                    "created": {"a": {"id": "A"}, "b": {"id": "B"}}});
                answer[updated] = json!({"A": {"type": "forbidden"}});
                answer[destroyed] = if destroyed == "destroyed" {
                    json!(["B"])
                } else {
                    json!({"B": {"type": "forbidden"}})
                };
                (m.into(), answer)
            })
        });
        let mut change = Set::default();
        change.create.insert("a".into(), json!({}));
        change.create.insert("b".into(), json!({}));
        change.update.insert("#a".into(), json!({"name": "x"}));
        change.destroy.push("#b".into());
        let answer = fake.client().set(&account(), "Mailbox", change);
        assert!(answer.is_ok(), "{updated}: {:?}", answer.err());
    }
}
