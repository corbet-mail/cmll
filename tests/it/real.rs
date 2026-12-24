// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The client against a throwaway Stalwart with small limits, so that splitting and paging happen.

use crate::stalwart::{Server, tools};
use cmll::{AccountId, Call, Client, Error, Set, Value, capability, mail};
use serde_json::{Map, json};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};

const LIMITS: &str =
    r#"{"maxGetResults":5,"maxSetObjects":4,"maxChangesResults":3,"maxQueryResults":4}"#;

fn object(value: Value) -> Map<String, Value> {
    value.as_object().expect("an object").clone()
}

fn create(objects: impl IntoIterator<Item = (String, Value)>) -> Set {
    Set {
        create: objects.into_iter().collect(),
        ..Set::default()
    }
}

/// Creates `n` objects and returns their ids in the order of creation.
fn make(
    c: &Client,
    a: &AccountId,
    kind: &str,
    n: usize,
    new: impl Fn(usize) -> Value,
) -> Vec<String> {
    let answer = c
        .set(
            a,
            kind,
            create((0..n).map(|i| (format!("k{i:04}"), new(i)))),
        )
        .unwrap();
    assert!(answer.complete(), "{:?}", answer.not_created);
    (0..n)
        .map(|i| answer.created_id(&format!("k{i:04}")).unwrap().to_owned())
        .collect()
}

fn destroy(c: &Client, a: &AccountId, kind: &str, ids: &[String]) {
    let change = Set {
        destroy: ids.to_vec(),
        ..Set::default()
    };
    let answer = c.set(a, kind, change).unwrap();
    assert!(answer.complete(), "{:?}", answer.not_destroyed);
}

fn inbox(c: &Client, a: &AccountId) -> String {
    mail::folders(c, a)
        .unwrap()
        .by_role("inbox")
        .expect("an inbox")
        .id
        .clone()
}

fn email(mailbox: &str, i: usize) -> Value {
    json!({
        "mailboxIds": {mailbox: true},
        "subject": format!("test {i}"),
        "receivedAt": format!("2020-01-{:02}T{:02}:{:02}:00Z", 1 + i / 1440, i / 60 % 24, i % 60),
    })
}

#[test]
fn session_logins_and_the_registry() {
    let Some(t) = tools("session_logins_and_the_registry") else {
        return;
    };
    let server = Server::start(&t, LIMITS);
    let client = server.client("one");
    let a = client.account(&Server::address("one")).unwrap();
    assert!(client.capabilities().iter().any(|c| c == capability::MAIL));
    assert_eq!(client.limits().max_objects_in_get, 5);
    assert_eq!(client.limits().max_objects_in_set, 4);
    let echoed = client
        .call(
            &[capability::CORE],
            &[Call::new("Core/echo", json!({"x": 1}), "e")],
        )
        .unwrap();
    assert_eq!(echoed[0].result().unwrap()["x"], 1);

    let master = Client::connect(&server.master("one")).unwrap();
    assert_eq!(master.account(&Server::address("one")).unwrap(), a);

    let wrong = cmll::Login::basic(
        &server.url(),
        &Server::address("one"),
        cmll::Secret::new("no"),
    );
    assert!(matches!(
        Client::connect(&wrong),
        Err(Error::Unauthorized { .. })
    ));

    let query = json!({"accountId": a.as_str(), "filter": {"nonsense": 1}});
    let refused = client
        .call(
            &[capability::CORE, capability::MAIL],
            &[Call::new("Email/query", query, "q")],
        )
        .unwrap();
    let e = refused[0].result().unwrap_err();
    assert!(matches!(e, Error::Method(_)), "{e}");

    // The registry objects of the server, as the administrator.
    let admin = Client::connect(&server.admin()).unwrap();
    let id = admin.account("admin").unwrap();
    let domains = admin.get_all(&id, "x:Domain", &[]).unwrap();
    assert_eq!(domains.list.len(), 1);
    assert!(
        admin
            .get_all(&id, "x:Account", &["name"])
            .unwrap()
            .list
            .len()
            >= 2
    );
    let made = admin
        .set(
            &id,
            "x:AllowedIp",
            create([("a".to_owned(), json!({"address": "192.0.2.7"}))]),
        )
        .unwrap();
    let new = made.created_id("a").expect("created").to_owned();
    assert!(
        admin
            .ids(&id, "x:AllowedIp", Value::Null, Value::Null)
            .unwrap()
            .contains(&new)
    );
    destroy(&admin, &id, "x:AllowedIp", std::slice::from_ref(&new));

    // More registry objects than one answer holds: the server cuts such a list without a word.
    let domains = create((0..7).map(|i| {
        (
            format!("d{i}"),
            json!({"name": format!("d{i}.example.test")}),
        )
    }));
    let made = admin.set(&id, "x:Domain", domains).unwrap();
    assert!(made.complete(), "{:?}", made.not_created);
    let cut = admin
        .call(
            &[capability::CORE, capability::STALWART],
            &[Call::new("x:Domain/get", json!({"ids": null}), "g")],
        )
        .unwrap();
    assert_eq!(
        cut[0].result().unwrap()["list"].as_array().unwrap().len(),
        5
    );
    let all = admin.get_all(&id, "x:Domain", &["name"]).unwrap();
    assert_eq!(all.list.len(), 8);
    // Signatures and tasks are made in the background: their number moves, so it is only read.
    for kind in ["x:Account", "x:DkimSignature", "x:Task"] {
        admin
            .get_all(&id, kind, &[])
            .unwrap_or_else(|e| panic!("{kind}: {e}"));
    }
}

#[test]
fn folders_blobs_states_and_refusals() {
    let Some(t) = tools("folders_blobs_states_and_refusals") else {
        return;
    };
    let server = Server::start(&t, LIMITS);
    let client = server.client("one");
    let a = client.account(&Server::address("one")).unwrap();

    let made = client
        .set(
            &a,
            "Mailbox",
            create([
                ("top".to_owned(), json!({"name": "Work", "parentId": null})),
                ("sub".into(), json!({"name": "Deep", "parentId": "#top"})),
            ]),
        )
        .unwrap();
    assert!(made.complete(), "{:?}", made.not_created);
    let folders = mail::folders(&client, &a).unwrap();
    let deep = folders.by_path(&["Work", "Deep"]).expect("the path");
    assert_eq!(Some(deep.id.as_str()), made.created_id("sub"));
    assert!(folders.by_role("inbox").is_some() && !folders.state.is_empty());
    assert!(folders.list.len() > client.limits().max_objects_in_get);
    let inbox = inbox(&client, &a);

    // Twelve blobs: more than one Blob/get.
    let raws: Vec<Vec<u8>> = (0..12)
        .map(|i| format!("Subject: {i}\r\nFrom: a@example.org\r\n\r\nbody {i}\r\n").into_bytes())
        .collect();
    let blobs: Vec<String> = raws
        .iter()
        .map(|raw| client.upload(&a, "message/rfc822", raw).unwrap())
        .collect();
    let digests = mail::digests(&client, &a, &blobs).unwrap();
    for (blob, raw) in blobs.iter().zip(&raws) {
        assert_eq!(digests[blob], <[u8; 32]>::from(Sha256::digest(raw)));
    }
    // Ids the server never gave: each one is answered for.
    let unknown: Vec<String> = ["zzzzzz", "not an id!", ""].map(str::to_owned).into();
    for kind in ["Email", "Mailbox", "Blob"] {
        let got = client.get(&a, kind, &unknown, &["id"]).unwrap();
        assert_eq!((got.list.len(), got.not_found.len()), (0, 3), "{kind}");
    }
    assert!(mail::digests(&client, &a, &unknown).unwrap().is_empty());

    let mut content = Vec::new();
    let length = client
        .download(&a, &blobs[3], &mut content, 1 << 20)
        .unwrap();
    assert_eq!((length as usize, &content), (raws[3].len(), &raws[3]));

    let since = client.get(&a, "Email", &[], &[]).unwrap().state;
    let import = json!({"accountId": a.as_str(), "emails": {
        "m": {"blobId": blobs[0], "mailboxIds": {inbox.clone(): true}}}});
    let answers = client
        .call(
            &[capability::CORE, capability::MAIL],
            &[Call::new("Email/import", import, "i")],
        )
        .unwrap();
    let imported = answers[0].result().unwrap()["created"]["m"]["id"]
        .as_str()
        .expect("imported")
        .to_owned();

    // More than maxSetObjects, more than maxGetResults, more than maxChangesResults.
    let ids = make(&client, &a, "Email", 11, |i| email(&inbox, i));
    let raw = json!({"accountId": a.as_str(), "sinceState": since});
    let first = client
        .call(
            &[capability::CORE, capability::MAIL],
            &[Call::new("Email/changes", raw, "c")],
        )
        .unwrap();
    assert_eq!(first[0].result().unwrap()["hasMoreChanges"], true);
    let changes = client.changes(&a, "Email", &since).unwrap();
    let created: HashSet<&String> = changes.created.iter().collect();
    assert_eq!(created.len(), 12);
    assert!(ids.iter().chain([&imported]).all(|id| created.contains(id)));

    let mut wanted = ids.clone();
    wanted.push(imported.clone());
    let got = client.get(&a, "Email", &wanted, &["subject"]).unwrap();
    assert_eq!((got.list.len(), got.not_found.len()), (12, 0));
    destroy(&client, &a, "Email", std::slice::from_ref(&imported));
    let got = client.get(&a, "Email", &wanted, &["subject"]).unwrap();
    assert_eq!(
        (got.list.len(), got.not_found.clone()),
        (11, vec![imported.clone()])
    );

    // A state that has passed.
    let stale = Set {
        update: object(json!({ ids[0].clone(): {"keywords/$seen": true} })),
        if_in_state: Some(since.clone()),
        ..Set::default()
    };
    let e = client.set(&a, "Email", stale).unwrap_err();
    assert!(matches!(e, Error::StateMismatch { .. }), "{e}");

    // A split change holds to the state from part to part.
    let now = client.get(&a, "Email", &[], &[]).unwrap().state;
    let seen = Set {
        update: ids
            .iter()
            .map(|id| (id.clone(), json!({"keywords/$seen": true})))
            .collect(),
        if_in_state: Some(now),
        ..Set::default()
    };
    assert_eq!(client.set(&a, "Email", seen).unwrap().updated.len(), 11);

    // Refused objects, each with its reason.
    let mixed = Set {
        create: object(json!({"bad": {"name": "Work", "parentId": null}})),
        destroy: vec![inbox.clone()],
        ..Set::default()
    };
    let answer = client.set(&a, "Mailbox", mixed).unwrap();
    assert!(!answer.complete());
    assert!(answer.not_created.contains_key("bad") && answer.not_destroyed.contains_key(&inbox));

    let reader = server.client("one").read_only();
    assert!(matches!(
        reader.set(&a, "Email", Set::default()),
        Err(Error::ReadOnly { .. })
    ));
    assert_eq!(
        reader
            .ids(&a, "Email", Value::Null, Value::Null)
            .unwrap()
            .len(),
        11
    );
}

/// Reads the ids in pages of three while, after each page, the last and the first id of it leave and a
/// new object arrives.
fn read_while_it_moves(server: &Server, kind: &str, sort: Value, new: &dyn Fn(usize) -> Value) {
    let client = server.client("one");
    let writer = server.client("one");
    let a = client.account(&Server::address("one")).unwrap();
    let start = make(&writer, &a, kind, 20, new);
    let mut gone = HashSet::new();
    let mut made = 20;
    let got = client
        .ids_paged(&a, kind, Value::Null, sort.clone(), 3, &mut |page| {
            if made < 26 {
                let leaving: Vec<String> =
                    HashSet::from([page[0].clone(), page[page.len() - 1].clone()])
                        .into_iter()
                        .filter(|id| gone.insert(id.clone()))
                        .collect();
                destroy(&writer, &a, kind, &leaving);
                make(&writer, &a, kind, 1, |_| new(made));
                made += 1;
            }
            Ok(())
        })
        .unwrap();
    let unique: HashSet<&String> = got.iter().collect();
    assert_eq!(unique.len(), got.len(), "{kind}: a repeat");
    assert!(made > 20 && !gone.is_empty());
    // What the stepping back rests on: an anchor that has left is refused as such.
    let anchor = gone.iter().next().unwrap();
    let query = json!({"accountId": a.as_str(), "anchor": anchor, "anchorOffset": 1});
    let refused = client
        .call(
            &[capability::CORE, capability::MAIL, capability::CONTACTS],
            &[Call::new(format!("{kind}/query"), query, "q")],
        )
        .unwrap();
    let e = refused[0].result().unwrap_err();
    assert!(
        matches!(&e, Error::Method(m) if m.kind == "anchorNotFound"),
        "{e}"
    );
    for id in start.iter().filter(|id| !gone.contains(*id)) {
        assert!(
            unique.contains(id),
            "{kind} {sort}: {id} stayed and was not listed"
        );
    }
    let after = client.ids(&a, kind, Value::Null, sort).unwrap();
    let all: HashSet<String> = after.iter().cloned().collect();
    assert_eq!(all.len(), after.len());
    destroy(&writer, &a, kind, &after);
}

#[test]
fn ids_are_complete_while_objects_arrive_and_leave() {
    let Some(t) = tools("ids_are_complete_while_objects_arrive_and_leave") else {
        return;
    };
    let server = Server::start(&t, LIMITS);
    let client = server.client("one");
    let a = client.account(&Server::address("one")).unwrap();
    let inbox = inbox(&client, &a);
    let mail = |i| email(&inbox, i);
    read_while_it_moves(&server, "Email", json!([{"property": "receivedAt"}]), &mail);
    read_while_it_moves(&server, "Email", Value::Null, &mail);
    let books = client.ids(&a, "AddressBook", Value::Null, Value::Null);
    let book = match books {
        Ok(ids) if !ids.is_empty() => ids[0].clone(),
        _ => client.get_all(&a, "AddressBook", &["id"]).unwrap().list[0]["id"]
            .as_str()
            .unwrap()
            .to_owned(),
    };
    let card = |i| json!({"addressBookIds": {book.clone(): true}, "name": {"full": format!("Person {i}")}});
    read_while_it_moves(&server, "ContactCard", Value::Null, &card);

    // And with a writer that runs beside the reading.
    let start = make(&client, &a, "Email", 30, mail);
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let writer = server.client("one");
            let mut i = 100;
            let mut mine = Vec::new();
            while !stop.load(Ordering::SeqCst) {
                mine.extend(make(&writer, &a, "Email", 2, |k| {
                    email(&inbox, i + k * 37 % 50)
                }));
                destroy(&writer, &a, "Email", &[mine.remove(0)]);
                i += 3;
            }
        });
        // Only the 30 of the start are certain to be there throughout.
        for _ in 0..3 {
            let got = client
                .ids(
                    &a,
                    "Email",
                    Value::Null,
                    json!([{"property": "receivedAt"}]),
                )
                .unwrap();
            let unique: HashSet<&String> = got.iter().collect();
            assert_eq!(unique.len(), got.len(), "a repeat");
            assert!(start.iter().all(|id| unique.contains(id)), "one is missing");
        }
        stop.store(true, Ordering::SeqCst);
    });
}

#[test]
fn the_other_objects_the_tools_use() {
    let Some(t) = tools("the_other_objects_the_tools_use") else {
        return;
    };
    let server = Server::start(&t, LIMITS);
    let client = server.client("one");
    let a = client.account(&Server::address("one")).unwrap();

    let identities = client.get_all(&a, "Identity", &[]).unwrap();
    assert!(!identities.list.is_empty());
    let id = identities.list[0]["id"].as_str().unwrap().to_owned();
    let rename = Set {
        update: object(json!({ id.clone(): {"name": "Team"} })),
        ..Set::default()
    };
    assert!(
        client
            .set(&a, "Identity", rename)
            .unwrap()
            .updated
            .contains_key(&id)
    );

    let vacation = Set {
        update: object(json!({"singleton": {"isEnabled": false}})),
        ..Set::default()
    };
    assert!(
        client
            .set(&a, "VacationResponse", vacation)
            .unwrap()
            .complete()
    );
    let one = ["singleton".to_owned()];
    assert_eq!(
        client
            .get(&a, "VacationResponse", &one, &[])
            .unwrap()
            .list
            .len(),
        1
    );

    let script = b"require [\"fileinto\"];\r\nkeep;\r\n";
    let blob = client.upload(&a, "application/sieve", script).unwrap();
    let change = Set {
        create: object(json!({"s": {"name": "rule", "blobId": blob}})),
        extra: object(json!({"onSuccessActivateScript": "#s"})),
        ..Set::default()
    };
    let answer = client.set(&a, "SieveScript", change).unwrap();
    assert!(answer.complete(), "{:?}", answer.not_created);
    let scripts = client.get_all(&a, "SieveScript", &[]).unwrap();
    assert!(
        scripts
            .list
            .iter()
            .any(|s| s["name"] == "rule" && s["isActive"] == true)
    );
    let stored = scripts.list.iter().find(|s| s["name"] == "rule").unwrap();
    let got = client
        .get(
            &a,
            "Blob",
            &[stored["blobId"].as_str().unwrap().to_owned()],
            &["data:asText"],
        )
        .unwrap();
    assert_eq!(
        got.list[0]["data:asText"].as_str().unwrap().as_bytes(),
        script
    );

    for kind in [
        "Mailbox",
        "Thread",
        "ContactCard",
        "AddressBook",
        "Calendar",
        "Quota",
        "Principal",
    ] {
        let got = client
            .get(&a, kind, &[], &[])
            .unwrap_or_else(|e| panic!("{kind}: {e}"));
        assert!(got.list.is_empty() && !got.state.is_empty(), "{kind}");
    }
}
