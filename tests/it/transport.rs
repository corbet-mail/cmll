// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Addresses, logins, redirects, repeats and limits of the transport, against a scripted server.

use crate::fake::{Fake, Reply, body, header, methods, reply, session, status};
use cmll::{Call, Client, Error, Login, Secret, Set, capability};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn echo(client: &Client) -> cmll::Result<Vec<cmll::Response>> {
    client.call(
        &[capability::CORE],
        &[Call::new("Core/echo", json!({"a": 1}), "e")],
    )
}

fn answer_echo(request: &crate::fake::Request) -> Reply {
    methods(request, |m, args| (m.to_owned(), args.clone()))
}

fn assert_no_secret(e: &Error) {
    let text = format!("{e} {e:?}");
    for private in ["hunter2", "example.org", "c29tZW9uZ"] {
        assert!(!text.contains(private), "{text}");
    }
}

#[test]
fn discovery_login_and_user_agent() {
    let fake = Fake::with_session(json!({}), answer_echo);
    let client = Client::connect(&Login::basic(
        &format!("{}/", fake.url),
        "admin%someone@example.org",
        Secret::new("pw"),
    ))
    .unwrap();
    assert_eq!(echo(&client).unwrap()[0].result().unwrap()["a"], 1);
    let seen = fake.requests();
    assert_eq!(seen[0].path, "/.well-known/jmap");
    for r in &seen {
        assert!(r.header("user-agent").unwrap().starts_with("cmll/"));
        // base64 of "admin%someone@example.org:pw"
        assert_eq!(
            r.header("authorization").unwrap(),
            "Basic YWRtaW4lc29tZW9uZUBleGFtcGxlLm9yZzpwdw=="
        );
    }

    let bearer = Login::bearer(&fake.url, Secret::new("tok-123"));
    Client::connect(&bearer).unwrap();
    assert_eq!(
        fake.requests().last().unwrap().header("authorization"),
        Some("Bearer tok-123")
    );
}

#[test]
fn accounts_by_name() {
    let fake = Fake::with_session(json!({}), answer_echo);
    let client = fake.client();
    assert_eq!(client.account("shared@example.org").unwrap().as_str(), "a2");
    assert_eq!(client.accounts().len(), 2);
    assert!(client.accounts().iter().any(|a| a.is_read_only));
    let e = client.account("nobody@example.org").unwrap_err();
    assert!(matches!(
        e,
        Error::NoSuchAccount {
            listed: 2,
            matching: 0
        }
    ));
    assert_no_secret(&e);
    assert!(!format!("{:?}", client.accounts()).contains("example.org"));
}

#[test]
fn nothing_private_in_errors_or_debug() {
    let login = Login::basic(
        "https://mail.example.org",
        "someone@example.org",
        Secret::new("hunter2-secret"),
    );
    assert_eq!(format!("{:?}", Secret::new("hunter2")), "***");
    let shown = format!("{login:?}");
    assert!(
        !shown.contains("hunter2") && !shown.contains("someone"),
        "{shown}"
    );

    let fake = Fake::new(|_, _| status(401));
    let e = Client::connect(&fake.login()).err().unwrap();
    assert!(matches!(e, Error::Unauthorized { status: 401 }));
    assert_no_secret(&e);

    let fake = Fake::with_session(json!({}), |r| {
        methods(r, |_, _| {
            (
                "error".into(),
                json!({"type": "invalidArguments", "description": "hunter2 someone@example.org"}),
            )
        })
    });
    let response = echo(&fake.client()).unwrap().remove(0);
    assert!(!format!("{response:?}").contains("hunter2"));
    let e = response.into_result().unwrap_err();
    assert_no_secret(&e);
    let Error::Method(m) = e else {
        panic!("not a method error")
    };
    assert_eq!(
        (m.kind.as_str(), m.method.as_str()),
        ("invalidArguments", "Core/echo")
    );
    assert!(m.description().unwrap().contains("hunter2"));

    // A token or a password that cannot go into a header is refused without being quoted.
    let e = Client::connect(&Login::bearer(&fake.url, Secret::new("hunter2\nx")))
        .err()
        .unwrap();
    assert_no_secret(&e);
}

#[test]
fn plain_http_only_to_this_machine() {
    let login = Login::basic("http://mail.example.org", "u", Secret::new("p"));
    assert!(matches!(Client::connect(&login), Err(Error::Url(_))));
}

#[test]
fn redirects_stay_on_the_same_origin() {
    let other = Fake::new(|_, _| status(500));
    let elsewhere = other.url.clone();
    let same = Fake::new(|r, base| match r.path.as_str() {
        "/.well-known/jmap" => header(307, "Location", "/jmap/session"),
        "/jmap/session" => reply(session(base, json!({}))),
        _ => status(404),
    });
    same.client();
    assert_eq!(same.requests().len(), 2);
    assert!(same.requests()[1].header("authorization").is_some());

    let away = Fake::new(move |_, _| header(302, "Location", format!("{elsewhere}/jmap")));
    assert!(matches!(Client::connect(&away.login()), Err(Error::Url(_))));
    assert!(other.requests().is_empty(), "the login left its origin");

    // A method call is never sent on.
    let fake = Fake::with_session(json!({}), |_| header(307, "Location", "/elsewhere"));
    assert!(echo(&fake.client()).is_err());
    assert_eq!(fake.api_requests().len(), 1);
}

#[test]
fn a_session_naming_another_host() {
    let other = Fake::new(|_, _| status(500));
    let elsewhere = other.url.clone();
    let fake = Fake::new(move |r, base| match r.path.as_str() {
        "/.well-known/jmap" => {
            let mut s = session(base, json!({}));
            s["apiUrl"] = json!(format!("{elsewhere}/api/"));
            reply(s)
        }
        _ => methods(r, |m, a| (m.to_owned(), a.clone())),
    });
    assert!(matches!(Client::connect(&fake.login()), Err(Error::Url(_))));

    let client = Client::connect(&fake.login().keep_origin()).unwrap();
    echo(&client).unwrap();
    assert_eq!(fake.requests().last().unwrap().path, "/api/");
    assert!(other.requests().is_empty());
}

/// A server that gives `first` to the first `n` requests after the session, then echoes.
fn flaky(n: usize, first: impl Fn() -> Reply + Send + 'static) -> Fake {
    let count = AtomicUsize::new(0);
    Fake::with_session(json!({}), move |r| {
        if count.fetch_add(1, Ordering::SeqCst) < n {
            first()
        } else {
            answer_echo(r)
        }
    })
}

#[test]
fn reads_are_repeated_within_bounds() {
    for first in [
        || header(503, "Retry-After", "0"),
        || status(429),
        || Reply::Drop,
        || header(429, "Retry-After", "Thu, 01 Jan 1970 00:00:00 GMT"),
    ] {
        let fake = flaky(2, first);
        echo(&fake.client()).unwrap();
        assert_eq!(fake.api_requests().len(), 3);
    }
    let fake = flaky(99, || status(503));
    assert!(matches!(
        echo(&fake.client()),
        Err(Error::Status { status: 503, .. })
    ));
    assert_eq!(fake.api_requests().len(), 3);

    // A wait that is too long is not waited for.
    let fake = flaky(99, || header(429, "Retry-After", "86400"));
    assert!(echo(&fake.client()).is_err());
    assert_eq!(fake.api_requests().len(), 1);

    let fake = flaky(1, || status(500));
    assert!(echo(&fake.client()).is_err());
    assert_eq!(fake.api_requests().len(), 1);
}

#[test]
fn the_retry_after_wait_is_kept() {
    let fake = flaky(1, || header(503, "Retry-After", "1"));
    let client = fake.client();
    let start = std::time::Instant::now();
    echo(&client).unwrap();
    assert!(start.elapsed() >= Duration::from_secs(1));
}

#[test]
fn a_change_is_never_repeated() {
    for first in [
        || header(503, "Retry-After", "0"),
        || status(429),
        || Reply::Drop,
    ] {
        let fake = flaky(99, first);
        let client = fake.client();
        let a = client.account("someone@example.org").unwrap();
        let change = Set {
            destroy: vec!["x".into()],
            ..Set::default()
        };
        assert!(client.set(&a, "Email", change).is_err());
        assert_eq!(fake.api_requests().len(), 1);
        assert!(client.upload(&a, "text/plain", b"x").is_err());
        assert_eq!(fake.api_requests().len(), 2);
        // One change among reads makes the whole request one that is not repeated.
        let calls = [
            Call::new("Email/get", json!({}), "a"),
            Call::new("Email/copy", json!({}), "b"),
        ];
        assert!(client.call(&[capability::CORE], &calls).is_err());
        assert_eq!(fake.api_requests().len(), 3);
    }
}

#[test]
fn read_only_refuses_before_sending() {
    let fake = Fake::with_session(json!({}), answer_echo);
    let client = fake.client().read_only();
    let a = client.account("someone@example.org").unwrap();
    for method in [
        "Email/set",
        "Email/copy",
        "Email/import",
        "Blob/upload",
        "Blob/copy",
        "EmailSubmission/set",
        "x:Action/set",
        "Core/other",
        "get",
    ] {
        let calls = [
            Call::new("Email/get", json!({}), "a"),
            Call::new(method, json!({}), "b"),
        ];
        let e = client.call(&[capability::CORE], &calls).unwrap_err();
        assert!(matches!(e, Error::ReadOnly { .. }), "{method}: {e}");
    }
    assert!(matches!(
        client.set(&a, "Email", Set::default()),
        Err(Error::ReadOnly { .. })
    ));
    assert!(matches!(
        client.upload(&a, "text/plain", b"x"),
        Err(Error::ReadOnly { .. })
    ));
    assert!(fake.api_requests().is_empty(), "something was sent");
    for method in [
        "Core/echo",
        "Email/get",
        "Email/query",
        "Email/changes",
        "Email/queryChanges",
        "Blob/lookup",
        "Email/parse",
    ] {
        client
            .call(&[capability::CORE], &[Call::new(method, json!({}), "a")])
            .unwrap();
    }
}

#[test]
fn time_and_size_limits() {
    let fake = Fake::with_session(json!({}), |_| Reply::Stall(Duration::from_secs(5)));
    let client = Client::connect(&fake.login().timeout(Duration::from_millis(300))).unwrap();
    assert!(matches!(echo(&client), Err(Error::Timeout)));
    assert_eq!(fake.api_requests().len(), 1);

    let fake = Fake::with_session(json!({}), |r| {
        if r.path == "/api/" {
            body(vec![b' '; 2000])
        } else {
            body(vec![7; 1000])
        }
    });
    let client = Client::connect(&fake.login().max_answer(1000)).unwrap();
    assert!(matches!(
        echo(&client),
        Err(Error::TooLarge { limit: 1000 })
    ));

    let a = client.account("someone@example.org").unwrap();
    let mut out = Vec::new();
    assert_eq!(client.download(&a, "b/1 ?", &mut out, 1000).unwrap(), 1000);
    assert_eq!(out, vec![7; 1000]);
    assert_eq!(
        fake.requests().last().unwrap().path,
        "/dl/a1/b%2F1%20%3F/blob?accept=application%2Foctet-stream"
    );
    out.clear();
    assert!(matches!(
        client.download(&a, "b", &mut out, 999),
        Err(Error::TooLarge { limit: 999 })
    ));
    assert!(out.len() <= 999);
    assert!(matches!(
        client.upload(&a, "text/plain", &[0; 1001]),
        Err(Error::Limit(_))
    ));
}

#[test]
fn a_download_is_repeated_only_before_the_first_byte() {
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let fake = Fake::with_session(json!({}), move |_| {
        if seen.fetch_add(1, Ordering::SeqCst) == 0 {
            Reply::Drop
        } else {
            body("content")
        }
    });
    let client = fake.client();
    let a = client.account("someone@example.org").unwrap();
    let mut out = Vec::new();
    client.download(&a, "b", &mut out, 100).unwrap();
    assert_eq!(out, b"content");
    assert_eq!(count.load(Ordering::SeqCst), 2);
}

#[test]
fn upload_returns_the_blob_id() {
    let fake = Fake::with_session(json!({}), |r| {
        assert_eq!(r.header("content-type"), Some("message/rfc822"));
        assert_eq!(r.body, b"raw");
        reply(json!({"accountId": "a1", "blobId": "B7", "size": 3, "type": Value::Null}))
    });
    let client = fake.client();
    let a = client.account("someone@example.org").unwrap();
    assert_eq!(client.upload(&a, "message/rfc822", b"raw").unwrap(), "B7");
    assert_eq!(fake.api_requests()[0].path, "/up/a1/");
}

#[test]
fn only_a_whole_download_is_one() {
    for code in [201, 202, 204, 206] {
        let fake = Fake::with_session(json!({}), move |_| Reply::Answer {
            status: code,
            headers: Vec::new(),
            body: b"part".to_vec(),
        });
        let client = fake.client();
        let a = client.account("someone@example.org").unwrap();
        let mut out = Vec::new();
        let e = client.download(&a, "b", &mut out, 100).unwrap_err();
        assert!(
            matches!(e, Error::Status { status, .. } if status == code),
            "{e}"
        );
        assert!(out.is_empty());
    }
}

#[test]
fn the_wait_a_server_asks_for_is_told() {
    let fake = Fake::with_session(json!({"maxConcurrentUpload": 7}), |_| {
        header(429, "Retry-After", "30")
    });
    let client = fake.client();
    assert_eq!(client.limits().max_concurrent_upload, 7);
    let a = client.account("someone@example.org").unwrap();
    let e = client.upload(&a, "text/plain", b"x").unwrap_err();
    assert!(
        matches!(e, Error::Status { status: 429, retry_after: Some(wait), .. } if wait == Duration::from_secs(30)),
        "{e:?}"
    );
}

#[test]
fn downloads_and_uploads_stay_on_the_host_too() {
    for key in ["downloadUrl", "uploadUrl"] {
        let fake = Fake::new(move |_, base| {
            let mut s = session(base, json!({}));
            s[key] = json!("http://other.example.test/{accountId}/");
            reply(s)
        });
        let e = Client::connect(&fake.login()).err();
        assert!(matches!(e, Some(Error::Url(_))), "{key}: {e:?}");
    }
}

#[test]
fn a_download_cut_on_the_way_is_not_started_again() {
    let fake = Fake::with_session(json!({}), |_| Reply::Cut(b"first".to_vec()));
    let client = fake.client();
    let a = client.account("someone@example.org").unwrap();
    let mut out = Vec::new();
    assert!(client.download(&a, "b", &mut out, 1000).is_err());
    assert_eq!(out, b"first");
    assert_eq!(fake.api_requests().len(), 1);
}

#[test]
fn a_name_two_accounts_have_picks_neither() {
    let fake = Fake::new(|_, base| {
        let mut s = session(base, json!({}));
        s["accounts"]["a2"]["name"] = json!("someone@example.org");
        reply(s)
    });
    let e = fake.client().account("someone@example.org").unwrap_err();
    assert!(
        matches!(e, Error::NoSuchAccount { matching: 2, .. }),
        "{e:?}"
    );
}
