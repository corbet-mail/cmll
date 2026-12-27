// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! `cmll::signin` against a made-up identity provider on the loopback address.

use crate::fake::{self, Fake, Reply, Request};
use crate::stalwart;
use cmll::signin::{Revocation, Session, SignIn};
use cmll::{Call, Client, Error, Login};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

const SCOPES: [&str; 2] = ["openid", "offline_access"];
/// The server of the sessions that no request is sent to.
const SERVER: &str = "http://127.0.0.1:9";

#[derive(Default)]
struct State {
    serial: u32,
    /// The one refresh token that is good: each use replaces it.
    refresh: String,
    /// What the token endpoint says to the polls of a device code, before it gives tokens.
    polls: VecDeque<&'static str>,
    lifetime: u64,
    interval: u64,
    code_life: u64,
    revoked: Vec<String>,
}

impl State {
    fn tokens(&mut self) -> Value {
        self.serial += 1;
        self.refresh = format!("refresh-secret-{}", self.serial);
        json!({
            "access_token": format!("access-secret-{}", self.serial),
            "token_type": "Bearer",
            "expires_in": self.lifetime,
            "refresh_token": self.refresh,
        })
    }
}

fn form(request: &Request) -> HashMap<String, String> {
    let text = String::from_utf8(request.body.clone()).unwrap();
    let decode = |s: &str| {
        let mut out = Vec::new();
        let mut rest = s.bytes();
        while let Some(b) = rest.next() {
            if b == b'%' {
                let hex = [rest.next().unwrap(), rest.next().unwrap()];
                out.push(u8::from_str_radix(std::str::from_utf8(&hex).unwrap(), 16).unwrap());
            } else {
                out.push(b);
            }
        }
        String::from_utf8(out).unwrap()
    };
    text.split('&')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (decode(k), decode(v)))
        .collect()
}

fn document(base: &str) -> Value {
    json!({
        "issuer": base,
        "device_authorization_endpoint": format!("{base}/device"),
        "token_endpoint": format!("{base}/token"),
        "revocation_endpoint": format!("{base}/revoke"),
    })
}

fn refusal(error: &str) -> Reply {
    Reply::Answer {
        status: 400,
        headers: Vec::new(),
        body: json!({ "error": error }).to_string().into_bytes(),
    }
}

/// What the provider does with a request when a test says nothing else.
fn usual(state: &mut State, request: &Request, base: &str) -> Reply {
    match request.path.as_str() {
        "/.well-known/openid-configuration" => fake::reply(document(base)),
        "/device" => fake::reply(json!({
            "device_code": "device-secret",
            "user_code": "ABCD-EFGH",
            "verification_uri": format!("{base}/verify"),
            "verification_uri_complete": format!("{base}/verify?code=ABCD-EFGH"),
            "expires_in": state.code_life,
            "interval": state.interval,
        })),
        "/token" => {
            let sent = form(request);
            if sent["grant_type"] == "refresh_token" {
                if sent["refresh_token"] != state.refresh {
                    return refusal("invalid_grant");
                }
            } else {
                assert_eq!(sent["device_code"], "device-secret");
                if let Some(error) = state.polls.pop_front() {
                    return refusal(error);
                }
            }
            fake::reply(state.tokens())
        }
        "/revoke" => {
            state.revoked.push(form(request)["token"].clone());
            fake::status(200)
        }
        _ => fake::status(404),
    }
}

struct Idp {
    server: Fake,
    state: Arc<Mutex<State>>,
}

/// A provider; `odd` may answer a request itself (`None`: as usual).
fn provider_with(
    mut odd: impl FnMut(&mut State, &Request, &str) -> Option<Reply> + Send + 'static,
) -> Idp {
    let state = Arc::new(Mutex::new(State {
        lifetime: 3600,
        interval: 1,
        code_life: 60,
        ..State::default()
    }));
    let shared = state.clone();
    let server = Fake::new(move |request, base| {
        let mut state = shared.lock().unwrap();
        odd(&mut state, request, base).unwrap_or_else(|| usual(&mut state, request, base))
    });
    Idp { server, state }
}

fn provider() -> Idp {
    provider_with(|_, _, _| None)
}

impl Idp {
    fn sign_in(&self) -> SignIn {
        SignIn::new(
            &self.server.url,
            "a client&id",
            &SCOPES,
            "http://127.0.0.1:9",
        )
    }

    fn asked(&self, path: &str) -> Vec<Request> {
        let all = self.server.requests();
        all.into_iter().filter(|r| r.path == path).collect()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// A session file as a sign-in leaves it, without the waiting of one. With `valid` 0 the access
    /// token has run out.
    fn signed_in(&self, dir: &Dir, valid: u64) -> Session {
        let tokens = self.state().tokens();
        dir.write(&json!({
            "version": 1,
            "issuer": self.server.url,
            "client_id": "a client&id",
            "server": "http://127.0.0.1:9",
            "refresh_token": tokens["refresh_token"],
            "access_token": tokens["access_token"],
            "issued_at": unix(),
            "expires_at": unix() + valid,
        }));
        Session::open(&dir.file(), SERVER).unwrap()
    }
}

fn unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777
}

/// A folder of one test, removed with it.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("signin-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Dir(path)
    }

    fn file(&self) -> PathBuf {
        self.0.join("state/session.json")
    }

    fn write(&self, value: &Value) {
        let folder = self.0.join("state");
        std::fs::create_dir_all(&folder).unwrap();
        mode(&folder, 0o700);
        std::fs::write(self.file(), value.to_string()).unwrap();
        mode(&self.file(), 0o600);
    }

    fn stored(&self) -> Value {
        serde_json::from_slice(&std::fs::read(self.file()).unwrap()).unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The `Authorization` header a server receives with this login.
fn sent_token(login: &Login, server: &Fake) -> String {
    Client::connect(login).unwrap();
    server
        .requests()
        .last()
        .unwrap()
        .header("authorization")
        .unwrap()
        .to_owned()
}

fn no_secret(text: &str) {
    for secret in [
        "refresh-secret",
        "access-secret",
        "device-secret",
        "127.0.0.1",
    ] {
        assert!(!text.contains(secret), "{text}");
    }
}

#[test]
fn a_sign_in_waits_as_told_and_serves_the_server_it_names() {
    let idp = provider();
    idp.state().polls = ["slow_down", "authorization_pending"].into();
    let mail = Fake::with_session(json!({}), |_| fake::status(404));
    let dir = Dir::new("flow");
    let sign_in = SignIn::new(
        &format!("{}/", idp.server.url),
        "a client&id",
        &SCOPES,
        &mail.url,
    );

    let begun = Instant::now();
    let pending = sign_in.start(&dir.file()).unwrap();
    assert_eq!(pending.code(), "ABCD-EFGH");
    assert_eq!(pending.address(), format!("{}/verify", idp.server.url));
    assert!(
        pending
            .complete_address()
            .unwrap()
            .ends_with("?code=ABCD-EFGH")
    );
    no_secret(&format!("{pending:?}{sign_in:?}"));
    let session = pending.wait().unwrap();
    // 1 s before the first poll, 1 + 5 s before each of the two after `slow_down`.
    assert!(
        begun.elapsed() >= Duration::from_secs(13),
        "{:?}",
        begun.elapsed()
    );
    assert_eq!(idp.asked("/token").len(), 3);
    let asked = form(&idp.asked("/device")[0]);
    assert_eq!(asked["client_id"], "a client&id");
    assert_eq!(asked["scope"], "openid offline_access");

    assert_eq!(mode_of(&dir.file()), 0o600);
    assert_eq!(mode_of(&dir.0.join("state")), 0o700);
    assert_eq!(dir.stored()["refresh_token"], "refresh-secret-1");
    assert_eq!(session.server(), mail.url);
    let login = session.login().unwrap();
    assert_eq!(sent_token(&login, &mail), "Bearer access-secret-1");
    assert_eq!(
        idp.asked("/token").len(),
        3,
        "a token that holds is not renewed"
    );
    no_secret(&format!("{session:?}{login:?}"));

    // Refused by the server before its time: renewed once, and the next program takes the new one.
    let renewed = session.login_after_refusal(&login).unwrap();
    assert_eq!(sent_token(&renewed, &mail), "Bearer access-secret-2");
    let again = session.login_after_refusal(&login).unwrap();
    assert_eq!(sent_token(&again, &mail), "Bearer access-secret-2");
    assert_eq!(idp.asked("/token").len(), 4);

    assert!(matches!(session.sign_out().unwrap(), Revocation::Revoked));
    assert_eq!(idp.state().revoked, ["refresh-secret-2"]);
    assert!(!dir.file().exists());
    assert!(matches!(
        Session::open(&dir.file(), &mail.url),
        Err(Error::NotSignedIn)
    ));
    let nowhere = dir.0.join("none/session.json");
    assert!(matches!(
        Session::open(&nowhere, SERVER),
        Err(Error::NotSignedIn)
    ));
    assert!(!dir.0.join("none").exists());
}

#[test]
fn what_ends_a_sign_in() {
    for (error, said) in [
        ("access_denied", "denied"),
        ("expired_token", "expired"),
        ("invalid_client", "refused: invalid_client"),
        // Whatever else the provider writes is not repeated.
        ("device-secret", "refused: unnamedError"),
    ] {
        let idp = provider();
        idp.state().polls = [error].into();
        let dir = Dir::new(&format!("ends-{error}"));
        let e = idp
            .sign_in()
            .start(&dir.file())
            .unwrap()
            .wait()
            .unwrap_err();
        assert!(e.to_string().contains(said), "{e}");
        no_secret(&format!("{e} {e:?}"));
        assert!(!dir.file().exists());
    }
    // The code runs out here, whatever the provider goes on saying.
    let idp = provider();
    idp.state().polls = ["authorization_pending"; 20].into();
    idp.state().code_life = 3;
    let dir = Dir::new("ends-by-time");
    let e = idp
        .sign_in()
        .start(&dir.file())
        .unwrap()
        .wait()
        .unwrap_err();
    assert!(e.to_string().contains("expired"), "{e}");
    assert!(idp.asked("/token").len() <= 2);
}

#[test]
fn a_poll_that_gets_no_answer_is_followed_by_a_longer_wait() {
    let mut dropped = false;
    let idp = provider_with(move |_, request, _| {
        (request.path == "/token" && !std::mem::replace(&mut dropped, true)).then_some(Reply::Drop)
    });
    let dir = Dir::new("backoff");
    let begun = Instant::now();
    idp.sign_in().start(&dir.file()).unwrap().wait().unwrap();
    assert!(
        begun.elapsed() >= Duration::from_secs(3),
        "{:?}",
        begun.elapsed()
    );
}

#[test]
fn what_is_shown_to_the_person_is_plain_and_on_the_issuer() {
    for (key, value) in [
        ("user_code", "AB\u{1b}[2J"),
        ("user_code", "AB\u{202e}CD"),
        ("verification_uri", "https://elsewhere.example/verify"),
        ("verification_uri", "{base}/verify\u{1b}]0;x\u{7}"),
        ("verification_uri_complete", "{base}@elsewhere.example/"),
    ] {
        let idp = provider_with(move |state, request, base| {
            if request.path != "/device" {
                return None;
            }
            let Reply::Answer { body, .. } = usual(state, request, base) else {
                unreachable!()
            };
            let mut answer: Value = serde_json::from_slice(&body).unwrap();
            answer[key] = value.replace("{base}", base).into();
            Some(fake::reply(answer))
        });
        let dir = Dir::new("shown");
        let e = idp.sign_in().start(&dir.file()).unwrap_err();
        no_secret(&format!("{e}"));
        assert!(!e.to_string().contains('\u{1b}'));
    }
}

#[test]
fn a_discovery_document_cannot_send_a_token_elsewhere() {
    let other = provider();
    let elsewhere = other.server.url.clone();
    let port = elsewhere.rsplit(':').next().unwrap().to_owned();
    for (key, value) in [
        ("issuer", "{other}".to_owned()),
        ("issuer", "{base}/realm".to_owned()),
        ("token_endpoint", "{other}/token".to_owned()),
        ("token_endpoint", "http://127.0.0.1:{port}/token".to_owned()),
        ("token_endpoint", "http://localhost:{own}/token".to_owned()),
        (
            "token_endpoint",
            "http://user@127.0.0.1:{own}/token".to_owned(),
        ),
        ("token_endpoint", "https://127.0.0.1:{own}/token".to_owned()),
        ("device_authorization_endpoint", "{other}/device".to_owned()),
    ] {
        let (elsewhere, port) = (elsewhere.clone(), port.clone());
        let idp = provider_with(move |_, request, base| {
            if request.path != "/.well-known/openid-configuration" {
                return None;
            }
            let own = base.rsplit(':').next().unwrap();
            let mut answer = document(base);
            answer[key] = value
                .replace("{other}", &elsewhere)
                .replace("{base}", base)
                .replace("{port}", &port)
                .replace("{own}", own)
                .into();
            Some(fake::reply(answer))
        });
        let dir = Dir::new("discovery");
        // The token endpoint is only needed once the person has a code.
        let started = idp.sign_in().start(&dir.file());
        let outcome = started.and_then(|p| p.wait());
        assert!(matches!(outcome, Err(Error::Url(_))), "{key}: {outcome:?}");
        assert!(idp.asked("/token").is_empty(), "{key}");

        // The same document at a refresh: the token is not sent.
        let session = idp.signed_in(&dir, 0);
        if key != "device_authorization_endpoint" {
            assert!(matches!(session.login(), Err(Error::Url(_))), "{key}");
            assert!(idp.asked("/token").is_empty(), "{key}");
        }
    }
    assert!(other.server.requests().is_empty());

    let dir = Dir::new("discovery-plain");
    for issuer in [
        "http://id.example.org",
        "http://127.0.0.1:1?x",
        "http://a@127.0.0.1:1",
    ] {
        let sign_in = SignIn::new(issuer, "c", &SCOPES, "http://127.0.0.1:9");
        assert!(
            matches!(sign_in.start(&dir.file()), Err(Error::Url(_))),
            "{issuer}"
        );
    }
    let sign_in = SignIn::new(&other.server.url, "c", &SCOPES, "http://mail.example.org");
    assert!(matches!(sign_in.start(&dir.file()), Err(Error::Url(_))));
}

#[test]
fn no_redirect_is_followed() {
    let other = provider();
    for path in ["/.well-known/openid-configuration", "/token"] {
        let elsewhere = other.server.url.clone();
        let idp = provider_with(move |_, request, _| {
            (request.path == path)
                .then(|| fake::header(307, "Location", format!("{elsewhere}{path}")))
        });
        let dir = Dir::new("redirect");
        let session = idp.signed_in(&dir, 0);
        let e = session.login().unwrap_err();
        assert!(matches!(e, Error::Status { status: 307, .. }), "{e}");
    }
    assert!(other.server.requests().is_empty());
}

#[test]
fn a_provider_that_does_not_end_is_not_waited_for() {
    let answers: [fn() -> Reply; 3] = [
        || Reply::Stall(Duration::from_secs(20)),
        || Reply::Endless,
        || fake::body(vec![b' '; 100 << 20]),
    ];
    for (i, answer) in answers.into_iter().enumerate() {
        for path in ["/.well-known/openid-configuration", "/token"] {
            let idp = provider_with(move |_, request, _| (request.path == path).then(answer));
            let dir = Dir::new(&format!("endless-{i}"));
            let session = idp.signed_in(&dir, 0).timeout(Duration::from_secs(2));
            let before = dir.stored();
            let begun = Instant::now();
            let e = session.login().unwrap_err();
            assert!(begun.elapsed() < Duration::from_secs(10), "{e}");
            assert!(
                matches!(e, Error::Timeout | Error::TooLarge { .. }),
                "{i} {path}: {e}"
            );
            assert_eq!(dir.stored(), before);
        }
    }
}

#[test]
fn what_a_refresh_answer_does_to_the_file() {
    let odd: Arc<Mutex<Option<Reply>>> = Arc::default();
    let next = odd.clone();
    let idp = provider_with(move |_, request, _| {
        if request.path == "/token" {
            next.lock().unwrap().take()
        } else {
            None
        }
    });
    let dir = Dir::new("refresh");
    let session = idp.signed_in(&dir, 59);
    let before = dir.stored();
    for reply in [
        fake::status(500),
        fake::body("<html>"),
        refusal("invalid_client"),
    ] {
        *odd.lock().unwrap() = Some(reply);
        let e = session.login().unwrap_err();
        no_secret(&format!("{e} {e:?}"));
        assert_eq!(dir.stored(), before, "{e}");
    }
    // No new refresh token: the old one stays.
    *odd.lock().unwrap() = Some(fake::reply(
        json!({"access_token": "a", "expires_in": 3600}),
    ));
    session.login().unwrap();
    assert_eq!(dir.stored()["refresh_token"], before["refresh_token"]);
    // A new refresh token beside an access token that is not usable is kept all the same.
    let session = idp.signed_in(&dir, 0);
    *odd.lock().unwrap() = Some(fake::reply(
        json!({"refresh_token": "kept", "access_token": "a b", "expires_in": 3600}),
    ));
    assert!(matches!(session.login(), Err(Error::Protocol(_))));
    assert_eq!(dir.stored()["refresh_token"], "kept");
    assert_eq!(dir.stored()["access_token"], "");
}

#[test]
fn an_answer_lost_after_the_token_was_replaced_needs_a_new_sign_in() {
    let mut lost = false;
    let idp = provider_with(move |state, request, _| {
        (request.path == "/token" && !std::mem::replace(&mut lost, true)).then(|| {
            state.tokens();
            Reply::Drop
        })
    });
    let dir = Dir::new("lost");
    let session = idp.signed_in(&dir, 0);
    let before = dir.stored();
    assert!(matches!(session.login(), Err(Error::Transport(_))));
    assert_eq!(idp.asked("/token").len(), 1, "a refresh is never repeated");
    assert_eq!(dir.stored(), before);
    let e = session.login().unwrap_err();
    assert!(matches!(e, Error::SignInAgain), "{e}");
    assert_eq!(e.to_string(), "the sign-in has ended: sign in again");
    assert!(!dir.file().exists());
    assert!(matches!(session.login(), Err(Error::NotSignedIn)));
}

#[test]
fn a_clock_that_went_back_renews() {
    let idp = provider();
    let dir = Dir::new("clock");
    let session = idp.signed_in(&dir, 3600);
    let mut stored = dir.stored();
    stored["issued_at"] = (unix() + 7200).into();
    stored["expires_at"] = (unix() + 10_800).into();
    dir.write(&stored);
    session.login().unwrap();
    assert_eq!(idp.asked("/token").len(), 1);
}

#[test]
fn sign_out_removes_the_file_whatever_the_provider_does() {
    let dir = Dir::new("sign-out");
    let without = provider_with(|_, request, base| {
        (request.path == "/.well-known/openid-configuration").then(|| {
            let mut answer = document(base);
            answer["revocation_endpoint"] = Value::Null;
            fake::reply(answer)
        })
    });
    let outcome = without.signed_in(&dir, 0).sign_out().unwrap();
    assert!(matches!(outcome, Revocation::NotOffered));
    assert!(!dir.file().exists());

    let down = provider_with(|_, _, _| Some(fake::status(503)));
    let outcome = down.signed_in(&dir, 0).sign_out().unwrap();
    assert!(matches!(outcome, Revocation::Failed(_)), "{outcome:?}");
    assert!(!dir.file().exists());
}

#[test]
fn a_file_or_folder_that_others_could_have_read_or_changed_is_refused() {
    let idp = provider();
    let dir = Dir::new("modes");
    let session = idp.signed_in(&dir, 3600);
    let (file, folder) = (dir.file(), dir.0.join("state"));
    let refused = |what: &str| {
        let e = session.login().unwrap_err();
        assert!(matches!(e, Error::SessionFile(_)), "{what}: {e}");
        no_secret(&e.to_string());
        assert!(Session::open(&file, SERVER).is_err(), "{what}");
    };
    mode(&file, 0o640);
    refused("group");
    mode(&file, 0o604);
    refused("others");
    mode(&file, 0o600);
    mode(&folder, 0o750);
    refused("folder");
    assert!(
        idp.sign_in().start(&file).is_err(),
        "nothing is asked for it"
    );
    assert!(idp.asked("/device").is_empty());
    mode(&folder, 0o700);

    let aside = folder.join("aside");
    std::fs::rename(&file, &aside).unwrap();
    std::os::unix::fs::symlink(&aside, &file).unwrap();
    refused("a link in its place");
    std::fs::remove_file(&file).unwrap();
    std::fs::hard_link(&aside, &file).unwrap();
    refused("a second name");
    std::fs::remove_file(&file).unwrap();
    std::fs::rename(&aside, &file).unwrap();

    let link = dir.0.join("link");
    std::os::unix::fs::symlink(&folder, &link).unwrap();
    let through = link.join("session.json");
    assert!(matches!(
        Session::open(&through, SERVER),
        Err(Error::SessionFile(_))
    ));

    // A folder that cannot be written to is found before the refresh token is spent. Not so for
    // root, who can write to it.
    let session = idp.signed_in(&dir, 0);
    mode(&folder, 0o500);
    if std::fs::write(folder.join("probe"), "").is_err() {
        assert!(matches!(session.login(), Err(Error::SessionFile(_))));
        assert!(idp.asked("/token").is_empty());
    }
    mode(&folder, 0o700);

    std::fs::write(&file, "{\"refresh_token\": \"refresh-secret").unwrap();
    let e = session.login().unwrap_err();
    assert!(matches!(e, Error::SessionFile(_)), "{e}");
    no_secret(&e.to_string());
}

/// What the other program of the two tests below does; nothing in a normal run.
#[test]
fn another_program_signs_in_with_the_same_file() {
    let Some(file) = std::env::var_os("CMLL_TEST_SESSION") else {
        return;
    };
    let session = Session::open(Path::new(&file), SERVER).unwrap();
    session.login().unwrap();
}

fn another_program(file: &Path) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "signin::another_program_signs_in_with_the_same_file",
        ])
        .env("CMLL_TEST_SESSION", file)
        .stdout(Stdio::null())
        .spawn()
        .unwrap()
}

#[test]
fn programs_that_refresh_at_once_refresh_once() {
    let idp = provider_with(|_, request, _| {
        if request.path == "/token" {
            // Long enough for the others to arrive at the lock.
            std::thread::sleep(Duration::from_millis(500));
        }
        None
    });
    let dir = Dir::new("together");
    let session = idp.signed_in(&dir, 0);
    let mut others: Vec<Child> = (0..3).map(|_| another_program(&dir.file())).collect();
    std::thread::scope(|scope| {
        for _ in 0..3 {
            scope.spawn(|| session.login().unwrap());
        }
    });
    for other in &mut others {
        assert!(other.wait().unwrap().success());
    }
    assert_eq!(idp.asked("/token").len(), 1);
    assert_eq!(dir.stored()["refresh_token"], "refresh-secret-2");
}

#[test]
fn a_program_killed_before_it_wrote_leaves_a_whole_file() {
    let (arrived, wait) = mpsc::channel();
    let mut first = true;
    let idp = provider_with(move |state, request, _| {
        (request.path == "/token" && std::mem::replace(&mut first, false)).then(|| {
            state.tokens();
            arrived.send(()).unwrap();
            Reply::Stall(Duration::from_secs(5))
        })
    });
    let dir = Dir::new("killed");
    let session = idp.signed_in(&dir, 0);
    let before = dir.stored();
    let mut other = another_program(&dir.file());
    let seen = wait.recv_timeout(Duration::from_secs(60));
    other.kill().unwrap();
    other.wait().unwrap();
    seen.unwrap();
    assert_eq!(dir.stored(), before);
    // Its lock went with it, what it left behind is cleared, and the old token is used up.
    assert!(matches!(session.login(), Err(Error::SignInAgain)));
    assert!(!dir.file().with_extension("json.new").exists());
}

/// The claim of the whole module against the real engine: a mail server whose directory is the
/// provider takes the access token of a session, and the one of a refresh.
#[test]
fn the_mail_server_takes_the_token_of_a_session() {
    use base64::Engine as _;
    use rcgen::{KeyPair, PublicKeyData as _, SigningKey as _};

    let Some(tools) = stalwart::tools("the_mail_server_takes_the_token_of_a_session") else {
        return;
    };
    let part = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let jwks = json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA",
        "kid": "k", "x": part(key.der_bytes())}]});
    let person = stalwart::Server::address("one");
    let claims =
        json!({"sub": "one", "mailbox": person, "email": person, "preferred_username": person});

    let user = claims.clone();
    let idp = provider_with(move |state, request, base| match request.path.as_str() {
        "/.well-known/openid-configuration" => {
            let mut answer = document(base);
            answer["authorization_endpoint"] = format!("{base}/authorize").into();
            answer["jwks_uri"] = format!("{base}/jwks").into();
            answer["userinfo_endpoint"] = format!("{base}/userinfo").into();
            answer["response_types_supported"] = json!(["code"]);
            answer["subject_types_supported"] = json!(["public"]);
            answer["id_token_signing_alg_values_supported"] = json!(["EdDSA"]);
            Some(fake::reply(answer))
        }
        "/jwks" => Some(fake::reply(jwks.clone())),
        "/userinfo" => Some(fake::reply(user.clone())),
        "/token" => {
            let mut answer = state.tokens();
            let mut body = claims.clone();
            body["iss"] = base.into();
            body["aud"] = json!(["cmll-test"]);
            body["iat"] = unix().into();
            body["exp"] = (unix() + 3600).into();
            body["jti"] = state.serial.into();
            body["scope"] = "openid offline_access".into();
            let signed = format!(
                "{}.{}",
                part(br#"{"alg":"EdDSA","typ":"at+jwt","kid":"k"}"#),
                part(body.to_string().as_bytes())
            );
            let signature = key.sign(signed.as_bytes()).unwrap();
            answer["access_token"] = format!("{signed}.{}", part(&signature)).into();
            Some(fake::reply(answer))
        }
        _ => None,
    });

    let server = stalwart::Server::start(&tools, "");
    let admin = Client::connect(&server.admin()).unwrap();
    let set = |method: &str, args: Value| {
        let using = [cmll::capability::CORE, cmll::capability::STALWART];
        let answers = admin.call(&using, &[Call::new(method, args, "c")]).unwrap();
        let answer = answers[0].result().unwrap().clone();
        for refused in ["notCreated", "notUpdated"] {
            assert!(
                answer[refused].as_object().is_none_or(|o| o.is_empty()),
                "{answer}"
            );
        }
        answer
    };
    let made = set(
        "x:Directory/set",
        json!({"create": {"d": {
            "@type": "Oidc", "description": "made up", "issuerUrl": idp.server.url,
            "acceptedAudiences": {"cmll-test": true}, "claimUsername": "mailbox",
            "opaqueTokenValidation": "none", "skipAudienceValidation": false,
            "unscopedTokens": "interoperable", "allowIdTokenClaims": false,
            "allowInvalidCerts": false, "trustedProvider": false, "lenientIssuerMatch": false
        }}}),
    );
    let id = made["created"]["d"]["id"].as_str().unwrap().to_owned();
    set(
        "x:Authentication/set",
        json!({"update": {"singleton": {"directoryId": id}}}),
    );
    set(
        "x:Action/set",
        json!({"create": {"r": {"@type": "ReloadSettings"}}}),
    );
    set(
        "x:Action/set",
        json!({"create": {"c": {"@type": "InvalidateCaches"}}}),
    );

    let dir = Dir::new("real");
    let sign_in = SignIn::new(&idp.server.url, "cmll-test", &SCOPES, &server.url());
    let session = sign_in.start(&dir.file()).unwrap().wait().unwrap();
    let login = session.login().unwrap();
    let client = Client::connect(&login).unwrap().read_only();
    client.account(&person).unwrap();
    let renewed = session.login_after_refusal(&login).unwrap();
    Client::connect(&renewed).unwrap().account(&person).unwrap();
    // Not anything goes: a token it did not sign is refused.
    let wrong = Login::bearer(&server.url(), cmll::Secret::new("access-secret-0"));
    assert!(matches!(
        Client::connect(&wrong),
        Err(Error::Unauthorized { .. })
    ));
}

#[test]
fn faults_of_the_provider_while_polling_are_waited_out() {
    let polls: Arc<Mutex<Vec<Instant>>> = Arc::default();
    let seen = polls.clone();
    let idp = provider_with(move |_, request, _| {
        if request.path != "/token" {
            return None;
        }
        let mut seen = seen.lock().unwrap();
        seen.push(Instant::now());
        match seen.len() {
            1 => Some(fake::status(502)),
            2 => Some(Reply::Drop),
            3 => Some(refusal("authorization_pending")),
            _ => None,
        }
    });
    let dir = Dir::new("faults");
    idp.sign_in().start(&dir.file()).unwrap().wait().unwrap();
    let polls = polls.lock().unwrap();
    assert_eq!(polls.len(), 4);
    assert!(polls[2] - polls[1] >= Duration::from_secs(4));
    // Back to the provider's interval after an answer.
    assert!(polls[3] - polls[2] < Duration::from_secs(4));
}

fn new_file(dir: &Dir) -> PathBuf {
    dir.file().with_extension("json.new")
}

/// A new file as a write leaves it that was synced and not renamed.
fn left_behind(dir: &Dir, serial: u64, token: &str) -> Value {
    let mut stored = dir.stored();
    stored["serial"] = serial.into();
    stored["refresh_token"] = token.into();
    stored["access_token"] = token.into();
    std::fs::write(new_file(dir), stored.to_string()).unwrap();
    mode(&new_file(dir), 0o600);
    stored
}

#[test]
fn a_new_token_that_could_not_be_renamed_is_taken_over() {
    let dir = Dir::new("rename");
    let file = dir.file();
    let idp = provider_with(move |_, request, _| {
        if request.path == "/token" {
            // Nothing can be renamed over a folder.
            std::fs::remove_file(&file).unwrap();
            std::fs::create_dir(&file).unwrap();
        }
        None
    });
    let session = idp.signed_in(&dir, 0);
    let before = dir.stored();
    let e = session.login().unwrap_err();
    assert!(matches!(e, Error::SessionFile(_)), "{e}");
    assert!(session.login().is_err());
    assert!(new_file(&dir).exists(), "the only copy of the new token");
    std::fs::remove_dir(dir.file()).unwrap();
    dir.write(&before);
    session.login().unwrap();
    assert_eq!(dir.stored()["refresh_token"], "refresh-secret-2");
    assert_eq!(idp.asked("/token").len(), 1);
    assert!(!new_file(&dir).exists());
}

#[test]
fn a_new_file_left_behind_is_taken_only_if_whole_private_and_newer() {
    let idp = provider();
    let dir = Dir::new("behind");
    let session = idp.signed_in(&dir, 3600);
    let mut current = dir.stored();
    current["serial"] = 5.into();
    dir.write(&current);
    let kept = |what: &str| {
        session.login().unwrap();
        assert_eq!(dir.stored(), current, "{what}");
        assert!(std::fs::symlink_metadata(new_file(&dir)).is_err(), "{what}");
    };

    left_behind(&dir, 4, "older");
    kept("older");
    left_behind(&dir, 5, "as old");
    kept("as old");
    let whole = left_behind(&dir, 6, "unfinished").to_string();
    std::fs::write(new_file(&dir), &whole[..whole.len() - 1]).unwrap();
    kept("unfinished");
    std::fs::write(new_file(&dir), [b' '; 100]).unwrap();
    kept("only tried");
    left_behind(&dir, 6, "open");
    mode(&new_file(&dir), 0o640);
    kept("others can read it");
    let aside = dir.0.join("state/aside");
    left_behind(&dir, 6, "linked");
    std::fs::rename(new_file(&dir), &aside).unwrap();
    std::os::unix::fs::symlink(&aside, new_file(&dir)).unwrap();
    kept("a link");
    std::fs::hard_link(&aside, new_file(&dir)).unwrap();
    kept("a second name");

    // As a kill between the sync and the rename leaves it.
    let newer = left_behind(&dir, 6, "newer");
    let again = Session::open(&dir.file(), SERVER).unwrap();
    assert_eq!(dir.stored(), newer);
    again.login().unwrap();
    assert!(!new_file(&dir).exists());
    assert!(idp.asked("/token").is_empty());

    // A sign-in that could not be renamed is not lost to the next one, which revokes it.
    left_behind(&dir, 7, "newest");
    idp.sign_in().start(&dir.file()).unwrap().wait().unwrap();
    assert_eq!(idp.state().revoked, ["newest"]);
}

#[test]
fn a_new_sign_in_revokes_the_token_it_replaces() {
    let idp = provider();
    let dir = Dir::new("replaced");
    idp.signed_in(&dir, 3600);
    idp.sign_in().start(&dir.file()).unwrap().wait().unwrap();
    assert_eq!(idp.state().revoked, ["refresh-secret-1"]);
    assert_eq!(dir.stored()["refresh_token"], "refresh-secret-2");
    assert_eq!(dir.stored()["serial"], 1);
}

#[test]
fn a_refused_token_does_not_remove_a_file_that_holds_another() {
    let dir = Dir::new("changed");
    let file = dir.file();
    let idp = provider_with(move |_, request, _| {
        (request.path == "/token").then(|| {
            let text = std::fs::read_to_string(&file).unwrap();
            std::fs::write(&file, text.replace("refresh-secret-1", "another")).unwrap();
            refusal("invalid_grant")
        })
    });
    let session = idp.signed_in(&dir, 0);
    let e = session.login().unwrap_err();
    assert!(matches!(e, Error::SessionFile(_)), "{e}");
    assert_eq!(dir.stored()["refresh_token"], "another");
}

#[test]
fn an_open_session_does_not_follow_the_file_elsewhere() {
    let idp = provider();
    let dir = Dir::new("elsewhere");
    idp.signed_in(&dir, 3600);
    let mut stored = dir.stored();
    stored["subject"] = "one".into();
    dir.write(&stored);
    for other in ["http://127.0.0.1:10", "http://127.0.0.1:9/path"] {
        let e = Session::open(&dir.file(), other).err().unwrap();
        assert!(matches!(e, Error::SessionFile(_)), "{e}");
    }
    let session = Session::open(&dir.file(), "http://127.0.0.1:9/").unwrap();
    let issuer = stored["issuer"].as_str().unwrap();
    let client = stored["client_id"].as_str().unwrap();
    for (issuer, client, fits) in [
        (issuer.to_owned(), client, true),
        (format!("{issuer}/"), client, true),
        (issuer.to_owned(), "another", false),
        ("http://127.0.0.1:10".to_owned(), client, false),
    ] {
        match session.clone().only_for(&issuer, client) {
            Ok(_) => assert!(fits, "{issuer} {client}"),
            Err(e) => {
                assert!(!fits, "{e}");
                assert!(matches!(e, Error::SessionFile(_)), "{e}");
            }
        }
    }
    for (key, value) in [
        ("server", json!("http://127.0.0.1:10")),
        ("issuer", json!("http://127.0.0.1:10")),
        ("client_id", json!("another")),
        ("subject", json!("two")),
        ("subject", Value::Null),
    ] {
        let mut changed = stored.clone();
        changed[key] = value;
        dir.write(&changed);
        let e = session.login().err().unwrap();
        assert!(matches!(e, Error::SessionFile(_)), "{key}: {e}");
        no_secret(&e.to_string());
        assert!(session.clone().sign_out().is_err(), "{key}");
        assert_eq!(dir.stored(), changed, "{key}");
        assert_eq!(session.server(), SERVER);
    }
    assert!(idp.server.requests().is_empty());
}

#[test]
fn a_refresh_that_answers_for_another_person_is_refused() {
    use base64::Engine as _;
    let who: Arc<Mutex<&str>> = Arc::new(Mutex::new("one"));
    let named = who.clone();
    let idp = provider_with(move |state, request, _| {
        (request.path == "/token").then(|| {
            let claims = json!({ "sub": *named.lock().unwrap() }).to_string();
            let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims);
            let mut answer = state.tokens();
            answer["id_token"] = format!("e30.{claims}.sig").into();
            fake::reply(answer)
        })
    });
    let dir = Dir::new("person");
    let session = idp.sign_in().start(&dir.file()).unwrap().wait().unwrap();
    assert_eq!(dir.stored()["subject"], "one");
    let login = session.login().unwrap();
    session.login_after_refusal(&login).unwrap();
    let before = dir.stored();
    *who.lock().unwrap() = "two";
    let login = session.login().unwrap();
    let e = session.login_after_refusal(&login).unwrap_err();
    assert!(e.to_string().contains("another person"), "{e}");
    assert_eq!(dir.stored(), before);
}
