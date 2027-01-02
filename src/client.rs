// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The session, the transport and the plain method call.

use crate::error::{Error, MethodError, Result, kind_word};
use crate::login::{Credential, Login};
use crate::origin::{self, Origin};
use base64::Engine as _;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::fmt;
use std::io::Read as _;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use ureq::Body;
use ureq::http::{self, header};

const USER_AGENT: &str = concat!("cmll/", env!("CARGO_PKG_VERSION"));
/// A server that asks for a longer wait than this is not waited for.
const LONGEST_WAIT: Duration = Duration::from_secs(120);
const SESSION_LIMIT: u64 = 4 * 1024 * 1024;

/// The id of an account in the session.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AccountId(String);

impl AccountId {
    /// For an id that was not taken from the session.
    pub fn new(id: impl Into<String>) -> AccountId {
        AccountId(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// An account as the session lists it.
#[derive(Clone)]
pub struct Account {
    pub id: AccountId,
    /// Usually an address: private data.
    pub name: String,
    pub is_personal: bool,
    pub is_read_only: bool,
    /// The capabilities of this account.
    pub capabilities: Vec<String>,
}

impl fmt::Debug for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Account")
            .field("id", &self.id)
            .field("is_read_only", &self.is_read_only)
            .finish_non_exhaustive()
    }
}

/// The limits the server states in its session (RFC 8620 section 2).
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_objects_in_get: usize,
    pub max_objects_in_set: usize,
    pub max_calls_in_request: usize,
    pub max_size_request: usize,
    pub max_size_upload: u64,
    /// Uploads the server takes at the same time from one login.
    pub max_concurrent_upload: usize,
}

/// One method call of a request.
#[derive(Clone)]
pub struct Call {
    pub method: String,
    pub args: Value,
    pub id: String,
}

impl Call {
    pub fn new(method: impl Into<String>, args: Value, id: impl Into<String>) -> Call {
        Call {
            method: method.into(),
            args,
            id: id.into(),
        }
    }
}

/// One answer. Its arguments are only reachable through [`Response::result`], so that an error is
/// never read as an empty answer.
#[derive(Clone)]
pub struct Response {
    name: String,
    args: Value,
    id: String,
    /// The method that was called under this id.
    asked: String,
}

impl Response {
    /// The method name of the answer, `error` for a refused call.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The id of the call this answers.
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn result(&self) -> Result<&Value> {
        if self.name != "error" {
            return Ok(&self.args);
        }
        Err(self.error())
    }

    pub fn into_result(self) -> Result<Value> {
        if self.name != "error" {
            return Ok(self.args);
        }
        Err(self.error())
    }

    fn error(&self) -> Error {
        let kind = kind_word(self.args["type"].as_str());
        if kind == "stateMismatch" {
            return Error::StateMismatch {
                method: self.asked.clone(),
            };
        }
        Error::Method(MethodError {
            method: self.asked.clone(),
            kind,
            description: self.args["description"].as_str().map(str::to_owned),
        })
    }
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("id", &self.id)
            .field("refused", &(self.name == "error"))
            .finish_non_exhaustive()
    }
}

/// Whether a method only reads.
pub(crate) fn only_reads(method: &str) -> bool {
    method == "Core/echo"
        || method.split_once('/').is_some_and(|(_, verb)| {
            matches!(
                verb,
                "get" | "query" | "changes" | "queryChanges" | "lookup" | "parse"
            )
        })
}

/// A blocking JMAP client with one login.
pub struct Client {
    pub(crate) agent: ureq::Agent,
    pub(crate) authorization: String,
    origin: Origin,
    keep_origin: bool,
    api_url: String,
    pub(crate) download_url: String,
    pub(crate) upload_url: String,
    /// The template of the event stream; empty where the server names none the login may go to.
    pub(crate) event_url: String,
    accounts: Vec<Account>,
    capabilities: Vec<String>,
    limits: Limits,
    max_answer: u64,
    retries: u32,
    retry_delay: Duration,
    pub(crate) read_only: bool,
}

pub(crate) enum Failure {
    /// Worth another try if the request only reads; with the wait the server asked for.
    Again(Error, Option<Duration>),
    Fatal(Error),
}

/// What one request sends.
#[derive(Clone, Copy)]
pub(crate) enum Send<'a> {
    Get,
    Post {
        content_type: &'a str,
        body: &'a [u8],
    },
}

pub(crate) fn transport(e: ureq::Error) -> Failure {
    match e {
        ureq::Error::Timeout(_) => Failure::Fatal(Error::Timeout),
        ureq::Error::Io(io) if io.kind() == std::io::ErrorKind::TimedOut => {
            Failure::Fatal(Error::Timeout)
        }
        ureq::Error::Io(io) => Failure::Again(Error::Transport(io.to_string()), None),
        ureq::Error::ConnectionFailed => {
            Failure::Again(Error::Transport("no connection".into()), None)
        }
        ureq::Error::HostNotFound => Failure::Fatal(Error::Transport("host not found".into())),
        ureq::Error::Protocol(p) => Failure::Again(Error::Transport(p.to_string()), None),
        ureq::Error::Rustls(t) => Failure::Fatal(Error::Transport(format!("TLS: {t}"))),
        // The other variants may quote the address or a header.
        _ => Failure::Fatal(Error::Transport("the request could not be made".into())),
    }
}

pub(crate) fn read_failure(e: std::io::Error) -> Failure {
    match ureq::Error::from(e) {
        ureq::Error::Timeout(_) => Failure::Fatal(Error::Timeout),
        other => transport(other),
    }
}

pub(crate) fn retry_after(headers: &http::HeaderMap) -> Option<Duration> {
    let value = headers.get(header::RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(seconds) = value.parse() {
        return Some(Duration::from_secs(seconds));
    }
    let at = httpdate::parse_http_date(value).ok()?;
    Some(at.duration_since(SystemTime::now()).unwrap_or_default())
}

/// Reads at most `limit` bytes; more is an error.
pub(crate) fn read_limited(body: Body, limit: u64) -> std::result::Result<Vec<u8>, Failure> {
    let mut out = Vec::new();
    body.into_reader()
        .take(limit.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(read_failure)?;
    if out.len() as u64 > limit {
        return Err(Failure::Fatal(Error::TooLarge { limit }));
    }
    Ok(out)
}

fn status_error(status: u16, body: Body) -> Error {
    if status == 401 || status == 403 {
        return Error::Unauthorized { status };
    }
    let problem = read_limited(body, 64 * 1024)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| v["type"].as_str().map(|t| kind_word(Some(t))));
    Error::Status {
        status,
        problem,
        retry_after: None,
    }
}

// Marked deprecated for lacking post-quantum key exchange; the alternative does not link statically.
#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn tls_roots(ca_pem: Option<&[u8]>) -> Result<ureq::tls::RootCerts> {
    use ureq::tls::{Certificate, PemItem, RootCerts, parse_pem};
    if let Some(pem) = ca_pem {
        let mut certs: Vec<Certificate<'static>> = Vec::new();
        for item in parse_pem(pem) {
            match item {
                Ok(PemItem::Certificate(c)) => certs.push(c),
                Ok(_) => {}
                Err(_) => return Err(Error::Login("the CA file is not PEM".into())),
            }
        }
        if certs.is_empty() {
            return Err(Error::Login("the CA file holds no certificate".into()));
        }
        return Ok(RootCerts::new_with_certs(&certs));
    }
    let system: Vec<Certificate<'static>> = rustls_native_certs::load_native_certs()
        .certs
        .iter()
        .map(|c| Certificate::from_der(c.as_ref()).to_owned())
        .collect();
    Ok(if system.is_empty() {
        RootCerts::WebPki
    } else {
        RootCerts::new_with_certs(&system)
    })
}

impl From<Failure> for Error {
    fn from(failure: Failure) -> Error {
        match failure {
            Failure::Again(e, _) | Failure::Fatal(e) => e,
        }
    }
}

/// The HTTP client of everything that carries a secret: no redirect is followed by it, no proxy taken.
pub(crate) fn agent(ca_pem: Option<&[u8]>, timeout: Duration) -> Result<ureq::Agent> {
    Ok(ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .user_agent(USER_AGENT)
        // Statuses and redirects are judged here.
        .http_status_as_error(false)
        .max_redirects(0)
        .max_redirects_will_error(false)
        // A proxy from the environment would see the login of a plain http loopback request.
        .proxy(None)
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .unversioned_rustls_crypto_provider(ring_provider())
                .root_certs(tls_roots(ca_pem)?)
                .build(),
        )
        .build()
        .into())
}

impl Client {
    /// Opens the session.
    pub fn connect(login: &Login) -> Result<Client> {
        let given = login.url.trim_end_matches('/');
        let (origin, path) = origin::split(given)?;
        let session_url = if path.is_empty() {
            format!("{given}/.well-known/jmap")
        } else {
            login.url.clone()
        };
        let authorization = match &login.credential {
            Credential::Basic { user, password } => {
                if user.contains(':') {
                    return Err(Error::Login("a user name cannot hold a colon".into()));
                }
                let pair = format!("{user}:{}", password.expose());
                format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode(pair)
                )
            }
            Credential::Bearer(token) => {
                if !token.expose().bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(Error::Login("the token holds spaces or controls".into()));
                }
                format!("Bearer {}", token.expose())
            }
        };
        let agent = agent(login.ca_pem.as_deref(), login.timeout)?;
        let mut client = Client {
            agent,
            authorization,
            origin,
            keep_origin: login.keep_origin,
            api_url: String::new(),
            download_url: String::new(),
            upload_url: String::new(),
            event_url: String::new(),
            accounts: Vec::new(),
            capabilities: Vec::new(),
            limits: Limits {
                max_objects_in_get: 500,
                max_objects_in_set: 500,
                max_calls_in_request: 16,
                max_size_request: 10_000_000,
                max_size_upload: 50_000_000,
                max_concurrent_upload: 4,
            },
            max_answer: login.max_answer,
            retries: login.retries,
            retry_delay: login.retry_delay,
            read_only: false,
        };
        let session = client.exchange(&session_url, Send::Get, true, SESSION_LIMIT)?;
        client.read_session(&session)?;
        Ok(client)
    }

    fn read_session(&mut self, raw: &[u8]) -> Result<()> {
        let session: Value = serde_json::from_slice(raw)
            .map_err(|_| Error::Protocol("the session is not JSON".into()))?;
        let named = |key: &str| -> Result<String> {
            let url = session[key]
                .as_str()
                .ok_or_else(|| Error::Protocol(format!("the session names no {key}")))?;
            origin::follow(&self.origin, url, self.keep_origin)
        };
        self.api_url = named("apiUrl")?;
        self.download_url = named("downloadUrl")?;
        self.upload_url = named("uploadUrl")?;
        // Without it a watch asks instead of listening, so it is never a reason to fail.
        self.event_url = named("eventSourceUrl").unwrap_or_default();
        let capabilities = session["capabilities"]
            .as_object()
            .ok_or_else(|| Error::Protocol("the session lists no capabilities".into()))?;
        self.capabilities = capabilities.keys().cloned().collect();
        let core = &session["capabilities"][crate::capability::CORE];
        let number = |key: &str, default: usize| {
            core[key]
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(default)
                .max(1)
        };
        let l = self.limits;
        self.limits = Limits {
            max_objects_in_get: number("maxObjectsInGet", l.max_objects_in_get),
            max_objects_in_set: number("maxObjectsInSet", l.max_objects_in_set),
            max_calls_in_request: number("maxCallsInRequest", l.max_calls_in_request),
            max_size_request: number("maxSizeRequest", l.max_size_request),
            max_size_upload: core["maxSizeUpload"].as_u64().unwrap_or(l.max_size_upload),
            max_concurrent_upload: number("maxConcurrentUpload", l.max_concurrent_upload),
        };
        let accounts = session["accounts"]
            .as_object()
            .ok_or_else(|| Error::Protocol("the session lists no accounts".into()))?;
        self.accounts = accounts
            .iter()
            .map(|(id, a)| Account {
                id: AccountId(id.clone()),
                name: a["name"].as_str().unwrap_or_default().to_owned(),
                is_personal: a["isPersonal"].as_bool().unwrap_or(false),
                is_read_only: a["isReadOnly"].as_bool().unwrap_or(false),
                capabilities: a["accountCapabilities"]
                    .as_object()
                    .map(|c| c.keys().cloned().collect())
                    .unwrap_or_default(),
            })
            .collect();
        Ok(())
    }

    /// From now on, every method that could change something is refused before it is sent.
    pub fn read_only(mut self) -> Client {
        self.read_only = true;
        self
    }

    pub fn accounts(&self) -> &[Account] {
        &self.accounts
    }

    /// The account of this name in the session.
    pub fn account(&self, name: &str) -> Result<AccountId> {
        let mut matching = self.accounts.iter().filter(|a| a.name == name);
        match (matching.next(), matching.next()) {
            (Some(a), None) => Ok(a.id.clone()),
            (first, _) => Err(Error::NoSuchAccount {
                listed: self.accounts.len(),
                matching: if first.is_some() {
                    2 + matching.count()
                } else {
                    0
                },
            }),
        }
    }

    /// The capabilities of the server.
    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// One request with these calls; the answers in the server's order, refused calls among them (see
    /// [`Response::result`]). Every call id has at least one answer. The request is not split: a `#`
    /// back reference only works within one.
    pub fn call(&self, using: &[&str], calls: &[Call]) -> Result<Vec<Response>> {
        let mut ids = HashSet::new();
        for c in calls {
            if self.read_only && !only_reads(&c.method) {
                return Err(Error::ReadOnly {
                    method: c.method.clone(),
                });
            }
            if !ids.insert(c.id.as_str()) {
                return Err(Error::Limit("two calls have the same id".into()));
            }
        }
        if calls.len() > self.limits.max_calls_in_request {
            return Err(Error::Limit(format!(
                "{} calls in one request, the server takes {}",
                calls.len(),
                self.limits.max_calls_in_request
            )));
        }
        let list: Vec<Value> = calls
            .iter()
            .map(|c| json!([c.method, c.args, c.id]))
            .collect();
        let body = json!({ "using": using, "methodCalls": list }).to_string();
        if body.len() > self.limits.max_size_request {
            return Err(Error::Limit(format!(
                "a request of {} bytes, the server takes {}",
                body.len(),
                self.limits.max_size_request
            )));
        }
        let repeatable = calls.iter().all(|c| only_reads(&c.method));
        let raw = self.exchange(
            &self.api_url,
            Send::Post {
                content_type: "application/json",
                body: body.as_bytes(),
            },
            repeatable,
            self.max_answer,
        )?;
        let answer: Value = serde_json::from_slice(&raw)
            .map_err(|_| Error::Protocol("the answer is not JSON".into()))?;
        let answers = answer["methodResponses"]
            .as_array()
            .ok_or_else(|| Error::Protocol("the answer holds no methodResponses".into()))?;
        let mut out = Vec::with_capacity(answers.len());
        let mut answered = HashSet::new();
        for a in answers {
            let (Some(name), Some(id)) = (a[0].as_str(), a[2].as_str()) else {
                return Err(Error::Protocol("a malformed method response".into()));
            };
            if !a[1].is_object() {
                return Err(Error::Protocol(
                    "a method response without an object of arguments".into(),
                ));
            }
            let call = calls
                .iter()
                .find(|c| c.id == id)
                .ok_or_else(|| Error::Protocol("an answer to a call never made".into()))?;
            // Further answers under the same id (RFC 8620 section 5.4) keep their own name.
            let asked = if answered.insert(id) {
                if name != "error" && name != call.method {
                    return Err(Error::Protocol(format!(
                        "`{}` was answered as another method",
                        call.method
                    )));
                }
                call.method.clone()
            } else if name == "error" {
                call.method.clone()
            } else {
                name.to_owned()
            };
            out.push(Response {
                name: name.to_owned(),
                args: a[1].clone(),
                id: id.to_owned(),
                asked,
            });
        }
        if let Some(c) = calls.iter().find(|c| !answered.contains(c.id.as_str())) {
            return Err(Error::Protocol(format!("no answer to `{}`", c.method)));
        }
        Ok(out)
    }

    /// Sends a request and reads the whole answer; a read is repeated on a lost connection, 429 and 503.
    pub(crate) fn exchange(
        &self,
        url: &str,
        send: Send<'_>,
        repeatable: bool,
        limit: u64,
    ) -> Result<Vec<u8>> {
        self.repeated(repeatable, || {
            let body = self.open(url, send)?;
            read_limited(body, limit)
        })
    }

    fn repeated<T>(
        &self,
        repeatable: bool,
        mut once: impl FnMut() -> std::result::Result<T, Failure>,
    ) -> Result<T> {
        let mut tried = 0;
        loop {
            match once() {
                Ok(v) => return Ok(v),
                Err(Failure::Fatal(e)) => return Err(e),
                Err(Failure::Again(e, asked)) => {
                    if !repeatable || tried >= self.retries {
                        return Err(e);
                    }
                    let wait = asked.unwrap_or(self.retry_delay * 2u32.saturating_pow(tried));
                    if wait > LONGEST_WAIT {
                        return Err(e);
                    }
                    std::thread::sleep(wait);
                    tried += 1;
                }
            }
        }
    }

    /// The body of a successful answer. A GET follows redirects on the same origin.
    fn open(&self, url: &str, send: Send<'_>) -> std::result::Result<Body, Failure> {
        let mut url = url.to_owned();
        for _ in 0..5 {
            let response = match send {
                Send::Get => self
                    .agent
                    .get(&url)
                    .header(header::AUTHORIZATION, &self.authorization)
                    .call(),
                Send::Post { content_type, body } => self
                    .agent
                    .post(&url)
                    .header(header::AUTHORIZATION, &self.authorization)
                    .header(header::CONTENT_TYPE, content_type)
                    .send(body),
            }
            .map_err(transport)?;
            let status = response.status().as_u16();
            match status {
                // Any other success (a part, nothing yet) would pass for the whole.
                200 => return Ok(response.into_body()),
                201 if matches!(send, Send::Post { .. }) => return Ok(response.into_body()),
                301 | 302 | 303 | 307 | 308 if matches!(send, Send::Get) => {
                    let next = response
                        .headers()
                        .get(header::LOCATION)
                        .and_then(|l| l.to_str().ok())
                        .ok_or_else(|| {
                            Failure::Fatal(Error::Protocol("a redirect to nowhere".into()))
                        })?;
                    // A redirect is never rewritten: it has to stay where the login may go.
                    url = origin::follow(&self.origin, next, false).map_err(Failure::Fatal)?;
                }
                429 | 503 => {
                    let wait = retry_after(response.headers());
                    let mut error = status_error(status, response.into_body());
                    if let Error::Status { retry_after, .. } = &mut error {
                        *retry_after = wait;
                    }
                    return Err(Failure::Again(error, wait));
                }
                _ => return Err(Failure::Fatal(status_error(status, response.into_body()))),
            }
        }
        Err(Failure::Fatal(Error::Protocol("too many redirects".into())))
    }

    /// The same as [`Client::exchange`] for a GET whose body goes to `to` as it arrives. Once a byte is
    /// written, nothing is repeated.
    pub(crate) fn stream(&self, url: &str, to: &mut dyn std::io::Write, max: u64) -> Result<u64> {
        let mut written = 0u64;
        self.repeated(true, || {
            let mut reader = self.open(url, Send::Get)?.into_reader();
            let mut chunk = vec![0u8; 64 * 1024];
            loop {
                let n = match reader.read(&mut chunk) {
                    Ok(0) => return Ok(written),
                    Ok(n) => n,
                    Err(e) if written == 0 => return Err(read_failure(e)),
                    Err(e) => {
                        return Err(Failure::Fatal(match read_failure(e) {
                            Failure::Again(e, _) | Failure::Fatal(e) => e,
                        }));
                    }
                };
                if n as u64 > max - written {
                    return Err(Failure::Fatal(Error::TooLarge { limit: max }));
                }
                to.write_all(&chunk[..n])
                    .map_err(|e| Failure::Fatal(Error::Io(e)))?;
                written += n as u64;
            }
        })
    }
}
