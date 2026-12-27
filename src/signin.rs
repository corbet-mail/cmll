// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Signing in at an identity provider in place of a stored password: the device authorization grant
//! (RFC 8628) of a public client, and a session file that several programs share.
//!
//! A program has two commands of its own and uses the rest wherever it signed in with a password:
//!
//! ```no_run
//! use cmll::{Client, Error, signin::{Session, SignIn, default_path}};
//! # fn main() -> cmll::Result<()> {
//! // In the configuration: `session = "path"`, or nothing for the path all the tools share.
//! let path = default_path()?;
//!
//! // `sign-in`
//! let pending = SignIn::new(
//!     "https://id.example.org",
//!     "a-client-id",
//!     &["openid", "offline_access"],
//!     "https://mail.example.org",
//! )
//! .start(&path)?;
//! println!("Open {} and enter {}", pending.address(), pending.code());
//! pending.wait()?;
//!
//! // Every other command, and each question to an MCP server. It never starts a sign-in.
//! let session = match Session::open(&path) {
//!     Err(Error::NotSignedIn) => return Ok(println!("not signed in: run `tool sign-in`")),
//!     other => other?,
//! };
//! let login = session.login()?;
//! let client = match Client::connect(&login) {
//!     // The server may refuse a token before its time, by a revocation or a clock that is wrong.
//!     Err(Error::Unauthorized { .. }) => Client::connect(&session.login_after_refusal(&login)?)?,
//!     other => other?,
//! };
//! # let _ = client;
//!
//! // `sign-out`
//! session.sign_out()?;
//! # Ok(())
//! # }
//! ```
//!
//! A [`Client`](crate::Client) keeps the token it was made with. A program that runs for long makes a
//! new one from [`Session::login`] for a question, or after [`Error::Unauthorized`](crate::Error).
//! [`Error::NotSignedIn`](crate::Error) and [`Error::SignInAgain`](crate::Error) are where a program
//! names its sign-in command.
//!
//! # Rules
//!
//! - The discovery document is read from the issuer's `/.well-known/openid-configuration` and has to
//!   name that issuer (a trailing `/` apart). Every endpoint used (device authorization, token,
//!   revocation) and the address the person is sent to have the issuer's scheme, host and port. A
//!   provider that spreads them over several hosts is refused.
//! - https only, plain http to loopback; no redirect is followed, no proxy taken.
//! - The access token is handed out only as a [`Login`] for the server address in the session file.
//!   The refresh token goes only to the token and revocation endpoints of the issuer.
//! - A refresh request is sent once. If its answer is lost after the provider has replaced the
//!   token, the old one stays in the file, and unless the provider takes it a second time only a new
//!   sign-in helps. The same holds for a program that is killed between the answer and the write.
//!   What can be found out before (a folder that cannot be written to, a full disk) is found out
//!   before the request.
//! - The file is 0600 in a folder 0700 of this user, and is refused otherwise; a link in its place is
//!   refused. It is replaced by a synced new file renamed over it. A lock file beside it lets one
//!   program at a time refresh. Systems other than Unix protect it only as they protect the folder.
//! - A token counts as usable while it holds for a minute more by this machine's clock, and no longer
//!   once the clock stands before the time it was received.

mod file;

use crate::client::{agent, read_limited, retry_after, transport};
use crate::error::{Error, Result};
use crate::login::{Credential, Login, Secret};
use crate::origin::{self, Origin};
use file::Stored;
use serde_json::Value;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use ureq::http::header;

/// The largest answer of a provider that is read.
const ANSWER_LIMIT: u64 = 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(30);
/// An access token is renewed when it holds for less than this (seconds).
const MARGIN: u64 = 60;
/// The longest a device code is waited for (seconds).
const LONGEST_CODE: u64 = 1800;
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// The session file every tool uses unless told otherwise: `cmll/session.json` under
/// `$XDG_STATE_HOME`, else `~/.local/state`.
pub fn default_path() -> Result<PathBuf> {
    let absolute = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    absolute("XDG_STATE_HOME")
        .or_else(|| absolute("HOME").map(|h| h.join(".local/state")))
        .or_else(|| absolute("LOCALAPPDATA"))
        .map(|p| p.join("cmll/session.json"))
        .ok_or_else(|| Error::SessionFile("there is no home folder to keep it in".to_owned()))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// How the provider is spoken to.
#[derive(Clone)]
struct Transport {
    ca_pem: Option<Vec<u8>>,
    timeout: Duration,
}

impl Transport {
    fn new() -> Transport {
        Transport {
            ca_pem: None,
            timeout: TIMEOUT,
        }
    }

    /// Long enough for a holder of the lock that waits for the discovery and for the token.
    fn lock_wait(&self) -> Duration {
        self.timeout
            .saturating_mul(3)
            .clamp(Duration::from_secs(1), Duration::from_secs(3600))
    }
}

/// What to sign in to. The caller brings everything: nothing here knows a provider.
#[derive(Clone)]
pub struct SignIn {
    issuer: String,
    client_id: String,
    scopes: String,
    server: String,
    transport: Transport,
}

impl SignIn {
    /// `server` is the address the access token is for, as [`Login::bearer`] takes it. Most
    /// providers give a refresh token only when `offline_access` is among the `scopes`.
    pub fn new(issuer: &str, client_id: &str, scopes: &[&str], server: &str) -> SignIn {
        SignIn {
            issuer: issuer.to_owned(),
            client_id: client_id.to_owned(),
            scopes: scopes.join(" "),
            server: server.to_owned(),
            transport: Transport::new(),
        }
    }

    /// Trust exactly these certificate authorities (PEM) for the provider.
    pub fn ca_pem(mut self, pem: impl Into<Vec<u8>>) -> SignIn {
        self.transport.ca_pem = Some(pem.into());
        self
    }

    /// The time one request to the provider may take (30 s).
    pub fn timeout(mut self, limit: Duration) -> SignIn {
        self.transport.timeout = limit;
        self
    }

    /// Asks the provider for a code. `file` is where the session will be kept; its folder is made and
    /// checked now, so that the person does not sign in for nothing.
    pub fn start(&self, file: &Path) -> Result<Pending> {
        origin::split(&self.server)?;
        drop(file::lock(file, true, self.transport.lock_wait())?.reserve()?);
        let provider = Provider::discover(&self.issuer, &self.transport)?;
        let endpoint = provider.endpoint("device_authorization_endpoint")?;
        let endpoint = endpoint.ok_or_else(|| {
            Error::SignIn("the provider offers no device authorization".to_owned())
        })?;
        let mut form = vec![("client_id", self.client_id.as_str())];
        if !self.scopes.is_empty() {
            form.push(("scope", &self.scopes));
        }
        let answer = provider.post(&endpoint, &form)?;
        if answer.status != 200 {
            return Err(answer.refusal());
        }
        let v = answer.json()?;
        let bad = |what: &str| Error::Protocol(format!("the provider's {what} is not usable"));
        let device_code = v["device_code"]
            .as_str()
            .filter(|c| !c.is_empty())
            .ok_or_else(|| bad("device code"))?;
        let code = v["user_code"]
            .as_str()
            .filter(|c| {
                (1..=64).contains(&c.len()) && c.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
            })
            .ok_or_else(|| bad("user code"))?;
        let shown = |value: &Value| -> Result<String> {
            let url = value.as_str().ok_or_else(|| bad("verification address"))?;
            provider.on_issuer(url)
        };
        let address = shown(&v["verification_uri"])?;
        let complete = match &v["verification_uri_complete"] {
            Value::Null => None,
            url => Some(shown(url)?),
        };
        let life = seconds(&v["expires_in"])
            .ok_or_else(|| bad("expiry"))?
            .min(LONGEST_CODE);
        let interval = seconds(&v["interval"]).unwrap_or(5).clamp(1, LONGEST_CODE);
        Ok(Pending {
            sign_in: self.clone(),
            file: file.to_owned(),
            provider,
            device_code: Secret::new(device_code),
            code: code.to_owned(),
            address,
            complete,
            expires: Instant::now() + Duration::from_secs(life),
            interval: Duration::from_secs(interval),
        })
    }
}

impl fmt::Debug for SignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignIn").finish_non_exhaustive()
    }
}

/// A sign-in the person has yet to approve. [`Pending::address`] and [`Pending::code`] are to be
/// shown; both hold only printable ASCII, so they may go to a terminal as they are.
pub struct Pending {
    sign_in: SignIn,
    file: PathBuf,
    provider: Provider,
    device_code: Secret,
    code: String,
    address: String,
    complete: Option<String>,
    expires: Instant,
    interval: Duration,
}

impl Pending {
    /// The page where the person enters the code.
    pub fn address(&self) -> &str {
        &self.address
    }

    pub fn code(&self) -> &str {
        &self.code
    }

    /// The page with the code already in its address, where the provider gives one.
    pub fn complete_address(&self) -> Option<&str> {
        self.complete.as_deref()
    }

    /// How long the code still holds.
    pub fn expires_in(&self) -> Duration {
        self.expires.saturating_duration_since(Instant::now())
    }

    /// Waits until the person has decided, asking no more often than the provider allows, and writes
    /// the session file.
    pub fn wait(self) -> Result<Session> {
        let endpoint = self
            .provider
            .endpoint("token_endpoint")?
            .ok_or_else(|| Error::SignIn("the provider names no token endpoint".to_owned()))?;
        let expired = || Error::SignIn("the code has expired: start again".to_owned());
        let form = [
            ("grant_type", DEVICE_GRANT),
            ("device_code", self.device_code.expose()),
            ("client_id", &self.sign_in.client_id),
        ];
        let mut interval = self.interval;
        let answer = loop {
            if interval >= self.expires_in() {
                return Err(expired());
            }
            std::thread::sleep(interval);
            let answer = match self.provider.post(&endpoint, &form) {
                Ok(answer) => answer,
                // RFC 8628 section 3.5: ask less often after a request that did not get through.
                Err(Error::Timeout | Error::Transport(_)) => {
                    interval = interval.saturating_mul(2);
                    continue;
                }
                Err(e) => return Err(e),
            };
            match (answer.status, answer.error()) {
                (200, _) => break answer,
                (400 | 401, "authorization_pending") => {}
                (400 | 401, "slow_down") => interval += Duration::from_secs(5),
                (400 | 401, "access_denied") => {
                    return Err(Error::SignIn("it was denied".to_owned()));
                }
                (400 | 401, "expired_token") => return Err(expired()),
                (429 | 503, _) => {
                    interval = interval
                        .saturating_mul(2)
                        .max(answer.retry_after.unwrap_or_default());
                }
                _ => return Err(answer.refusal()),
            }
        };
        let tokens = Tokens::of(&answer.json()?);
        let refresh = tokens.refresh.ok_or_else(|| {
            Error::SignIn(
                "the provider gave no refresh token (is `offline_access` among the scopes?)"
                    .to_owned(),
            )
        })?;
        let (access, lifetime) = tokens.access?;
        let issued_at = now();
        let stored = Stored {
            issuer: self.provider.issuer.clone(),
            client_id: self.sign_in.client_id.clone(),
            server: self.sign_in.server.clone(),
            refresh,
            access,
            issued_at,
            expires_at: issued_at.saturating_add(lifetime),
        };
        let transport = self.sign_in.transport;
        file::lock(&self.file, true, transport.lock_wait())?
            .reserve()?
            .commit(&stored)?;
        Ok(Session {
            path: self.file,
            server: stored.server,
            transport,
        })
    }
}

impl fmt::Debug for Pending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pending").finish_non_exhaustive()
    }
}

/// What [`Session::sign_out`] could do at the provider; the file is gone in every case.
#[derive(Debug)]
pub enum Revocation {
    /// The provider took the refresh token back.
    Revoked,
    /// The provider offers no revocation: the token holds until it runs out there.
    NotOffered,
    /// It could not be revoked: the person may want to end the session at the provider.
    Failed(Error),
}

/// A sign-in kept in a file. Tokens are read from the file each time, so that several programs, and
/// several of these, share one.
#[derive(Clone)]
pub struct Session {
    path: PathBuf,
    server: String,
    transport: Transport,
}

impl Session {
    /// [`Error::NotSignedIn`] where there is no file. Nothing is sent.
    pub fn open(path: &Path) -> Result<Session> {
        let transport = Transport::new();
        let stored = file::lock(path, false, transport.lock_wait())?.read()?;
        Ok(Session {
            path: path.to_owned(),
            server: stored.server,
            transport,
        })
    }

    /// Trust exactly these certificate authorities (PEM) for the provider. For the server see
    /// [`Login::ca_pem`].
    pub fn ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Session {
        self.transport.ca_pem = Some(pem.into());
        self
    }

    /// The time one request to the provider may take (30 s).
    pub fn timeout(mut self, limit: Duration) -> Session {
        self.transport.timeout = limit;
        self
    }

    /// The server address that was signed in for, for a program to compare with its configuration.
    pub fn server(&self) -> &str {
        &self.server
    }

    /// A login for the server with an access token that holds for at least a minute, renewed first
    /// where that is needed. A token the provider gives for less than a minute is used as it is.
    pub fn login(&self) -> Result<Login> {
        self.fresh(None)
    }

    /// As [`Session::login`], after the server refused `refused`: its token is not handed out again.
    pub fn login_after_refusal(&self, refused: &Login) -> Result<Login> {
        match &refused.credential {
            Credential::Bearer(token) => self.fresh(Some(token)),
            Credential::Basic { .. } => self.fresh(None),
        }
    }

    fn fresh(&self, refused: Option<&Secret>) -> Result<Login> {
        let locked = file::lock(&self.path, false, self.transport.lock_wait())?;
        let mut stored = locked.read()?;
        let at = now();
        let usable = !stored.access.expose().is_empty()
            && refused.is_none_or(|r| r.expose() != stored.access.expose())
            && at.saturating_add(MARGIN) <= stored.expires_at
            && at.saturating_add(5) >= stored.issued_at;
        if usable {
            return Ok(Login::bearer(&stored.server, stored.access));
        }
        let provider = Provider::discover(&stored.issuer, &self.transport)?;
        let endpoint = provider
            .endpoint("token_endpoint")?
            .ok_or_else(|| Error::SignIn("the provider names no token endpoint".to_owned()))?;
        // Before the token is spent: afterwards only this file can keep the next one.
        let slot = locked.reserve()?;
        let answer = provider.post(
            &endpoint,
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", stored.refresh.expose()),
                ("client_id", &stored.client_id),
            ],
        )?;
        if matches!(answer.status, 400 | 401) && answer.error() == "invalid_grant" {
            drop(slot);
            locked.remove()?;
            return Err(Error::SignInAgain);
        }
        if answer.status != 200 {
            return Err(answer.refusal());
        }
        let tokens = Tokens::of(&answer.json()?);
        if let Some(refresh) = tokens.refresh {
            stored.refresh = refresh;
        }
        // The refresh token is kept whatever is wrong with the rest of the answer.
        let (access, lifetime, wrong) = match tokens.access {
            Ok((access, lifetime)) => (access, lifetime, None),
            Err(e) => (Secret::new(""), 0, Some(e)),
        };
        stored.access = access;
        stored.issued_at = now();
        stored.expires_at = stored.issued_at.saturating_add(lifetime);
        slot.commit(&stored)?;
        match wrong {
            Some(e) => Err(e),
            None => Ok(Login::bearer(&stored.server, stored.access)),
        }
    }

    /// Takes the refresh token back where the provider offers it, then removes the file.
    pub fn sign_out(self) -> Result<Revocation> {
        let locked = file::lock(&self.path, false, self.transport.lock_wait())?;
        let stored = locked.read()?;
        let revoke = || -> Result<Revocation> {
            let provider = Provider::discover(&stored.issuer, &self.transport)?;
            let Some(endpoint) = provider.endpoint("revocation_endpoint")? else {
                return Ok(Revocation::NotOffered);
            };
            let answer = provider.post(
                &endpoint,
                &[
                    ("token", stored.refresh.expose()),
                    ("token_type_hint", "refresh_token"),
                    ("client_id", &stored.client_id),
                ],
            )?;
            if answer.status != 200 {
                return Err(answer.refusal());
            }
            Ok(Revocation::Revoked)
        };
        let outcome = revoke().unwrap_or_else(Revocation::Failed);
        locked.remove()?;
        Ok(outcome)
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

/// An identity provider whose discovery document has been read.
struct Provider {
    agent: ureq::Agent,
    issuer: String,
    origin: Origin,
    document: Value,
}

/// One answer of the provider.
struct Answer {
    status: u16,
    retry_after: Option<Duration>,
    body: Vec<u8>,
}

impl Answer {
    fn json(&self) -> Result<Value> {
        // The parser's own message may quote a token.
        serde_json::from_slice(&self.body)
            .map_err(|_| Error::Protocol("the provider's answer is not JSON".to_owned()))
    }

    /// The error code (RFC 6749 section 5.2), if it is one the RFCs name: any other text of the
    /// provider could be anything, a token it was sent included.
    fn error(&self) -> &'static str {
        const KNOWN: [&str; 10] = [
            "invalid_request",
            "invalid_client",
            "invalid_grant",
            "unauthorized_client",
            "unsupported_grant_type",
            "invalid_scope",
            "authorization_pending",
            "slow_down",
            "access_denied",
            "expired_token",
        ];
        let v: Value = serde_json::from_slice(&self.body).unwrap_or_default();
        KNOWN
            .into_iter()
            .find(|k| v["error"].as_str() == Some(k))
            .unwrap_or("unnamedError")
    }

    fn refusal(&self) -> Error {
        match self.status {
            400 | 401 => Error::SignIn(format!("the provider refused: {}", self.error())),
            status => Error::Status {
                status,
                problem: None,
                retry_after: self.retry_after,
            },
        }
    }
}

impl Provider {
    fn discover(issuer: &str, how: &Transport) -> Result<Provider> {
        if !issuer.bytes().all(|b| b.is_ascii_graphic()) || issuer.contains(['?', '#']) {
            return Err(Error::Url("the issuer is not usable".to_owned()));
        }
        let trimmed = issuer.strip_suffix('/').unwrap_or(issuer);
        let (origin, _) = origin::split(trimmed)?;
        let mut provider = Provider {
            agent: agent(how.ca_pem.as_deref(), how.timeout)?,
            issuer: issuer.to_owned(),
            origin,
            document: Value::Null,
        };
        let url = format!("{trimmed}/.well-known/openid-configuration");
        let response = provider.agent.get(&url).call();
        let answer = read(response)?;
        if answer.status != 200 {
            return Err(answer.refusal());
        }
        provider.document = answer.json()?;
        let named = provider.document["issuer"].as_str().unwrap_or_default();
        if named.strip_suffix('/').unwrap_or(named) != trimmed {
            return Err(Error::Url(
                "the discovery document names another issuer".to_owned(),
            ));
        }
        provider.issuer = named.to_owned();
        Ok(provider)
    }

    /// An address the provider names, refused unless it is on the issuer's own origin.
    fn on_issuer(&self, url: &str) -> Result<String> {
        let usable = url.len() <= 2048
            && url.bytes().all(|b| b.is_ascii_graphic())
            && !url.contains(['#', '\\']);
        if !usable || !origin::split(url)?.0.same(&self.origin) {
            return Err(Error::Url(
                "the provider named an address that is not on the issuer's host and port"
                    .to_owned(),
            ));
        }
        Ok(url.to_owned())
    }

    fn endpoint(&self, key: &str) -> Result<Option<String>> {
        match &self.document[key] {
            Value::Null => Ok(None),
            Value::String(url) => self.on_issuer(url).map(Some),
            _ => Err(Error::Protocol(format!("the provider's {key} is no text"))),
        }
    }

    /// Sends a form once; a redirect is an answer like any other, and so refused.
    fn post(&self, url: &str, form: &[(&str, &str)]) -> Result<Answer> {
        let mut body = String::new();
        for (name, value) in form {
            if !body.is_empty() {
                body.push('&');
            }
            body.push_str(name);
            body.push('=');
            encode(&mut body, value);
        }
        let response = self
            .agent
            .post(url)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .send(body.as_bytes());
        read(response)
    }
}

fn read(
    response: std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<Answer> {
    let response = response.map_err(transport)?;
    let status = response.status().as_u16();
    let retry_after = retry_after(response.headers());
    Ok(Answer {
        status,
        retry_after,
        body: read_limited(response.into_body(), ANSWER_LIMIT)?,
    })
}

fn encode(out: &mut String, value: &str) {
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
}

/// A number of seconds; some providers write it as text.
fn seconds(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
}

/// A token answer (RFC 6749 section 5.1), taken apart so that the refresh token survives a fault in
/// the rest.
struct Tokens {
    refresh: Option<Secret>,
    /// The access token and the seconds it holds.
    access: Result<(Secret, u64)>,
}

impl Tokens {
    fn of(v: &Value) -> Tokens {
        let token = |key: &str| {
            v[key]
                .as_str()
                .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic()))
                .map(Secret::new)
        };
        let bearer = v["token_type"]
            .as_str()
            .is_none_or(|t| t.eq_ignore_ascii_case("bearer"));
        let lifetime = seconds(&v["expires_in"]).unwrap_or(300).min(86_400);
        Tokens {
            refresh: token("refresh_token"),
            access: token("access_token")
                .filter(|_| bearer)
                .map(|t| (t, lifetime))
                .ok_or_else(|| {
                    Error::Protocol("the provider gave no usable access token".to_owned())
                }),
        }
    }
}
