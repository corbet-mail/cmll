// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Errors. Neither `Display` nor `Debug` carries a secret, an address or a server's free text: a server's
//! description may quote what was sent, so it is only reachable through [`MethodError::description`].

use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The address is not usable, or the server names one the login must not be sent to.
    Url(String),
    /// A setting of the [`crate::Login`] is not usable.
    Login(String),
    /// [`crate::Client::read_only`] refused this method; nothing was sent.
    ReadOnly { method: String },
    /// The connection failed. After a call that can change something, whether it did is unknown.
    Transport(String),
    /// The time limit ran out. After a call that can change something, whether it did is unknown.
    Timeout,
    /// 401 or 403.
    Unauthorized { status: u16 },
    /// Another HTTP status. `problem` is the JMAP problem type, if the server named one;
    /// `retry_after` the wait it asked for (429 and 503).
    Status {
        status: u16,
        problem: Option<String>,
        retry_after: Option<std::time::Duration>,
    },
    /// An answer, or a blob, is larger than the limit (in bytes).
    TooLarge { limit: u64 },
    /// The request would break a limit of the server and cannot be split; nothing was sent.
    Limit(String),
    /// The answer is not JMAP, or lacks what was asked for.
    Protocol(String),
    /// The server refused a method call.
    Method(MethodError),
    /// `ifInState` did not match: the objects changed since that state.
    StateMismatch { method: String },
    /// The session has no account of this name, or more than one.
    NoSuchAccount { listed: usize, matching: usize },
    /// A change was split into several requests, and one after the first failed: `done` is what the
    /// earlier ones changed.
    Partial {
        done: Box<crate::SetAnswer>,
        cause: Box<Error>,
    },
    /// Writing a download to its destination failed.
    Io(std::io::Error),
    /// There is no session file: [`crate::signin`] has not been used here, or was signed out.
    NotSignedIn,
    /// The identity provider no longer takes the refresh token; only a new sign-in helps.
    SignInAgain,
    /// The sign-in at the identity provider did not succeed.
    SignIn(String),
    /// The session file, its folder or its lock is not as it has to be.
    SessionFile(String),
}

/// A method call the server answered with `error` (RFC 8620 section 3.6.2).
pub struct MethodError {
    pub method: String,
    /// The error type, such as `invalidArguments` or `cannotCalculateChanges`.
    pub kind: String,
    pub(crate) description: Option<String>,
}

impl MethodError {
    /// The server's free text. It may quote private data: do not log it.
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }
}

impl fmt::Debug for MethodError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MethodError")
            .field("method", &self.method)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// A server's error type, kept only if it looks like one.
pub(crate) fn kind_word(word: Option<&str>) -> String {
    match word {
        Some(w)
            if !w.is_empty()
                && w.len() <= 80
                && w.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b":._-".contains(&b)) =>
        {
            w.to_owned()
        }
        _ => "unnamedError".to_owned(),
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Url(why) => write!(f, "address refused: {why}"),
            Error::Login(why) => write!(f, "login not usable: {why}"),
            Error::ReadOnly { method } => {
                write!(f, "this client is read only; `{method}` was not sent")
            }
            Error::Transport(why) => write!(f, "the connection failed: {why}"),
            Error::Timeout => f.write_str("the server did not answer in time"),
            Error::Unauthorized { status } => write!(f, "the login was refused ({status})"),
            Error::Status {
                status, problem, ..
            } => match problem {
                Some(p) => write!(f, "the server answered {status} ({p})"),
                None => write!(f, "the server answered {status}"),
            },
            Error::TooLarge { limit } => write!(f, "larger than the limit of {limit} bytes"),
            Error::Limit(why) => write!(f, "over a limit of the server: {why}"),
            Error::Protocol(why) => write!(f, "unexpected answer: {why}"),
            Error::Method(e) => write!(f, "the server refused `{}`: {}", e.method, e.kind),
            Error::StateMismatch { method } => {
                write!(f, "`{method}`: the state has changed (stateMismatch)")
            }
            Error::NoSuchAccount { listed, matching } => write!(
                f,
                "the session lists {listed} accounts, of which {matching} have the name asked for"
            ),
            Error::Partial { cause, .. } => write!(f, "only a part was changed, then: {cause}"),
            Error::Io(e) => write!(f, "writing failed: {}", e.kind()),
            Error::NotSignedIn => f.write_str("not signed in"),
            Error::SignInAgain => f.write_str("the sign-in has ended: sign in again"),
            Error::SignIn(why) => write!(f, "sign-in failed: {why}"),
            Error::SessionFile(why) => write!(f, "session file: {why}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Partial { cause, .. } => Some(cause.as_ref()),
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}
