// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

use std::fmt;
use std::time::Duration;

/// A password or token. It is never printed.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Secret {
        Secret(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

#[derive(Clone)]
pub(crate) enum Credential {
    Basic { user: String, password: Secret },
    Bearer(Secret),
}

/// Where to connect and how to sign in, with the transport settings.
#[derive(Clone)]
pub struct Login {
    pub(crate) url: String,
    pub(crate) credential: Credential,
    pub(crate) ca_pem: Option<Vec<u8>>,
    pub(crate) timeout: Duration,
    pub(crate) max_answer: u64,
    pub(crate) retries: u32,
    pub(crate) retry_delay: Duration,
    pub(crate) keep_origin: bool,
}

impl Login {
    fn new(url: &str, credential: Credential) -> Login {
        Login {
            url: url.to_owned(),
            credential,
            ca_pem: None,
            timeout: Duration::from_secs(300),
            max_answer: 64 * 1024 * 1024,
            retries: 3,
            retry_delay: Duration::from_secs(1),
            keep_origin: false,
        }
    }

    /// `url` is the server (`https://mail.example.org`, discovery at `/.well-known/jmap`) or, when it has a
    /// path, the session resource itself. `user` is sent as it is, so a master login (`admin%user`) works.
    pub fn basic(url: &str, user: &str, password: Secret) -> Login {
        Login::new(
            url,
            Credential::Basic {
                user: user.to_owned(),
                password,
            },
        )
    }

    pub fn bearer(url: &str, token: Secret) -> Login {
        Login::new(url, Credential::Bearer(token))
    }

    /// Trust exactly these certificate authorities (PEM) in place of the system's.
    pub fn ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Login {
        self.ca_pem = Some(pem.into());
        self
    }

    /// The time one request may take, the answer included (300 s).
    pub fn timeout(mut self, limit: Duration) -> Login {
        self.timeout = limit;
        self
    }

    /// The largest answer to a method call that is read (64 MiB).
    pub fn max_answer(mut self, bytes: u64) -> Login {
        self.max_answer = bytes;
        self
    }

    /// How often a read is repeated (3) and the first wait, doubled each time (1 s), where the server
    /// does not say how long to wait.
    pub fn retry(mut self, times: u32, first_delay: Duration) -> Login {
        self.retries = times;
        self.retry_delay = first_delay;
        self
    }

    /// Send every request to the address given here, taking only the paths from the session: for a server
    /// that advertises its public name while it is reached at an internal one. Without this, a session
    /// that names another host, port or scheme is refused.
    pub fn keep_origin(mut self) -> Login {
        self.keep_origin = true;
        self
    }
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.credential {
            Credential::Basic { .. } => "basic",
            Credential::Bearer(_) => "bearer",
        };
        f.debug_struct("Login")
            .field("credential", &kind)
            .finish_non_exhaustive()
    }
}
