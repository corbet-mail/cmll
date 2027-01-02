// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! A blocking JMAP client (RFC 8620) for the mail tools, with helpers for mail (RFC 8621) in [`mail`].
//!
//! ```no_run
//! use cmll::{Client, Login, Secret};
//! let login = Login::basic("https://mail.example.org", "user@example.org", Secret::new("password"));
//! let client = Client::connect(&login)?.read_only();
//! let account = client.account("user@example.org")?;
//! let ids = client.ids(&account, "Email", serde_json::Value::Null, serde_json::Value::Null)?;
//! let got = client.get(&account, "Email", &ids, &["id", "size"])?;
//! # Ok::<(), cmll::Error>(())
//! ```

#![forbid(unsafe_code)]

mod blob;
mod client;
mod error;
mod login;
pub mod mail;
mod objects;
mod origin;
mod push;
pub mod signin;

pub use client::{Account, AccountId, Call, Client, Limits, Response};
pub use error::{Error, MethodError, Result};
pub use login::{Login, Secret};
pub use objects::{Changes, Got, Refusal, Set, SetAnswer};
pub use push::{Pace, States, Watch};

pub use serde_json::Value;

/// Capability names, for [`Client::call`].
pub mod capability {
    pub const CORE: &str = "urn:ietf:params:jmap:core";
    pub const MAIL: &str = "urn:ietf:params:jmap:mail";
    pub const SUBMISSION: &str = "urn:ietf:params:jmap:submission";
    pub const VACATION: &str = "urn:ietf:params:jmap:vacationresponse";
    pub const SIEVE: &str = "urn:ietf:params:jmap:sieve";
    pub const BLOB: &str = "urn:ietf:params:jmap:blob";
    pub const QUOTA: &str = "urn:ietf:params:jmap:quota";
    pub const CONTACTS: &str = "urn:ietf:params:jmap:contacts";
    pub const CALENDARS: &str = "urn:ietf:params:jmap:calendars";
    pub const PRINCIPALS: &str = "urn:ietf:params:jmap:principals";
    pub const FILENODE: &str = "urn:ietf:params:jmap:filenode";
    /// The registry objects of a Stalwart server (`x:*`).
    pub const STALWART: &str = "urn:stalwart:jmap";
}
