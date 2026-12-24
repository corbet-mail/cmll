// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Which addresses the login may be sent to.

use crate::error::{Error, Result};
use ureq::http::uri::Authority;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Origin {
    https: bool,
    host: String,
    port: u16,
    authority: String,
}

impl Origin {
    pub(crate) fn same(&self, other: &Origin) -> bool {
        self.https == other.https && self.host == other.host && self.port == other.port
    }

    fn base(&self) -> String {
        let scheme = if self.https { "https" } else { "http" };
        format!("{scheme}://{}", self.authority)
    }
}

fn refused(why: &str) -> Error {
    Error::Url(why.to_owned())
}

/// Splits an absolute URL into its origin and the rest (`""` or starting with `/`, `?`), and refuses one
/// that is neither https nor plain http to this machine.
pub(crate) fn split(url: &str) -> Result<(Origin, &str)> {
    let (scheme, after) = url
        .split_once("://")
        .ok_or_else(|| refused("not an absolute https address"))?;
    let https = if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        false
    } else {
        return Err(refused("only https is spoken"));
    };
    let end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let (authority, rest) = after.split_at(end);
    if authority.contains(['@', '\\']) {
        return Err(refused("an address must not carry a user name"));
    }
    let parsed: Authority = authority
        .parse()
        .map_err(|_| refused("the host name is not usable"))?;
    let host = parsed.host().to_ascii_lowercase();
    if host.is_empty() {
        return Err(refused("the address names no host"));
    }
    let port = match parsed.port_u16() {
        Some(p) => p,
        // A port that is written but is no number must not fall back to the default.
        None if parsed.as_str().len() > parsed.host().len() => return Err(refused("bad port")),
        None if https => 443,
        None => 80,
    };
    if !https && !is_loopback(&host) {
        return Err(refused("plain http is only spoken to this machine"));
    }
    Ok((
        Origin {
            https,
            host,
            port,
            authority: authority.to_owned(),
        },
        rest,
    ))
}

fn is_loopback(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare == "localhost"
        || bare
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// An address the server named (in the session or a redirect), checked against the login's origin.
/// With `keep`, its origin is replaced by the login's.
pub(crate) fn follow(login: &Origin, named: &str, keep: bool) -> Result<String> {
    if named.starts_with('/') && !named.starts_with("//") {
        return Ok(format!("{}{named}", login.base()));
    }
    if keep {
        let after = named
            .split_once("://")
            .ok_or_else(|| refused("the server named an address that is not absolute"))?
            .1;
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        return Ok(format!("{}{}", login.base(), &after[end..]));
    }
    let (origin, _) = split(named)?;
    if !origin.same(login) {
        return Err(refused(
            "the server named another host, port or scheme than the one signed in to (see Login::keep_origin)",
        ));
    }
    Ok(named.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_everywhere_plain_http_only_to_loopback() {
        for ok in [
            "https://mail.example.org",
            "HTTPS://mail.example.org:8443/x",
            "http://127.0.0.1:8080",
            "http://127.9.9.9",
            "http://localhost:1",
            "http://[::1]:80/jmap",
        ] {
            assert!(split(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://mail.example.org",
            "http://127.0.0.1.example.org",
            "http://localhost.example.org",
            "http://10.0.0.1",
            "http://[::2]",
            "ftp://127.0.0.1",
            "mail.example.org",
            "https://",
            "https://user:pw@mail.example.org",
            "http://127.0.0.1\\@example.org",
            "https://mail.example.org:99999",
        ] {
            assert!(split(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn named_addresses_stay_on_the_origin() {
        let (login, _) = split("https://mail.example.org").unwrap();
        let at = |named| follow(&login, named, false);
        assert_eq!(at("/jmap/").unwrap(), "https://mail.example.org/jmap/");
        assert!(at("https://MAIL.example.org:443/a/{accountId}").is_ok());
        for bad in [
            "https://other.example.org/jmap/",
            "https://mail.example.org:444/",
            "http://mail.example.org/",
            "//other.example.org/x",
            "https://mail.example.org@other.example.org/",
        ] {
            assert!(at(bad).is_err(), "{bad}");
        }
        assert_eq!(
            follow(&login, "https://other.example.org/a?b=1", true).unwrap(),
            "https://mail.example.org/a?b=1"
        );
    }
}
