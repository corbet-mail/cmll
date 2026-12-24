// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Blobs over HTTP (RFC 8620 section 6).

use crate::client::{AccountId, Client, Send};
use crate::error::{Error, Result};
use serde_json::Value;
use std::io::Write;

/// Percent-encodes everything but the unreserved characters.
fn encoded(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

impl Client {
    /// Writes a blob to `to` and returns its length. A blob longer than `max` bytes is an error, and
    /// no more than `max` bytes are written. After an error, what was written is incomplete.
    pub fn download(&self, a: &AccountId, blob: &str, to: &mut dyn Write, max: u64) -> Result<u64> {
        let url = self
            .download_url
            .replace("{accountId}", &encoded(a.as_str()))
            .replace("{blobId}", &encoded(blob))
            .replace("{type}", &encoded("application/octet-stream"))
            .replace("{name}", "blob");
        self.stream(&url, to, max)
    }

    /// Stores a blob of the media type `kind` and returns its id. Never repeated.
    pub fn upload(&self, a: &AccountId, kind: &str, from: &[u8]) -> Result<String> {
        if self.read_only {
            return Err(Error::ReadOnly {
                method: "upload".into(),
            });
        }
        let limit = self.limits().max_size_upload;
        if from.len() as u64 > limit {
            return Err(Error::Limit(format!(
                "a blob of {} bytes, the server takes {limit}",
                from.len()
            )));
        }
        let url = self.upload_url.replace("{accountId}", &encoded(a.as_str()));
        let send = Send::Post {
            content_type: kind,
            body: from,
        };
        let raw = self.exchange(&url, send, false, 64 * 1024)?;
        serde_json::from_slice::<Value>(&raw)
            .ok()
            .and_then(|v| v["blobId"].as_str().map(str::to_owned))
            .ok_or_else(|| Error::Protocol("an upload was answered without blobId".into()))
    }
}
