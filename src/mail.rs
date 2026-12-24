// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! What the mail tools share: the folders with their paths and roles, content digests and import.

use crate::capability;
use crate::{AccountId, Call, Client, Error, Refusal, Result, SetAnswer, Value};
use base64::Engine as _;
use serde_json::{Map, json};
use std::collections::{HashMap, HashSet};
use std::fmt;

/// A folder (`Mailbox`).
#[derive(Clone)]
pub struct Folder {
    pub id: String,
    pub name: String,
    pub parent: Option<String>,
    pub role: Option<String>,
    /// The names from the top folder down to this one. A name may hold `/`. Where a parent is not
    /// visible to this login (a shared subfolder), the path starts below it.
    pub path: Vec<String>,
}

impl fmt::Debug for Folder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Folder")
            .field("id", &self.id)
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

/// The folders of an account, sorted by path.
#[derive(Debug, Clone, Default)]
pub struct Folders {
    /// The state of the account's mailboxes, for `ifInState`.
    pub state: String,
    pub list: Vec<Folder>,
}

impl Folders {
    pub fn by_id(&self, id: &str) -> Option<&Folder> {
        self.list.iter().find(|f| f.id == id)
    }

    pub fn by_role(&self, role: &str) -> Option<&Folder> {
        self.list.iter().find(|f| f.role.as_deref() == Some(role))
    }

    pub fn by_path(&self, path: &[&str]) -> Option<&Folder> {
        self.list
            .iter()
            .find(|f| f.path.iter().map(String::as_str).eq(path.iter().copied()))
    }
}

/// Every folder of the account with its path.
pub fn folders(client: &Client, a: &AccountId) -> Result<Folders> {
    let got = client.get_all(a, "Mailbox", &["id", "name", "parentId", "role"])?;
    tree(got.state, &got.list)
}

fn tree(state: String, list: &[Value]) -> Result<Folders> {
    let bad = |why: &str| Error::Protocol(format!("the folder list {why}"));
    let mut named: HashMap<&str, (&str, Option<&str>, Option<&str>)> = HashMap::new();
    for m in list {
        let (Some(id), Some(name)) = (m["id"].as_str(), m["name"].as_str()) else {
            return Err(bad("holds a folder without id or name"));
        };
        named.insert(id, (name, m["parentId"].as_str(), m["role"].as_str()));
    }
    let mut out = Vec::with_capacity(named.len());
    for (id, (name, parent, role)) in &named {
        let mut path = vec![(*name).to_owned()];
        let mut above = *parent;
        let mut passed = HashSet::from([*id]);
        while let Some(up) = above {
            if !passed.insert(up) {
                return Err(bad("holds a loop"));
            }
            let Some((name, next, _)) = named.get(up) else {
                break;
            };
            path.push((*name).to_owned());
            above = *next;
        }
        path.reverse();
        out.push(Folder {
            id: (*id).to_owned(),
            name: (*name).to_owned(),
            parent: parent.map(str::to_owned),
            role: role.map(str::to_owned),
            path,
        });
    }
    out.sort_by(|a, b| (&a.path, &a.id).cmp(&(&b.path, &b.id)));
    Ok(Folders { state, list: out })
}

/// SHA-256 of the content of blobs, computed by the server (`Blob/get`, RFC 9404): nothing is
/// downloaded. A blob the server does not have is not in the map.
pub fn digests(
    client: &Client,
    a: &AccountId,
    blobs: &[String],
) -> Result<HashMap<String, [u8; 32]>> {
    const DIGEST: &str = "digest:sha-256";
    let offers = client
        .capabilities()
        .iter()
        .map(String::as_str)
        .chain(
            client
                .accounts()
                .iter()
                .filter(|x| &x.id == a)
                .flat_map(|x| x.capabilities.iter().map(String::as_str)),
        )
        .any(|c| c == capability::BLOB);
    if !offers {
        return Err(Error::Protocol(
            "the server does not offer the Blob extension (RFC 9404)".into(),
        ));
    }
    let got = client.get(a, "Blob", blobs, &[DIGEST])?;
    let mut out = HashMap::new();
    for blob in &got.list {
        let digest = blob[DIGEST]
            .as_str()
            .and_then(|d| base64::engine::general_purpose::STANDARD.decode(d).ok())
            .and_then(|d| <[u8; 32]>::try_from(d).ok());
        let (Some(id), Some(digest)) = (blob["id"].as_str(), digest) else {
            return Err(Error::Protocol("a blob came without its digest".into()));
        };
        out.insert(id.to_owned(), digest);
    }
    Ok(out)
}

/// Makes emails of uploaded blobs (`Email/import`): creation id to the `EmailImport` object
/// (`blobId`, `mailboxIds`, `keywords`, `receivedAt`). The answer's `created` and `not_created` hold
/// every creation id. More than the server takes in one request are sent in parts, and a failure
/// after the first part is [`Error::Partial`]. Never repeated: after a lost connection, look for
/// the messages before trying again.
pub fn import(client: &Client, a: &AccountId, emails: Map<String, Value>) -> Result<SetAnswer> {
    let limits = client.limits();
    let room = limits.max_size_request.saturating_sub(1024);
    let mut parts: Vec<Map<String, Value>> = vec![Map::new()];
    let mut size = 0;
    for (key, email) in emails {
        let entry = key.len() + email.to_string().len() + 4;
        let held = parts.last().map_or(0, Map::len);
        if held > 0 && (held == limits.max_objects_in_set || size + entry > room) {
            parts.push(Map::new());
            size = 0;
        }
        size += entry;
        parts
            .last_mut()
            .expect("there is a part")
            .insert(key, email);
    }
    let mut all = SetAnswer::default();
    for (n, part) in parts.into_iter().filter(|p| !p.is_empty()).enumerate() {
        match import_part(client, a, part, &mut all) {
            Ok(()) => {}
            Err(cause) if n > 0 => {
                return Err(Error::Partial {
                    done: Box::new(all),
                    cause: Box::new(cause),
                });
            }
            Err(e) => return Err(e),
        }
    }
    Ok(all)
}

fn import_part(
    client: &Client,
    a: &AccountId,
    emails: Map<String, Value>,
    all: &mut SetAnswer,
) -> Result<()> {
    let asked: Vec<String> = emails.keys().cloned().collect();
    let args = json!({ "accountId": a.as_str(), "emails": emails });
    let call = Call::new("Email/import", args, "0");
    let mut answer = client
        .call(&[capability::CORE, capability::MAIL], &[call])?
        .swap_remove(0)
        .into_result()?;
    let lacks = |what: &str| Error::Protocol(format!("`Email/import` answered without {what}"));
    if let Some(state) = answer["newState"].as_str() {
        all.new_state = state.to_owned();
    }
    for key in asked {
        if let Some(made) = answer["created"].get(&key).filter(|m| m["id"].is_string()) {
            all.created.insert(key, made.clone());
        } else {
            let value = answer
                .get_mut("notCreated")
                .and_then(|refused| refused.get_mut(&key))
                .map(Value::take)
                .ok_or_else(|| lacks("the outcome of an email"))?;
            all.not_created.insert(key, Refusal::from(value));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_roles_and_broken_trees() {
        let list = [
            json!({"id": "c", "name": "Deep", "parentId": "b", "role": null}),
            json!({"id": "a", "name": "Inbox", "parentId": null, "role": "inbox"}),
            json!({"id": "b", "name": "Work", "parentId": "a"}),
        ];
        let folders = tree("s".into(), &list).unwrap();
        assert_eq!(folders.by_role("inbox").unwrap().id, "a");
        assert_eq!(folders.by_path(&["Inbox", "Work", "Deep"]).unwrap().id, "c");
        assert_eq!(folders.list[0].id, "a");
        let shared = [
            json!({"id": "x", "name": "n", "parentId": "not shared"}),
            json!({"id": "z", "name": "below", "parentId": "x"}),
        ];
        let part = tree("s".into(), &shared).unwrap();
        assert_eq!(part.by_path(&["n", "below"]).unwrap().id, "z");
        assert_eq!(
            part.by_id("x").unwrap().parent.as_deref(),
            Some("not shared")
        );
        let loop_ = [
            json!({"id": "x", "name": "n", "parentId": "y"}),
            json!({"id": "y", "name": "m", "parentId": "x"}),
        ];
        assert!(tree("s".into(), &loop_).is_err());
    }
}
