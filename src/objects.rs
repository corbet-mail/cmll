// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The standard methods (RFC 8620 section 5): query, get, changes, set.

use crate::capability as cap;
use crate::client::{AccountId, Call, Client, Response};
use crate::error::{Error, Result, kind_word};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;

/// The answer to a get.
#[derive(Clone, Default)]
pub struct Got {
    /// The state of this kind of object; empty for `Blob` and for a Stalwart server's `x:` objects,
    /// which have none. When the list was split, the state of the first part, the oldest.
    pub state: String,
    pub list: Vec<Value>,
    pub not_found: Vec<String>,
}

impl fmt::Debug for Got {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Got")
            .field("state", &self.state)
            .field("list", &self.list.len())
            .field("not_found", &self.not_found.len())
            .finish()
    }
}

/// What changed between a state and now, all pages taken together.
#[derive(Debug, Clone, Default)]
pub struct Changes {
    pub old_state: String,
    pub new_state: String,
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub destroyed: Vec<String>,
}

/// A change for [`Client::set`].
#[derive(Clone, Default)]
pub struct Set {
    /// Creation id to the new object.
    pub create: Map<String, Value>,
    /// Object id to its patch.
    pub update: Map<String, Value>,
    pub destroy: Vec<String>,
    /// Change nothing unless the objects are still in this state.
    pub if_in_state: Option<String>,
    /// Further arguments of the method, such as `onDestroyRemoveEmails` or `onSuccessActivateScript`.
    pub extra: Map<String, Value>,
}

/// Why one object was not created, changed or destroyed.
#[derive(Clone)]
pub struct Refusal {
    pub kind: String,
    /// The properties at fault, where the server names them.
    pub properties: Vec<String>,
    /// The whole `SetError`. It may quote private data: do not log it.
    pub value: Value,
}

impl From<Value> for Refusal {
    /// From a `SetError`.
    fn from(value: Value) -> Refusal {
        Refusal {
            kind: kind_word(value["type"].as_str()),
            properties: strings(&value["properties"], "", "").unwrap_or_default(),
            value,
        }
    }
}

impl fmt::Debug for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Refusal")
            .field("kind", &self.kind)
            .field("properties", &self.properties.len())
            .finish_non_exhaustive()
    }
}

/// The answer to a set. Every object asked about is in one of the maps.
#[derive(Clone, Default)]
pub struct SetAnswer {
    pub old_state: Option<String>,
    pub new_state: String,
    /// Creation id to what the server filled in, the `id` among it.
    pub created: BTreeMap<String, Value>,
    pub updated: BTreeMap<String, Value>,
    pub destroyed: Vec<String>,
    pub not_created: BTreeMap<String, Refusal>,
    pub not_updated: BTreeMap<String, Refusal>,
    pub not_destroyed: BTreeMap<String, Refusal>,
    /// Answers the server added of itself (RFC 8620 section 5.4).
    pub implicit: Vec<Response>,
}

impl SetAnswer {
    /// Whether nothing was refused, in the answers the server added of itself as well.
    pub fn complete(&self) -> bool {
        self.not_created.is_empty()
            && self.not_updated.is_empty()
            && self.not_destroyed.is_empty()
            && self.implicit.iter().all(|r| {
                r.result().is_ok_and(|args| {
                    ["notCreated", "notUpdated", "notDestroyed"]
                        .iter()
                        .all(|k| args[k].as_object().is_none_or(|m| m.is_empty()))
                })
            })
    }

    /// The id of the object created under this creation id.
    pub fn created_id(&self, creation_id: &str) -> Option<&str> {
        self.created.get(creation_id)?["id"].as_str()
    }
}

impl fmt::Debug for SetAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetAnswer")
            .field("new_state", &self.new_state)
            .field("created", &self.created.len())
            .field("updated", &self.updated.len())
            .field("destroyed", &self.destroyed.len())
            .field("not_created", &self.not_created)
            .field("not_updated", &self.not_updated)
            .field("not_destroyed", &self.not_destroyed)
            .finish()
    }
}

fn lacks(method: &str, what: &str) -> Error {
    Error::Protocol(format!("`{method}` answered without {what}"))
}

fn text<'a>(answer: &'a Value, key: &str, method: &str) -> Result<&'a str> {
    answer[key].as_str().ok_or_else(|| lacks(method, key))
}

fn strings(value: &Value, method: &str, what: &str) -> Result<Vec<String>> {
    value
        .as_array()
        .ok_or_else(|| lacks(method, what))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| lacks(method, what))
        })
        .collect()
}

/// The bytes a request needs around its ids or objects.
const ENVELOPE: usize = 1024;

impl Client {
    /// The capabilities to name for an object type; all the server has for a type not known here.
    pub(crate) fn using_for(&self, object: &str) -> Vec<&str> {
        let one = match object {
            _ if object.starts_with("x:") => cap::STALWART,
            "Core" | "PushSubscription" => return vec![cap::CORE],
            "Email" | "Mailbox" | "Thread" | "SearchSnippet" => cap::MAIL,
            "Identity" | "EmailSubmission" => cap::SUBMISSION,
            "VacationResponse" => cap::VACATION,
            "SieveScript" => cap::SIEVE,
            "Blob" => cap::BLOB,
            "Quota" => cap::QUOTA,
            "AddressBook" | "ContactCard" => cap::CONTACTS,
            "Calendar" | "CalendarEvent" | "CalendarEventNotification" | "ParticipantIdentity" => {
                cap::CALENDARS
            }
            "Principal" | "ShareNotification" => cap::PRINCIPALS,
            "FileNode" => cap::FILENODE,
            _ => return self.capabilities().iter().map(String::as_str).collect(),
        };
        vec![cap::CORE, one]
    }

    /// One method call whose refusal ends the operation.
    fn one(&self, object: &str, verb: &str, args: Value) -> Result<Value> {
        let call = Call::new(format!("{object}/{verb}"), args, "0");
        let mut answers = self.call(&self.using_for(object), &[call])?;
        answers.swap_remove(0).into_result()
    }

    /// The ids of every object that matches `filter`, in the order of `sort` (`Value::Null` for
    /// neither). An object that is there for the whole reading is in the list exactly once, **provided
    /// the order does not change meanwhile**: no `sort`, or one by a property that is fixed for an
    /// object's life, such as `receivedAt`. Sorted by one that changes during the reading, objects can
    /// be missed without an error. The same holds for an object that only starts or stops matching
    /// `filter` while it is read.
    pub fn ids(
        &self,
        a: &AccountId,
        object: &str,
        filter: Value,
        sort: Value,
    ) -> Result<Vec<String>> {
        self.ids_paged(a, object, filter, sort, 0, &mut |_| Ok(()))
    }

    /// The same in pages of at most `page` ids (0: the server's `maxObjectsInGet`); `each` sees every
    /// page as it arrives.
    ///
    /// A page starts after the last id of the one before (`anchor`), not at a number: an object that
    /// leaves between two pages would move the rest up and one id would never be seen. When the anchor
    /// itself has left, the id before it takes its place. So `each` may see an id that is not in the
    /// final list, and, when several left at once, see one twice.
    pub fn ids_paged(
        &self,
        a: &AccountId,
        object: &str,
        filter: Value,
        sort: Value,
        page: usize,
        each: &mut dyn FnMut(&[String]) -> Result<()>,
    ) -> Result<Vec<String>> {
        let method = format!("{object}/query");
        let page = if page == 0 {
            self.limits().max_objects_in_get
        } else {
            page
        };
        let mut out: Vec<String> = Vec::new();
        let mut seen = HashSet::new();
        // The longest the list has been, and the anchors the server has not found.
        let (mut longest, mut misses) = (0, 0);
        loop {
            let mut args = json!({ "accountId": a.as_str(), "limit": page });
            if !filter.is_null() {
                args["filter"] = filter.clone();
            }
            if !sort.is_null() {
                args["sort"] = sort.clone();
            }
            match out.last() {
                Some(last) => {
                    args["anchor"] = json!(last);
                    args["anchorOffset"] = json!(1);
                }
                None => args["position"] = json!(0),
            }
            let answer = match self.one(object, "query", args) {
                Ok(answer) => answer,
                Err(Error::Method(e)) if e.kind == "anchorNotFound" => match out.pop() {
                    Some(gone) => {
                        misses += 1;
                        // Objects that leave cost one miss each; far more than were ever listed
                        // means that the server does not find anchors it has just named.
                        if misses > 2 * longest + 16 {
                            return Err(Error::Protocol(format!(
                                "`{method}` keeps losing its anchor, so the list cannot be completed"
                            )));
                        }
                        seen.remove(&gone);
                        continue;
                    }
                    None => return Err(Error::Method(e)),
                },
                Err(e) => return Err(e),
            };
            let ids = strings(&answer["ids"], &method, "ids")?;
            if ids.is_empty() {
                return Ok(out);
            }
            let before = out.len();
            out.extend(ids.iter().filter(|id| seen.insert((*id).clone())).cloned());
            if out.len() == before {
                return Err(Error::Protocol(format!(
                    "`{method}` does not move past its anchor, so the list cannot be completed"
                )));
            }
            longest = longest.max(out.len());
            each(&ids)?;
        }
    }

    /// The named objects with these properties (none named: all of them). The list is split as the
    /// server's limits require. Every id asked for is in `list` or in `not_found`.
    pub fn get(
        &self,
        a: &AccountId,
        object: &str,
        ids: &[String],
        properties: &[&str],
    ) -> Result<Got> {
        let limits = self.limits();
        let room = limits
            .max_size_request
            .saturating_sub(ENVELOPE + properties.iter().map(|p| p.len() + 4).sum::<usize>());
        let mut all = Got::default();
        let mut rest = ids;
        loop {
            let mut take = 0;
            let mut size = 0;
            while take < rest.len() && take < limits.max_objects_in_get {
                size += rest[take].len() + 4;
                if size > room && take > 0 {
                    break;
                }
                take += 1;
            }
            let (part, after) = rest.split_at(take);
            let got = self.get_part(a, object, Some(part), properties)?;
            if all.state.is_empty() {
                all.state = got.state;
            }
            all.list.extend(got.list);
            all.not_found.extend(got.not_found);
            rest = after;
            if rest.is_empty() {
                return Ok(all);
            }
        }
    }

    /// Every object of the type. When one answer cannot be trusted to hold them all (the server
    /// refuses, or answers `maxObjectsInGet` objects or more: Stalwart cuts its `x:` lists there
    /// without saying so), the ids are queried and fetched in parts. For a type without a query
    /// method that is an error.
    pub fn get_all(&self, a: &AccountId, object: &str, properties: &[&str]) -> Result<Got> {
        let max = self.limits().max_objects_in_get;
        let unsure = match self.get_part(a, object, None, properties) {
            Ok(got) if got.list.len() < max => return Ok(got),
            Ok(_) => Error::Limit(format!(
                "`{object}/get` answered {max} objects or more, which may not be all, and the type has no query"
            )),
            Err(Error::Method(refused)) if refused.kind == "requestTooLarge" => {
                Error::Method(refused)
            }
            Err(e) => return Err(e),
        };
        match self.ids(a, object, Value::Null, Value::Null) {
            Ok(ids) => self.get(a, object, &ids, properties),
            Err(Error::Method(e)) if e.kind == "unknownMethod" => Err(unsure),
            Err(e) => Err(e),
        }
    }

    fn get_part(
        &self,
        a: &AccountId,
        object: &str,
        ids: Option<&[String]>,
        properties: &[&str],
    ) -> Result<Got> {
        let method = format!("{object}/get");
        let mut args = json!({ "accountId": a.as_str(), "ids": ids });
        if !properties.is_empty() {
            args["properties"] = json!(properties);
        }
        let mut answer = self.one(object, "get", args)?;
        let state = match answer["state"].as_str() {
            Some(s) => s.to_owned(),
            // Blobs and a Stalwart server's registry objects have none.
            None if object == "Blob" || object.starts_with("x:") => String::new(),
            None => return Err(lacks(&method, "state")),
        };
        let not_found = match &answer["notFound"] {
            Value::Null => Vec::new(),
            v => strings(v, &method, "notFound")?,
        };
        let Value::Array(list) = answer["list"].take() else {
            return Err(lacks(&method, "list"));
        };
        if let Some(ids) = ids {
            let mut there: HashSet<&str> = not_found.iter().map(String::as_str).collect();
            there.extend(list.iter().filter_map(|o| o["id"].as_str()));
            if ids.iter().any(|id| !there.contains(id.as_str())) {
                return Err(lacks(&method, "an object that was asked for"));
            }
        }
        Ok(Got {
            state,
            list,
            not_found,
        })
    }

    /// Everything that changed since `since`. `cannotCalculateChanges` comes back as a method error:
    /// read everything again then.
    pub fn changes(&self, a: &AccountId, object: &str, since: &str) -> Result<Changes> {
        let method = format!("{object}/changes");
        let mut created = BTreeSet::new();
        let mut updated = BTreeSet::new();
        let mut destroyed = BTreeSet::new();
        let mut state = since.to_owned();
        let mut passed = HashSet::new();
        loop {
            let answer = self.one(
                object,
                "changes",
                json!({ "accountId": a.as_str(), "sinceState": state }),
            )?;
            for id in strings(&answer["created"], &method, "created")? {
                created.insert(id);
            }
            for id in strings(&answer["updated"], &method, "updated")? {
                if !created.contains(&id) {
                    updated.insert(id);
                }
            }
            for id in strings(&answer["destroyed"], &method, "destroyed")? {
                updated.remove(&id);
                if !created.remove(&id) {
                    destroyed.insert(id);
                }
            }
            let next = text(&answer, "newState", &method)?.to_owned();
            let more = answer["hasMoreChanges"]
                .as_bool()
                .ok_or_else(|| lacks(&method, "hasMoreChanges"))?;
            if more && !passed.insert(next.clone()) {
                return Err(Error::Protocol(format!("`{method}` does not move on")));
            }
            state = next;
            if !more {
                return Ok(Changes {
                    old_state: since.to_owned(),
                    new_state: state,
                    created: created.into_iter().collect(),
                    updated: updated.into_iter().collect(),
                    destroyed: destroyed.into_iter().collect(),
                });
            }
        }
    }

    /// Creates, updates and destroys. A change larger than the server takes is split into several
    /// requests; if a later one fails, the error is [`Error::Partial`]. When `if_in_state` was given,
    /// each request holds to the state the one before left; without it, none is guarded. A single
    /// object too large for the server is found only when its request is refused, after earlier
    /// parts were sent. A change that uses creation ids (`#name`) is never split. Never repeated:
    /// after a lost connection, read before trying again.
    pub fn set(&self, a: &AccountId, object: &str, change: Set) -> Result<SetAnswer> {
        let method = format!("{object}/set");
        if self.read_only {
            return Err(Error::ReadOnly { method });
        }
        let parts = self.split(change)?;
        let mut all = SetAnswer::default();
        let mut state: Option<String> = None;
        for (n, mut part) in parts.into_iter().enumerate() {
            if n > 0 && part.if_in_state.is_some() {
                part.if_in_state = state.take();
            }
            match self.set_part(a, object, &part) {
                Ok(answer) => {
                    state = Some(answer.new_state.clone());
                    if n == 0 {
                        all.old_state = answer.old_state;
                    }
                    all.new_state = answer.new_state;
                    all.created.extend(answer.created);
                    all.updated.extend(answer.updated);
                    all.destroyed.extend(answer.destroyed);
                    all.not_created.extend(answer.not_created);
                    all.not_updated.extend(answer.not_updated);
                    all.not_destroyed.extend(answer.not_destroyed);
                    all.implicit.extend(answer.implicit);
                }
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

    /// Cuts a change into parts within `maxObjectsInSet` and `maxSizeRequest`, in the order the server
    /// works through one (create, update, destroy).
    fn split(&self, change: Set) -> Result<Vec<Set>> {
        let limits = self.limits();
        let extra: usize = change
            .extra
            .iter()
            .map(|(k, v)| k.len() + v.to_string().len() + 4)
            .sum();
        let room = limits.max_size_request.saturating_sub(ENVELOPE + extra);
        let count = change.create.len() + change.update.len() + change.destroy.len();
        let size: usize = change
            .create
            .iter()
            .chain(&change.update)
            .map(|(k, v)| entry_size(k, v))
            .sum::<usize>()
            + change.destroy.iter().map(|id| id.len() + 4).sum::<usize>();
        if count <= limits.max_objects_in_set && size <= room {
            return Ok(vec![change]);
        }
        let references: HashSet<String> = change.create.keys().map(|k| format!("#{k}")).collect();
        let refers = change
            .create
            .values()
            .chain(change.update.values())
            .chain(change.extra.values())
            .any(|v| mentions(v, &references))
            || change
                .update
                .keys()
                .chain(&change.destroy)
                .any(|k| references.contains(k));
        if refers {
            return Err(Error::Limit(
                "a change that uses creation ids is too large for one request".into(),
            ));
        }
        let empty = Set {
            if_in_state: change.if_in_state,
            extra: change.extra,
            ..Set::default()
        };
        let mut parts = vec![empty.clone()];
        let (mut n, mut bytes) = (0usize, 0usize);
        let mut place = |size: usize, add: &mut dyn FnMut(&mut Set)| {
            if n > 0 && (n == limits.max_objects_in_set || bytes + size > room) {
                parts.push(empty.clone());
                (n, bytes) = (0, 0);
            }
            n += 1;
            bytes += size;
            add(parts.last_mut().expect("there is always a part"));
        };
        for (k, v) in change.create {
            place(entry_size(&k, &v), &mut |p| {
                p.create.insert(k.clone(), v.clone());
            });
        }
        for (k, v) in change.update {
            place(entry_size(&k, &v), &mut |p| {
                p.update.insert(k.clone(), v.clone());
            });
        }
        for id in change.destroy {
            place(id.len() + 4, &mut |p| p.destroy.push(id.clone()));
        }
        Ok(parts)
    }

    fn set_part(&self, a: &AccountId, object: &str, change: &Set) -> Result<SetAnswer> {
        let method = format!("{object}/set");
        let mut args = change.extra.clone();
        args.insert("accountId".into(), json!(a.as_str()));
        if let Some(state) = &change.if_in_state {
            args.insert("ifInState".into(), json!(state));
        }
        if !change.create.is_empty() {
            args.insert("create".into(), Value::Object(change.create.clone()));
        }
        if !change.update.is_empty() {
            args.insert("update".into(), Value::Object(change.update.clone()));
        }
        if !change.destroy.is_empty() {
            args.insert("destroy".into(), json!(change.destroy));
        }
        let call = Call::new(method.clone(), Value::Object(args), "0");
        let mut using = self.using_for(object);
        // these make the server call `Email/set`, and it behaves as if it knew no mail unless asked to
        // (RFC 8620 section 3.3; the examples of RFC 8621 section 7.5 name it)
        if object == "EmailSubmission"
            && change.extra.keys().any(|k| k.starts_with("onSuccess"))
            && self.capabilities().iter().any(|c| c == cap::MAIL)
        {
            using.push(cap::MAIL);
        }
        let mut answers = self.call(&using, &[call])?.into_iter();
        let first = answers
            .next()
            .ok_or_else(|| lacks(&method, "a response"))?
            .into_result()?;
        let map = |key: &str| -> BTreeMap<String, Value> {
            first[key]
                .as_object()
                .map(|m| m.clone().into_iter().collect())
                .unwrap_or_default()
        };
        let refused = |key: &str| -> BTreeMap<String, Refusal> {
            map(key)
                .into_iter()
                .map(|(id, value)| (id, Refusal::from(value)))
                .collect()
        };
        let answer = SetAnswer {
            old_state: first["oldState"].as_str().map(str::to_owned),
            // Some servers leave the state out for objects that have none.
            new_state: first["newState"].as_str().unwrap_or_default().to_owned(),
            created: map("created"),
            updated: map("updated"),
            destroyed: match &first["destroyed"] {
                Value::Null => Vec::new(),
                v => strings(v, &method, "destroyed")?,
            },
            not_created: refused("notCreated"),
            not_updated: refused("notUpdated"),
            not_destroyed: refused("notDestroyed"),
            implicit: answers.collect(),
        };
        // an object named `#creationId` is answered for under the id it got (RFC 8620 section 5.3)
        let real = |key: &str| {
            key.strip_prefix('#')
                .and_then(|new| answer.created.get(new)?["id"].as_str())
        };
        let unanswered = change
            .create
            .keys()
            .any(|k| !answer.created.contains_key(k) && !answer.not_created.contains_key(k))
            || change.update.keys().any(|k| {
                !answer.updated.contains_key(k)
                    && !real(k).is_some_and(|id| answer.updated.contains_key(id))
                    && !answer.not_updated.contains_key(k)
                    && !real(k).is_some_and(|id| answer.not_updated.contains_key(id))
            })
            || change.destroy.iter().any(|k| {
                !answer.destroyed.contains(k)
                    && !real(k).is_some_and(|id| answer.destroyed.iter().any(|d| d == id))
                    && !answer.not_destroyed.contains_key(k)
                    && !real(k).is_some_and(|id| answer.not_destroyed.contains_key(id))
            });
        if unanswered {
            return Err(lacks(&method, "the outcome of an object"));
        }
        Ok(answer)
    }
}

fn entry_size(key: &str, value: &Value) -> usize {
    key.len() + value.to_string().len() + 4
}

fn mentions(value: &Value, references: &HashSet<String>) -> bool {
    match value {
        Value::String(s) => references.contains(s),
        Value::Array(a) => a.iter().any(|v| mentions(v, references)),
        Value::Object(o) => o
            .iter()
            .any(|(k, v)| references.contains(k) || mentions(v, references)),
        _ => false,
    }
}
