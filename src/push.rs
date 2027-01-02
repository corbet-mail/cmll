// SPDX-FileCopyrightText: 2027 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Push (RFC 8620 section 7.3): the server says when something changed, over an answer that stays
//! open (server-sent events).
//!
//! What a [`Watch`] gives are states, not changes: whoever waits asks for the changes itself. It
//! never relies on an event having arrived: after every new connection the states are asked for and
//! compared, so that a change made while nothing listened is found too. A state counts as known
//! only once it has been given to the caller: one that was seen when something else then failed
//! is still given.
//!
//! One server of ours (Stalwart, 1.2.4 and 1.4.0) sends no events for what changes in an account
//! that is shared with us, although RFC 8620 asks it to. So the states of accounts that are not
//! our own are also asked for every [`Pace::poll`] while the stream is open, all of them in one
//! request; without that, a mail that arrives in a shared mailbox would not be heard of until the
//! next lost connection. The stream is read in a thread of its own, so that the wait on it ends
//! when the next question is due.

use crate::client::{AccountId, Call, Client, read_failure, retry_after, transport};
use crate::error::{Error, Result};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read as _};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};
use ureq::BodyReader;
use ureq::http::header;

/// Account, type name (such as `Email`), state.
pub type States = BTreeMap<AccountId, BTreeMap<String, String>>;

/// The longest a connection or an answer's head is waited for.
const OPENING: Duration = Duration::from_secs(30);
/// A longer line or event is not one a server of ours sends.
const LONGEST_EVENT: u64 = 1024 * 1024;

/// How long a [`Watch`] waits for what.
#[derive(Debug, Clone, Copy)]
pub struct Pace {
    /// A ping is asked for this often (whole seconds; a server may raise a small value, Stalwart
    /// to 30 s). Twice this long without a byte and the connection is given up: a connection that
    /// died while the machine slept says nothing, not even that it is dead.
    pub ping: Duration,
    /// How often changes are asked for where the server does not push them: all of them when it
    /// gives no event stream, and those of accounts shared with us also when it does.
    pub poll: Duration,
    /// The pause after a lost connection, doubled each time up to `longest_pause`.
    pub pause: Duration,
    pub longest_pause: Duration,
}

impl Default for Pace {
    fn default() -> Pace {
        Pace {
            ping: Duration::from_secs(60),
            poll: Duration::from_secs(300),
            pause: Duration::from_secs(1),
            longest_pause: Duration::from_secs(60),
        }
    }
}

type Stream = BufReader<BodyReader<'static>>;

/// The events of an open stream, as its thread reads them; the first error is the last.
type Heard = Receiver<Result<(String, String)>>;

/// Waits for changes of some types of objects in some accounts. Made by [`Client::watch`].
pub struct Watch<'c> {
    client: &'c Client,
    accounts: Vec<AccountId>,
    types: Vec<String>,
    pace: Pace,
    /// What the caller was last given.
    known: States,
    /// What differs from that and has not been given yet.
    pending: States,
    /// What went wrong last: waited out, or returned, once nothing is left to give.
    trouble: Option<Error>,
    left_out: Vec<(AccountId, String)>,
    stream: Option<Heard>,
    /// When the states were last asked for.
    asked: Instant,
    /// The server gave no stream the last time.
    polling: bool,
    failed: u32,
    /// The wait a server asked for before the next try.
    asked_to_wait: Option<Duration>,
}

enum Opened {
    Stream(Heard),
    /// The server answers, but not with a stream.
    None,
}

impl Client {
    /// `types` are JMAP type names (`Email`, `Mailbox`). Nothing is sent before [`Watch::wait`].
    /// The watch goes on with this client's token: make a new client and watch after
    /// [`Error::Unauthorized`].
    pub fn watch(&self, accounts: &[AccountId], types: &[&str], pace: Pace) -> Watch<'_> {
        Watch {
            client: self,
            accounts: accounts.to_vec(),
            types: types.iter().map(|t| (*t).to_owned()).collect(),
            pace,
            known: States::new(),
            pending: States::new(),
            trouble: None,
            left_out: Vec::new(),
            stream: None,
            asked: Instant::now(),
            polling: false,
            failed: 0,
            asked_to_wait: None,
        }
    }
}

impl Watch<'_> {
    /// Blocks until a state differs from the one given last, and gives those that do; the first
    /// call gives all. Lost connections, timeouts and a server that is out of order are waited
    /// out, for ever. An account shared with us that refuses a method is not watched any more by
    /// this watch ([`Watch::left_out`]), the others are. An error is what waiting cannot repair: a
    /// refused login, a method refused for an account of our own, or no account left.
    pub fn wait(&mut self) -> Result<States> {
        loop {
            if let Some(changed) = self.next(None)? {
                return Ok(changed);
            }
        }
    }

    /// [`Watch::wait`], giving up after about `limit` with `None`: for a caller that has other
    /// things to do now and then. The watch goes on where it was.
    pub fn wait_for(&mut self, limit: Duration) -> Result<Option<States>> {
        self.next(Instant::now().checked_add(limit))
    }

    /// The accounts that refused and are not watched any more, each with the server's error type.
    pub fn left_out(&self) -> &[(AccountId, String)] {
        &self.left_out
    }

    fn next(&mut self, until: Option<Instant>) -> Result<Option<States>> {
        loop {
            // What was seen is given first, whatever happened after.
            if !self.pending.is_empty() {
                let changed = std::mem::take(&mut self.pending);
                for (account, states) in &changed {
                    let known = self.known.entry(account.clone()).or_default();
                    known.extend(states.clone());
                }
                return Ok(Some(changed));
            }
            if let Some(e) = self.trouble.take() {
                if !passes(&e) {
                    return Err(e);
                }
                self.pause(&e);
            }
            if until.is_some_and(|u| Instant::now() >= u) {
                return Ok(None);
            }
            if let Err(e) = self.step(until) {
                self.trouble = Some(e);
            }
        }
    }

    fn pause(&mut self, e: &Error) {
        self.stream = None;
        let doubled = self
            .pace
            .pause
            .saturating_mul(2u32.saturating_pow(self.failed))
            .min(self.pace.longest_pause);
        let asked = self.asked_to_wait.take().or(match e {
            Error::Status { retry_after, .. } => *retry_after,
            _ => None,
        });
        self.failed = self.failed.saturating_add(1);
        std::thread::sleep(asked.map_or(doubled, |a| a.max(doubled)));
    }

    /// One event, or a new connection, or one round of asking; not waiting beyond `until`.
    fn step(&mut self, until: Option<Instant>) -> Result<()> {
        let left = until.map(|u| u.saturating_duration_since(Instant::now()));
        if let Some(heard) = &self.stream {
            let shared = self.shared();
            let due =
                (!shared.is_empty()).then(|| self.pace.poll.saturating_sub(self.asked.elapsed()));
            let got = match due.into_iter().chain(left).min() {
                Some(wait) => heard.recv_timeout(wait),
                None => heard.recv().map_err(|_| RecvTimeoutError::Disconnected),
            };
            match got {
                Ok(got) => {
                    let (name, data) = got?;
                    // Only an event proves that the stream works: a server that takes the
                    // connection and drops it at once must not be asked again without a pause.
                    self.failed = 0;
                    if name == "state" {
                        self.pushed(&data)?;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(Error::Transport("the event stream ended".into()));
                }
            }
            if !shared.is_empty() && self.asked.elapsed() >= self.pace.poll {
                self.ask_shared(&shared)?;
            }
            return Ok(());
        }
        if self.polling {
            let due = self.pace.poll.saturating_sub(self.asked.elapsed());
            std::thread::sleep(left.map_or(due, |left| left.min(due)));
            if self.asked.elapsed() < self.pace.poll {
                return Ok(());
            }
        }
        match self.open()? {
            Opened::Stream(heard) => {
                self.polling = false;
                self.stream = Some(heard);
            }
            Opened::None => self.polling = true,
        }
        // Asked after the stream is open: a change between the two is in one of them. Our own
        // accounts first, so that one of somebody else's that hangs or is out of order does not
        // keep them from us.
        let shared = self.shared();
        let mut own = self.accounts.clone();
        own.retain(|a| !shared.contains(a));
        if !own.is_empty() {
            self.ask(&own)?;
        }
        if !shared.is_empty() {
            self.ask_shared(&shared)?;
        }
        if self.polling {
            self.failed = 0;
        }
        Ok(())
    }

    fn open(&mut self) -> Result<Opened> {
        if self.client.event_url.is_empty() {
            return Ok(Opened::None);
        }
        let ping = self.pace.ping.as_secs().max(1);
        let url = self
            .client
            .event_url
            .replace("{types}", &self.types.join(","))
            .replace("{closeafter}", "no")
            .replace("{ping}", &ping.to_string());
        let response = self
            .client
            .agent
            .get(&url)
            .header(header::AUTHORIZATION, &self.client.authorization)
            .header(header::ACCEPT, "text/event-stream")
            .config()
            // The client's limit is for a whole answer; this one has no end.
            .timeout_global(None)
            .timeout_connect(Some(OPENING))
            .timeout_send_request(Some(OPENING))
            .timeout_recv_response(Some(OPENING))
            .timeout_per_read(Some(Duration::from_secs(ping.saturating_mul(2))))
            .build()
            .call()
            .map_err(|e| Error::from(transport(e)))?;
        let status = response.status().as_u16();
        match status {
            200 => {
                let stream = response
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.starts_with("text/event-stream"));
                if !stream {
                    return Ok(Opened::None);
                }
                let reader = response.into_body().into_reader();
                Ok(Opened::Stream(listen(BufReader::new(reader))?))
            }
            401 | 403 => Err(Error::Unauthorized { status }),
            429 | 503 => {
                self.asked_to_wait = retry_after(response.headers());
                Err(Error::Status {
                    status,
                    problem: None,
                    retry_after: self.asked_to_wait,
                })
            }
            _ => Ok(Opened::None),
        }
    }

    /// The watched accounts that are not our own.
    fn shared(&self) -> Vec<AccountId> {
        let mut shared = self.accounts.clone();
        shared.retain(|a| self.is_shared(a));
        shared
    }

    fn is_shared(&self, account: &AccountId) -> bool {
        let listed = self.client.accounts();
        listed.iter().any(|a| a.id == *account && !a.is_personal)
    }

    /// Asks about accounts shared with us. While we also watch one of our own, a question about
    /// the others that fails for a passing reason is only asked again at its next time: ending the
    /// stream for it would end the listening for our own too.
    fn ask_shared(&mut self, shared: &[AccountId]) -> Result<()> {
        match self.ask(shared) {
            Err(e) if passes(&e) && shared.len() < self.accounts.len() => {
                self.asked = Instant::now();
                Ok(())
            }
            other => other,
        }
    }

    /// Asks for the states of these accounts and notes those that differ: every account and type
    /// in one request, split only where the server takes no more calls.
    fn ask(&mut self, accounts: &[AccountId]) -> Result<()> {
        let wanted: Vec<(AccountId, String)> = accounts
            .iter()
            .flat_map(|a| self.types.iter().map(|t| (a.clone(), t.clone())))
            .collect();
        let using: BTreeSet<&str> = self
            .types
            .iter()
            .flat_map(|t| self.client.using_for(t))
            .collect();
        let using: Vec<&str> = using.into_iter().collect();
        let room = self.client.limits().max_calls_in_request.max(1);
        let mut failed = None;
        let mut refused = None;
        for (part, pairs) in wanted.chunks(room).enumerate() {
            let calls: Vec<Call> = pairs
                .iter()
                .enumerate()
                .map(|(i, (account, kind))| {
                    // No ids: only the state is wanted.
                    let args = json!({"accountId": account.as_str(), "ids": []});
                    Call::new(format!("{kind}/get"), args, format!("{part}.{i}"))
                })
                .collect();
            let answers = self.client.call(&using, &calls)?;
            for (call, (account, kind)) in calls.iter().zip(pairs) {
                let answer = answers
                    .iter()
                    .find(|a| a.id() == call.id)
                    .ok_or_else(|| Error::Protocol("a call without an answer".into()));
                match answer.and_then(|a| a.result()) {
                    Ok(value) => match value["state"].as_str() {
                        Some(state) => self.take(account, kind, state),
                        None => {
                            failed = Some(Error::Protocol("an answer without a state".into()));
                        }
                    },
                    // This account will go on refusing: a shared calendar, say, lists mail and
                    // answers no mail method. It must not end the watch of the others.
                    // Never one of our own: its error is the caller's.
                    Err(Error::Method(m)) if !passes_method(&m.kind) && self.is_shared(account) => {
                        self.leave_out(account, &m.kind);
                        refused = Some(Error::Method(m));
                    }
                    Err(e) => failed = Some(e),
                }
            }
        }
        if let (true, Some(e)) = (self.accounts.is_empty(), refused) {
            return Err(e);
        }
        if let Some(e) = failed {
            return Err(e);
        }
        self.asked = Instant::now();
        Ok(())
    }

    fn leave_out(&mut self, account: &AccountId, why: &str) {
        if let Some(at) = self.accounts.iter().position(|a| a == account) {
            self.accounts.remove(at);
            self.pending.remove(account);
            self.left_out.push((account.clone(), why.to_owned()));
        }
    }

    /// A `StateChange` object (RFC 8620 section 7.1); what is not watched is left out.
    fn pushed(&mut self, data: &str) -> Result<()> {
        let value: Value = serde_json::from_str(data)
            .map_err(|_| Error::Protocol("an event that is not JSON".into()))?;
        for (account, kind) in self.watched() {
            if let Some(state) = value["changed"][account.as_str()][&kind].as_str() {
                self.take(&account, &kind, state);
            }
        }
        Ok(())
    }

    fn watched(&self) -> Vec<(AccountId, String)> {
        self.accounts
            .iter()
            .flat_map(|a| self.types.iter().map(|t| (a.clone(), t.clone())))
            .collect()
    }

    /// Notes a state that differs from what was given or noted last.
    fn take(&mut self, account: &AccountId, kind: &str, state: &str) {
        let last = [&self.pending, &self.known]
            .iter()
            .find_map(|states| states.get(account)?.get(kind));
        if last.is_none_or(|last| last != state) {
            let of_account = self.pending.entry(account.clone()).or_default();
            of_account.insert(kind.to_owned(), state.to_owned());
        }
    }
}

fn passes_method(kind: &str) -> bool {
    matches!(kind, "serverFail" | "serverUnavailable")
}

/// Whether the same request may succeed later.
fn passes(e: &Error) -> bool {
    match e {
        Error::Transport(_)
        | Error::Timeout
        | Error::Status { .. }
        | Error::Protocol(_)
        | Error::TooLarge { .. } => true,
        Error::Method(m) => passes_method(&m.kind),
        _ => false,
    }
}

/// Reads the stream in a thread of its own. The thread ends with the stream, or at the next event
/// after nobody listens any more; a silent connection ends it after two ping intervals.
fn listen(mut stream: Stream) -> Result<Heard> {
    let (said, heard) = mpsc::sync_channel(16);
    std::thread::Builder::new()
        .name("jmap-events".into())
        .spawn(move || {
            loop {
                let next = event(&mut stream);
                let last = next.is_err();
                if said.send(next).is_err() || last {
                    return;
                }
            }
        })
        .map_err(Error::Io)?;
    Ok(heard)
}

/// The next event: its name and data (the format of the HTML standard, "server-sent events").
/// Lines end in LF or CR LF. Comments and other fields are passed over.
fn event(from: &mut impl BufRead) -> Result<(String, String)> {
    let (mut name, mut data) = (String::new(), String::new());
    let mut line = Vec::new();
    let mut size = 0;
    loop {
        line.clear();
        let read = from
            .take(LONGEST_EVENT - size + 1)
            .read_until(b'\n', &mut line)
            .map_err(|e| Error::from(read_failure(e)))?;
        size += read as u64;
        if size > LONGEST_EVENT {
            return Err(Error::TooLarge {
                limit: LONGEST_EVENT,
            });
        }
        if line.pop() != Some(b'\n') {
            return Err(Error::Transport("the event stream ended".into()));
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.is_empty() {
            if !name.is_empty() || !data.is_empty() {
                return Ok((name, data));
            }
            continue;
        }
        let text = String::from_utf8_lossy(&line);
        let (field, value) = text.split_once(':').unwrap_or((&text, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => value.clone_into(&mut name),
            "data" => {
                if !data.is_empty() {
                    data.push('\n');
                }
                data.push_str(value);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(text: &str) -> Vec<(String, String)> {
        let mut from = text.as_bytes();
        std::iter::from_fn(|| event(&mut from).ok()).collect()
    }

    #[test]
    fn the_format_of_the_events() {
        let text = ": a comment\r\n\r\nevent: state\r\ndata: {\"a\":\ndata:1}\nid: 7\n\n\
                    \nevent:ping\ndata: {}\n\nevent: cut\ndata: off\n";
        assert_eq!(
            events(text),
            [
                ("state".to_owned(), "{\"a\":\n1}".to_owned()),
                ("ping".to_owned(), "{}".to_owned()),
            ]
        );
    }

    #[test]
    fn an_event_without_end_is_not_collected_for_ever() {
        let one_line = vec![b'x'; 2 * LONGEST_EVENT as usize];
        let many_lines = "data: y\n".repeat(LONGEST_EVENT as usize / 4);
        for text in [one_line, many_lines.into_bytes()] {
            let e = event(&mut text.as_slice()).unwrap_err();
            assert!(matches!(e, Error::TooLarge { .. }), "{e}");
        }
    }
}
