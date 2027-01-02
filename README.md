# cmll

The shared code of the mail tools (the `l` letter of the mail family): a blocking JMAP client (RFC 8620) in Rust, and the helpers for mail (RFC 8621) that more than one tool needs. A library, no program.

```rust
use cmll::{Client, Login, Secret, Value};

let login = Login::basic("https://mail.example.org", "user@example.org", Secret::new(password));
let client = Client::connect(&login)?.read_only();
let account = client.account("user@example.org")?;
let ids = client.ids(&account, "Email", Value::Null, Value::Null)?;
let got = client.get(&account, "Email", &ids, &["id", "size"])?;
```

## The client

| Method | What it does |
|---|---|
| `Client::connect` | opens the session (`/.well-known/jmap`, or the URL itself when it has a path) |
| `read_only` | refuses every method that could change something, and `upload`, before anything is sent |
| `accounts`, `account` | the accounts of the session; one by its name |
| `call` | one request with several method calls, back references included |
| `ids`, `ids_paged` | every id a query matches; complete while objects arrive and leave only if the order is fixed: unsorted, or sorted by something that does not change, such as `receivedAt` |
| `get`, `get_all` | objects by id or all of them, split as the server's limits require |
| `changes` | everything since a state, all pages merged |
| `set` | create, update, destroy, with `ifInState`; refused objects with their reason |
| `download`, `upload` | blobs, with a size limit |
| `watch` | waits until something changes, see [Push](#push) |
| `mail::folders` | the folder tree with paths and roles |
| `mail::digests` | SHA-256 of blobs, computed by the server (RFC 9404) |
| `mail::import` | emails from uploaded blobs, split as the limits require |

A `Login` is basic (`Login::basic`, also the master form `admin%user`) or a bearer token (`Login::bearer`), with these settings:

| Setting | Meaning | Default |
|---|---|---|
| `ca_pem` | trust exactly these certificate authorities | the system's (Mozilla's where there are none) |
| `keep_origin` | send everything to the address given, taking only the paths from the session | off: a session naming another host, port or scheme is refused |
| `timeout` | time for one request, its answer included | 300 s |
| `max_answer` | largest answer to a method call | 64 MiB |
| `retry` | repeats of a read, and the first wait | 3, 1 s doubled each time |

## Push

`Client::watch(accounts, types, pace)` listens to the server's event source (RFC 8620 section 7.3) and `Watch::wait` blocks until a state differs from the one it gave last; the first call gives all.

```rust
use cmll::{Client, Pace};

let account = client.account("user@example.org")?;
let mut watch = client.watch(&[account], &["Email"], Pace::default());
loop {
    let states = watch.wait()?; // account -> type -> state; then ask for the changes
}
```

Nothing is missed that an event would have said: after every new connection the states are asked for and compared. A connection with no byte for two ping intervals is given up; lost connections are made again with growing pauses; a server without an event source is asked every few minutes, and so are accounts shared with us while listening, as not every server sends events for them (Stalwart 1.2.4 and 1.4.0 do not). Our own accounts are asked first and the shared ones in a request of their own: when that fails for a passing reason, the stream stays open and it is asked again at its next time. A change once seen is given, also when the next question fails. An account shared with us that refuses (one that lists mail but answers no mail method, such as a shared calendar, or one that is gone) is not watched any more by this watch and is named in `Watch::left_out`; the others are. An error is only what waiting cannot repair (a refused login, a method refused for an account of our own, no account left): then make a new client and a new watch. `Watch::wait_for` is `wait` giving up after about a given time, for a caller that has other things to do now and then.

| `Pace` | Meaning | Default |
|---|---|---|
| `ping` | the ping asked for, in whole seconds; a server may raise a small value (Stalwart to 30 s) | 60 s |
| `poll` | how often to ask where nothing is pushed (no event source; accounts shared with us), all in one request | 5 min |
| `pause`, `longest_pause` | after a lost connection, doubled up to the longest | 1 s, 60 s |

## Signing in at an identity provider

`signin` takes the place of a stored password: the device authorization grant (RFC 8628) as a public client, and a session file (0600, in a folder 0700) that several programs share and renew once. `Session::open(path, server)` takes the server the program is configured for and refuses a session for another one. A program offers two commands of its own (`SignIn::start` and `Pending::wait`; `Session::sign_out`) and asks `Session::login` for a bearer `Login` wherever it used a password. `signin::default_path` is the file they share when none is configured. The module's documentation has the example and the rules: where a token may go, what is refused, and what a lost answer costs.

## Rules it keeps

- https only; plain http only to a loopback address. A redirect is followed only on the same origin, and never for a `POST`. No proxy is taken from the environment.
- At log level `trace` the HTTP layer writes the raw request, login included: a program never sets that level for it.
- No secret, address or server free text in an error or `Debug` output. `MethodError::description` and `Refusal::value` hold the server's words for those who ask.
- Reads are repeated on a lost connection, 429 and 503 (`Retry-After` kept, a wait over two minutes is not waited for). A request that can change something is never repeated: after `Error::Transport` or `Error::Timeout` its outcome is unknown.
- An answer that lacks what was asked for is an error, never an empty list.
- A `set` larger than the server takes is sent in parts. When `if_in_state` was given, each holds to the state the one before left. A failure after the first part is `Error::Partial`; an object too large for the server is only found when its part is refused, after earlier parts were sent. A change that refers to its own creation ids (`#name`) is never split.
- `call` is not split: a request over `maxCallsInRequest` or `maxSizeRequest` is refused before it is sent.

## Limits of what it does

- No push over WebSocket or to a web hook, and no asynchronous interface.
- `maxConcurrentRequests` is not enforced: a program that shares a `Client` between threads keeps within it itself.
- The session is read once; accounts added later need a new `Client`.
- Stalwart's `x:` registry objects have no state: `Got::state` is empty for them, as for `Blob`.
- Stalwart does not refuse a `sinceState` it never gave; `changes` then lists everything. Keep states from this account only.

## Build and test

    cargo test --locked

The tests in `tests/it/real.rs`, and one of `tests/it/signin.rs`, run against a throwaway Stalwart on the loopback address and are skipped, saying so, unless both are set:

| Variable | Program |
|---|---|
| `CMLL_TEST_STALWART` | the Stalwart server |
| `CMLL_TEST_STALWART_CLI` | the Stalwart command line tool |

## Licence

LGPL-3.0-only WITH LGPL-3.0-linking-exception. See `LICENSE`, `LICENSES/` and `REUSE.toml`.
