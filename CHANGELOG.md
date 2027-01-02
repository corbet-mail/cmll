# Changelog

## Unreleased (source version 0.1.0)

- A blocking JMAP client: session discovery, basic and bearer login, read-only mode, `call`, `ids`, `get`, `changes`, `set`, `download`, `upload`.
- `signin`: sign-in at an OpenID Connect provider by device code, a shared session file, renewal and sign-out. `Session::open` takes the expected server, `Session::only_for` the expected issuer and client, and an open session refuses a file that was rewritten for another server, issuer, client or person. A new refresh token that was written but not renamed into place is taken over by the next read. Polling goes on through server and network faults until the code expires. A new sign-in revokes the refresh token it replaces.
- `mail`: the folder tree with paths and roles, and content digests through `Blob/get`.
- Push over the event source: `Client::watch` gives the changed states, survives lost and silent connections, and asks instead where a server has no event source. An account that refuses ends only its own watching (`Watch::left_out`), and `Watch::wait_for` waits for a limited time.
