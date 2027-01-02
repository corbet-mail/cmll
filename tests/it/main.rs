// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

mod fake;
mod protocol;
mod push;
mod real;
// The session file's protection is that of Unix, and so are these tests.
#[cfg(unix)]
mod signin;
mod stalwart;
mod tls;
mod transport;
