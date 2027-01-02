// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! A throwaway Stalwart mail server for the tests that use the real engine.
//!
//! It needs no privilege: its own data directory, loopback ports, no mail leaves the machine. The
//! programs are named in the environment; without them the tests that need them say so and pass
//! without running.
//!
//! * `CMLL_TEST_STALWART`: the Stalwart server
//! * `CMLL_TEST_STALWART_CLI`: the Stalwart command line tool (sets the server up)

use cmll::{Client, Login, Secret};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

pub const DOMAIN: &str = "example.test";
const ADMIN_PASSWORD: &str = "throwaway-admin-pw";
const PASSWORD: &str = "account-pw-0123456";

pub struct Tools {
    pub stalwart: PathBuf,
    pub cli: PathBuf,
}

/// The test programs, or `None` after saying why the test does not run.
pub fn tools(test: &str) -> Option<Tools> {
    let get = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_file())
    };
    match (get("CMLL_TEST_STALWART"), get("CMLL_TEST_STALWART_CLI")) {
        (Some(stalwart), Some(cli)) => Some(Tools { stalwart, cli }),
        _ => {
            eprintln!(
                "{test}: skipped (set CMLL_TEST_STALWART and CMLL_TEST_STALWART_CLI to run it)"
            );
            None
        }
    }
}

/// A port below the ephemeral range that nothing holds, never given twice in this test process.
fn next_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let base = 10_000 + (std::process::id() % 400) as u16 * 50;
    loop {
        let port = base + NEXT.fetch_add(1, Ordering::SeqCst);
        assert!(port < 32_000, "no free port");
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

pub struct Server {
    child: Child,
    dir: PathBuf,
    pub port: u16,
}

/// Starts the server and waits for its port. On a busy machine its database can be locked for too
/// long at the start; the server then ends, and is started again.
fn listening(mut spawn: impl FnMut() -> Child, port: u16, log: &Path) -> Child {
    for _ in 0..3 {
        let mut child = spawn();
        let end = Instant::now() + Duration::from_secs(180);
        while Instant::now() < end {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return child;
            }
            if child.try_wait().expect("the server's state").is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    let tail = std::fs::read(log).unwrap_or_default();
    panic!(
        "the server did not come up; its log ends:\n{}",
        String::from_utf8_lossy(&tail[tail.len().saturating_sub(1500)..])
    );
}

fn spawn(tools: &Tools, config: &Path, log: &Path, extra: &[(&str, String)]) -> Child {
    let out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .expect("server log");
    let mut cmd = Command::new(&tools.stalwart);
    cmd.arg(format!("--config={}", config.display()))
        .env("STALWART_RECOVERY_ADMIN", format!("admin:{ADMIN_PASSWORD}"))
        .stdin(Stdio::null())
        .stdout(out.try_clone().expect("log handle"))
        .stderr(out);
    for (k, v) in extra {
        cmd.env(k, v);
    }
    cmd.spawn().expect("start the throwaway server")
}

impl Server {
    /// Starts a server with the accounts `one` and `two` on `example.test`; `jmap` is put into its
    /// JMAP settings (the limits).
    pub fn start(tools: &Tools, jmap: &str) -> Server {
        let (setup, port) = (next_port(), next_port());
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("stalwart-{}-{port}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("the server's folder");
        let log = dir.join("server.log");
        let config = dir.join("config.json");
        std::fs::write(
            &config,
            serde_json::json!({"@type": "Sqlite", "path": dir.join("db.sqlite")}).to_string(),
        )
        .expect("the server's config");
        // First start, in recovery mode: it lets the registry be written before the listener exists.
        let recovery = [
            ("STALWART_RECOVERY_MODE", "true".to_owned()),
            ("STALWART_RECOVERY_MODE_PORT", setup.to_string()),
        ];
        let mut first = listening(|| spawn(tools, &config, &log, &recovery), setup, &log);
        let plan_file = dir.join("plan.ndjson");
        std::fs::write(&plan_file, plan(port, jmap)).expect("the plan");
        let out = Command::new(&tools.cli)
            .args(["apply", "--file"])
            .arg(&plan_file)
            .env("STALWART_URL", format!("http://127.0.0.1:{setup}"))
            .env("STALWART_USER", "admin")
            .env("STALWART_PASSWORD", ADMIN_PASSWORD)
            .env("HOME", &dir)
            .output()
            .expect("run the Stalwart command line tool");
        first.kill().expect("stop the setup server");
        first.wait().expect("setup server stopped");
        assert!(
            out.status.success(),
            "the server could not be set up:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        let public = [("STALWART_PUBLIC_URL", format!("http://127.0.0.1:{port}"))];
        let child = listening(|| spawn(tools, &config, &log, &public), port, &log);
        Server { child, dir, port }
    }

    /// Stops the server and starts it again on the same port and data.
    pub fn restart(&mut self, tools: &Tools) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let log = self.dir.join("server.log");
        let config = self.dir.join("config.json");
        let public = [("STALWART_PUBLIC_URL", self.url())];
        let spawn = || spawn(tools, &config, &log, &public);
        self.child = listening(spawn, self.port, &log);
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn address(user: &str) -> String {
        format!("{user}@{DOMAIN}")
    }

    pub fn login(&self, user: &str) -> Login {
        Login::basic(&self.url(), &Self::address(user), Secret::new(PASSWORD))
    }

    pub fn admin(&self) -> Login {
        Login::basic(&self.url(), "admin", Secret::new(ADMIN_PASSWORD))
    }

    /// The master form: the administrator's password, the named account.
    pub fn master(&self, user: &str) -> Login {
        let name = format!("{}%admin", Self::address(user));
        Login::basic(&self.url(), &name, Secret::new(ADMIN_PASSWORD))
    }

    pub fn client(&self, user: &str) -> Client {
        Client::connect(&self.login(user)).expect("sign in to the throwaway server")
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // Kept after a failure, for its log.
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

fn plan(port: u16, jmap: &str) -> String {
    let account = |name: &str| {
        format!(
            "{{\"@type\":\"create\",\"object\":\"Account\",\"value\":{{\"{name}\":{{\"@type\":\"User\",\"name\":\"{name}\",\"domainId\":\"#dom\",\"credentials\":{{\"0\":{{\"@type\":\"Password\",\"secret\":\"{PASSWORD}\"}}}}}}}}}}\n"
        )
    };
    let mut p = format!(
        "{{\"@type\":\"create\",\"object\":\"Domain\",\"value\":{{\"dom\":{{\"name\":\"{DOMAIN}\"}}}}}}\n"
    );
    p += &format!(
        "{{\"@type\":\"create\",\"object\":\"NetworkListener\",\"value\":{{\"http1\":{{\"name\":\"http\",\"protocol\":\"http\",\"bind\":{{\"127.0.0.1:{port}\":true}},\"implicitTls\":false}}}}}}\n"
    );
    p += &account("one");
    p += &account("two");
    if !jmap.is_empty() {
        p += &format!("{{\"@type\":\"update\",\"object\":\"Jmap\",\"value\":{jmap}}}\n");
    }
    p
}
