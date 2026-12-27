// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The session file: who may read it, how it is replaced, and the lock beside it.

use crate::error::{Error, Result};
use crate::login::Secret;
use crate::origin;
use serde_json::{Value, json};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Read as _, Seek as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// A longer file is not a session file.
const LARGEST: u64 = 1024 * 1024;
/// Written to the new file before a refresh token is spent, to find out whether that works at all.
const TRIED: usize = 64 * 1024;

pub(super) struct Stored {
    pub issuer: String,
    pub client_id: String,
    pub server: String,
    pub refresh: Secret,
    /// Empty when there is none.
    pub access: Secret,
    /// The `sub` of the ID token, where the provider gave one: whose session this is.
    pub subject: Option<String>,
    /// One more with each write: of two files the higher one is the newer, whatever the clock says.
    pub serial: u64,
    /// Seconds since 1970, by this machine's clock.
    pub issued_at: u64,
    pub expires_at: u64,
}

fn refused(why: &str) -> Error {
    Error::SessionFile(why.to_owned())
}

fn failed(what: &str, e: &std::io::Error) -> Error {
    Error::SessionFile(format!("{what}: {}", e.kind()))
}

fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn folder(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// A new file that only its owner can read; never one that is there already, a link included.
fn create_private(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

#[cfg(unix)]
fn create_folder(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
fn create_folder(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)
}

/// Checks the folder, and returns the user this process is: the owner of a file it has just made there.
#[cfg(unix)]
fn check_folder(dir: &Path) -> Result<u32> {
    use std::os::unix::fs::MetadataExt as _;
    use std::sync::atomic::{AtomicU64, Ordering};
    static PROBE: AtomicU64 = AtomicU64::new(0);
    let meta = fs::symlink_metadata(dir).map_err(|e| failed("its folder", &e))?;
    if !meta.is_dir() {
        return Err(refused("its folder is a link or no folder"));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(refused("its folder is open to others (it has to be 0700)"));
    }
    let n = PROBE.fetch_add(1, Ordering::Relaxed);
    let probe = dir.join(format!(".probe-{}-{n}", std::process::id()));
    let _ = fs::remove_file(&probe);
    let me = create_private(&probe)
        .and_then(|f| f.metadata())
        .map(|m| m.uid());
    let _ = fs::remove_file(&probe);
    let me = me.map_err(|e| failed("its folder cannot be written to", &e))?;
    if meta.uid() != me {
        return Err(refused("its folder belongs to another user"));
    }
    Ok(me)
}

/// Elsewhere the protection of the folder, as the system gives it, is relied on.
#[cfg(not(unix))]
fn check_folder(dir: &Path) -> Result<u32> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() => Ok(0),
        Ok(_) => Err(refused("its folder is a link or no folder")),
        Err(e) => Err(failed("its folder", &e)),
    }
}

#[cfg(unix)]
fn check_file(named: &fs::Metadata, open: &fs::Metadata, me: u32) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    if (named.dev(), named.ino()) != (open.dev(), open.ino()) {
        return Err(refused("it was exchanged while it was opened"));
    }
    if open.mode() & 0o077 != 0 {
        return Err(refused("others can read it (it has to be 0600)"));
    }
    if open.uid() != me || open.nlink() != 1 {
        return Err(refused("it belongs to another user or has a second name"));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_file(_: &fs::Metadata, _: &fs::Metadata, _: u32) -> Result<()> {
    Ok(())
}

/// What is at the path of a session file, or of its new one.
enum Found {
    Nothing,
    /// Not as it has to be, or not written to its end.
    Refused(Error),
    Whole(Box<Stored>, File),
}

/// The session file while this process holds its lock.
pub(super) struct Locked {
    path: PathBuf,
    me: u32,
    _lock: File,
}

/// Locks the session file at `path`. With `create` the folder is made where it is missing; without,
/// a missing folder means that nobody is signed in.
pub(super) fn lock(path: &Path, create: bool, wait: Duration) -> Result<Locked> {
    if path.file_name().is_none() {
        return Err(refused("the path names no file"));
    }
    let dir = folder(path);
    if create {
        create_folder(dir).map_err(|e| failed("its folder", &e))?;
    } else if fs::symlink_metadata(dir).is_err_and(|e| e.kind() == ErrorKind::NotFound) {
        return Err(Error::NotSignedIn);
    }
    let me = check_folder(dir)?;
    let name = beside(path, ".lock");
    match create_private(&name) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(failed("its lock", &e)),
    }
    if !fs::symlink_metadata(&name).is_ok_and(|m| m.is_file()) {
        return Err(refused("its lock is a link or no file"));
    }
    let file = OpenOptions::new()
        .write(true)
        .open(&name)
        .map_err(|e| failed("its lock", &e))?;
    let end = Instant::now() + wait;
    loop {
        match file.try_lock() {
            Ok(()) => break,
            Err(TryLockError::Error(e)) => return Err(failed("its lock", &e)),
            Err(TryLockError::WouldBlock) if Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(TryLockError::WouldBlock) => {
                return Err(refused(
                    "another program holds its lock and does not let go",
                ));
            }
        }
    }
    Ok(Locked {
        path: path.to_owned(),
        me,
        _lock: file,
    })
}

impl Locked {
    pub(super) fn read(&self) -> Result<Stored> {
        self.settle()?;
        match self.look(&self.path)? {
            Found::Nothing => Err(Error::NotSignedIn),
            Found::Refused(e) => Err(e),
            Found::Whole(stored, _) => Ok(*stored),
        }
    }

    /// Opens and checks a file. An error means that it could not be looked at, which says nothing
    /// about what it holds.
    fn look(&self, path: &Path) -> Result<Found> {
        let unread = |e: std::io::Error| failed("it cannot be read", &e);
        let named = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Found::Nothing),
            Err(e) => return Err(unread(e)),
        };
        if !named.is_file() {
            return Ok(Found::Refused(refused("it is a link or no file")));
        }
        // Elsewhere than on Unix only a file opened for writing can be synced.
        let mut file = OpenOptions::new()
            .read(true)
            .write(cfg!(not(unix)))
            .open(path)
            .map_err(unread)?;
        let open = file.metadata().map_err(unread)?;
        if let Err(e) = check_file(&named, &open, self.me) {
            return Ok(Found::Refused(e));
        }
        let mut raw = Vec::new();
        (&mut file)
            .take(LARGEST)
            .read_to_end(&mut raw)
            .map_err(unread)?;
        Ok(match parse(&raw) {
            Some(stored) => Found::Whole(Box::new(stored), file),
            None => Found::Refused(refused(
                "it is damaged or of another version: sign in again",
            )),
        })
    }

    /// Deals with a new file that a write left behind. One that is whole, as the session file has to
    /// be, and newer than it takes its place: it may hold the only copy of a refresh token. Any
    /// other is removed. While the session file itself is refused, both are left alone.
    fn settle(&self) -> Result<()> {
        let new = beside(&self.path, ".new");
        let (stored, file) = match self.look(&new)? {
            Found::Nothing => return Ok(()),
            Found::Refused(_) => return discard(&new),
            Found::Whole(stored, file) => (stored, file),
        };
        match self.look(&self.path)? {
            Found::Refused(_) => Ok(()),
            Found::Whole(old, _) if old.serial >= stored.serial => discard(&new),
            Found::Whole(..) | Found::Nothing => {
                // Its writer may have been killed before it was synced.
                file.sync_all()
                    .map_err(|e| failed("it cannot be written", &e))?;
                self.replace(&new)
            }
        }
    }

    fn replace(&self, new: &Path) -> Result<()> {
        fs::rename(new, &self.path).map_err(|e| failed("it cannot be written", &e))?;
        #[cfg(unix)]
        File::open(folder(&self.path))
            .and_then(|d| d.sync_all())
            .map_err(|e| failed("its folder cannot be synced", &e))?;
        Ok(())
    }

    /// Makes the new file and writes to it, so that a folder that cannot be written to, or a disk
    /// that is full now, is found before anything is spent that only this file can keep. This sets
    /// no room aside: on a file system that compresses or copies on write the later write needs
    /// room of its own.
    pub(super) fn reserve(&self) -> Result<Slot<'_>> {
        self.settle()?;
        let new = beside(&self.path, ".new");
        discard(&new)?;
        let not_written = |e: std::io::Error| failed("it cannot be written", &e);
        let file = create_private(&new).map_err(not_written)?;
        let mut slot = Slot {
            locked: self,
            new,
            file,
            whole: false,
        };
        slot.file
            .write_all(&[b' '; TRIED])
            .and_then(|()| slot.file.sync_all())
            .map_err(not_written)?;
        Ok(slot)
    }

    pub(super) fn remove(&self) -> Result<()> {
        for path in [beside(&self.path, ".new"), self.path.clone()] {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(failed("it cannot be removed", &e)),
            }
        }
        Ok(())
    }
}

fn discard(new: &Path) -> Result<()> {
    match fs::remove_file(new) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(failed("it cannot be written", &e)),
        _ => Ok(()),
    }
}

pub(super) struct Slot<'a> {
    locked: &'a Locked,
    new: PathBuf,
    file: File,
    /// Written to its end and synced: from then on it is kept.
    whole: bool,
}

impl Slot<'_> {
    /// Writes, syncs and renames into place: a reader finds the old file or the new one. Where only
    /// the rename fails, the new file stays for the next read.
    pub(super) fn commit(mut self, stored: &Stored) -> Result<()> {
        let text = json!({
            "version": 1,
            "issuer": stored.issuer,
            "client_id": stored.client_id,
            "server": stored.server,
            "refresh_token": stored.refresh.expose(),
            "access_token": stored.access.expose(),
            "subject": stored.subject,
            "serial": stored.serial,
            "issued_at": stored.issued_at,
            "expires_at": stored.expires_at,
        })
        .to_string();
        let file = &mut self.file;
        file.rewind()
            .and_then(|()| file.write_all(text.as_bytes()))
            .and_then(|()| file.set_len(text.len() as u64))
            .and_then(|()| file.sync_all())
            .map_err(|e| failed("it cannot be written", &e))?;
        self.whole = true;
        self.locked.replace(&self.new)
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        if !self.whole {
            let _ = fs::remove_file(&self.new);
        }
    }
}

fn parse(raw: &[u8]) -> Option<Stored> {
    let v: Value = serde_json::from_slice(raw).ok()?;
    if v["version"] != 1 {
        return None;
    }
    let text = |key: &str| v[key].as_str().map(str::to_owned);
    let stored = Stored {
        issuer: text("issuer")?,
        client_id: text("client_id")?,
        server: text("server")?,
        refresh: Secret::new(text("refresh_token")?),
        access: Secret::new(text("access_token")?),
        subject: text("subject"),
        serial: v["serial"].as_u64().unwrap_or_default(),
        issued_at: v["issued_at"].as_u64()?,
        expires_at: v["expires_at"].as_u64()?,
    };
    origin::split(&stored.issuer).ok()?;
    origin::split(&stored.server).ok()?;
    Some(stored)
}
