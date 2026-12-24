//! Encrypted offline cache: one file, sealed with a random key that lives in the desktop
//! keyring. Vault items inside are additionally still end-to-end encrypted, so the cache key
//! alone reveals names of folders-by-id and the account email, never item contents.
//!
//! The seal covers the server, the account and a version that grows with every write. The keyring
//! remembers the last version, so a copy of another account or an older file is refused. The first
//! line of the file names its key by an ID, because the keyring holds two for a moment after a new
//! sign-in.
//!
//! All of it goes through a `Store`: one process at a time has it, from before the first read until
//! it ends.

use std::{
    ffi::CStr,
    fs::File,
    io::{self, ErrorKind, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    path::{Path, PathBuf},
};

use bitwarden_crypto::{
    EncString, KeyDecryptable, KeyEncryptable, SymmetricCryptoKey, SymmetricKeyAlgorithm,
};
use serde::{Deserialize, Serialize};

use crate::{
    data::VaultData,
    error::{Error, Result},
    folder::{self, me},
};

/// The layout of the sealed content. A file in another layout is not read; the user signs in again.
const FORMAT: u32 = 3;

/// Whose copy this is, which one, and which key opens it. The keyring holds the same values.
#[derive(Clone, Copy)]
pub struct Label<'a> {
    pub key_id: &'a str,
    pub server: &'a str,
    pub user_id: &'a str,
    pub version: u64,
}

#[derive(Serialize)]
struct Sealed<'a> {
    format: u32,
    key_id: &'a str,
    server: &'a str,
    user_id: &'a str,
    version: u64,
    data: &'a VaultData,
}

#[derive(Deserialize)]
struct Opened {
    format: u32,
    key_id: String,
    server: String,
    user_id: String,
    version: u64,
    data: VaultData,
}

const COPY: &CStr = c"vault.cache";
const COPY_NEW: &CStr = c"vault.cache.new";
/// While this file says so, the password alone opens the copy. See `allow_offline`.
const PERMIT: &CStr = c"vault.offline";
const PERMITTED: &[u8] = b"allowed\n";
/// Locked by the process that uses the folder. Never deleted: a second process would then lock another
/// file of the same name.
const LOCK: &CStr = c"vault.lock";

pub fn path(dir: &Path) -> PathBuf {
    dir.join("vault.cache")
}

pub fn new_key() -> String {
    SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac)
        .to_base64()
        .to_string()
}

fn key(b64: &str) -> Result<SymmetricCryptoKey> {
    SymmetricCryptoKey::try_from(b64.to_string()).map_err(|_| Error::Internal("cache key"))
}

/// The folder of the copy, held open. Everything below goes through this descriptor, so nobody can
/// put another folder in its place between two steps, and nothing follows a link.
struct Folder(File);

/// This says nothing about the copy itself. It may open next time, so it is never deleted for it.
const UNREAD: Error = Error::Unavailable("cache read");

impl Folder {
    /// Opens a plain file of this user that nobody else can read.
    fn file(&self, name: &CStr, flags: i32) -> io::Result<File> {
        let flags = flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        // SAFETY: the descriptor is open, the name ends with NUL, and the mode is passed for O_CREAT.
        let fd = unsafe { libc::openat(self.0.as_raw_fd(), name.as_ptr(), flags, 0o600) };
        if fd < 0 {
            let e = io::Error::last_os_error();
            let link = e.raw_os_error() == Some(libc::ELOOP);
            return Err(if link {
                ErrorKind::PermissionDenied.into()
            } else {
                e
            });
        }
        // SAFETY: just opened, and nobody else has it.
        let f = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        let m = f.metadata()?;
        if !m.is_file() || m.uid() != me() || m.mode() & 0o077 != 0 {
            return Err(ErrorKind::PermissionDenied.into());
        }
        Ok(f)
    }

    fn has(&self, name: &CStr) -> bool {
        // SAFETY: the descriptor is open, the name ends with NUL, and `st` has room for the answer.
        unsafe {
            let mut st = std::mem::zeroed::<libc::stat>();
            let flags = libc::AT_SYMLINK_NOFOLLOW;
            libc::fstatat(self.0.as_raw_fd(), name.as_ptr(), &raw mut st, flags) == 0
        }
    }

    /// Removes the entry itself, never what a link points to. No entry is fine.
    fn unlink(&self, name: &CStr) -> io::Result<()> {
        // SAFETY: the descriptor is open and the name ends with NUL.
        if unsafe { libc::unlinkat(self.0.as_raw_fd(), name.as_ptr(), 0) } == 0 {
            return Ok(());
        }
        match io::Error::last_os_error() {
            e if e.kind() == ErrorKind::NotFound => Ok(()),
            e => Err(e),
        }
    }

    /// Writes a file that was not there before, down to the disk.
    fn write(&self, name: &CStr, bytes: &[u8]) -> io::Result<()> {
        // Left over from a crash, or put there: the entry goes, whatever it points to stays.
        self.unlink(name)?;
        let mut f = self.file(name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
        f.write_all(bytes)?;
        f.sync_all()
    }

    fn rename(&self, from: &CStr, to: &CStr) -> io::Result<()> {
        let fd = self.0.as_raw_fd();
        // SAFETY: the descriptor is open and both names end with NUL.
        match unsafe { libc::renameat(fd, from.as_ptr(), fd, to.as_ptr()) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }

    /// Opened for writing on purpose: what could not be taken back later does not count now.
    fn permitted(&self) -> bool {
        let read = |mut f: File| {
            let mut text = [0; PERMITTED.len() + 1];
            f.read(&mut text).map(|n| text[..n] == *PERMITTED)
        };
        self.file(PERMIT, libc::O_RDWR)
            .and_then(read)
            .unwrap_or(false)
    }

    /// Emptied first, because that needs no free space and no right to change the folder. Either step
    /// alone is enough.
    fn forbid(&self) -> io::Result<()> {
        let emptied = self.file(PERMIT, libc::O_WRONLY).and_then(|f| {
            f.set_len(0)?;
            f.sync_all()
        });
        let gone = self.unlink(PERMIT).and_then(|()| self.0.sync_all());
        emptied.or(gone)
    }
}

/// The data folder, for this process alone. The lock is taken before anything in the folder is read and
/// goes with the process, also when it is killed.
pub struct Store {
    folder: Folder,
    dir: PathBuf,
    lock: File,
}

fn write_failed(_: io::Error) -> Error {
    Error::Internal("cache write")
}

impl Store {
    /// `Error::InUse`: another process has it. `Error::Folder`: it cannot be used safely, and why.
    pub fn open(dir: &Path) -> Result<Self> {
        let folder = Folder(folder::open(dir)?);
        let lock = lock(&folder, dir)?;
        Ok(Self {
            folder,
            dir: dir.to_owned(),
            lock,
        })
    }

    /// Whether the path still leads to the folder and the file that are locked. In others, a second
    /// process could be at work by now.
    fn in_place(&self) -> bool {
        let lock = self.folder.file(LOCK, libc::O_RDONLY);
        folder::find(&self.dir).is_ok_and(|now| same_file(&now, &self.folder.0))
            && lock.is_ok_and(|now| same_file(&now, &self.lock))
    }

    /// Lets the password alone open the copy, without asking the server. Given after a sign-in or a sync
    /// that the server answered, and taken back before anything else happens when it refuses the account.
    /// A permission instead of a ban: when it is missing, damaged or cannot be written, the server is asked.
    pub fn allow_offline(&self) -> Result<()> {
        if self.folder.permitted() {
            return Ok(());
        }
        (self.folder.write(PERMIT, PERMITTED))
            .and_then(|()| self.folder.0.sync_all())
            .map_err(write_failed)
    }

    pub fn offline_allowed(&self) -> bool {
        self.folder.permitted()
    }

    /// Returns when it is on the disk.
    pub fn forbid_offline(&self) -> Result<()> {
        self.folder.forbid().map_err(write_failed)
    }

    /// Puts a new copy in the place of the old one, in one step. Before it the old one is whole, after
    /// it the new one is on the disk.
    pub fn save(&self, key_b64: &str, label: Label, data: &VaultData) -> Result<()> {
        let Label {
            key_id,
            server,
            user_id,
            version,
        } = label;
        let plain = serde_json::to_string(&Sealed {
            format: FORMAT,
            key_id,
            server,
            user_id,
            version,
            data,
        })?;
        let sealed: EncString = plain
            .encrypt_with_key(&key(key_b64)?)
            .map_err(|_| Error::Internal("cache encryption"))?;
        if !self.in_place() {
            return Err(Error::Unavailable("cache folder"));
        }
        (self.folder)
            .write(
                COPY_NEW,
                format!("{key_id}\n{}", sealed.to_string()).as_bytes(),
            )
            .and_then(|()| self.folder.rename(COPY_NEW, COPY))
            .and_then(|()| self.folder.0.sync_all())
            .map_err(write_failed)
    }

    fn read(&self) -> Result<(String, String)> {
        let mut f = (self.folder)
            .file(COPY, libc::O_RDONLY)
            .map_err(|e| match e.kind() {
                ErrorKind::NotFound => Error::NotFound,
                // A link, or a file that others own or can read.
                ErrorKind::PermissionDenied => Error::Internal("cache file"),
                _ => UNREAD,
            })?;
        let mut text = String::new();
        f.read_to_string(&mut text).map_err(|e| match e.kind() {
            ErrorKind::InvalidData => Error::Internal("cache format"),
            _ => UNREAD,
        })?;
        let (id, sealed) = text
            .split_once('\n')
            .ok_or(Error::Internal("cache format"))?;
        Ok((id.to_owned(), sealed.to_owned()))
    }

    /// The ID of the key that opens the copy.
    pub fn key_id(&self) -> Result<String> {
        self.read().map(|(id, _)| id)
    }

    /// Opens the copy for this account and returns it with its version. A version below the label's is
    /// an older file put back; one above it was written just before the keyring could be told.
    pub fn load(&self, key_b64: &str, label: Label) -> Result<(VaultData, u64)> {
        let (id, sealed) = self.read()?;
        let sealed: EncString = sealed
            .parse()
            .map_err(|_| Error::Internal("cache format"))?;
        let plain: String = sealed
            .decrypt_with_key(&key(key_b64)?)
            .map_err(|_| Error::Internal("cache decryption"))?;
        let o: Opened = serde_json::from_str(&plain)?;
        if o.format != FORMAT
            || o.key_id != id
            || o.key_id != label.key_id
            || o.server != label.server
            || o.user_id != label.user_id
            || o.user_id != o.data.user_id
        {
            return Err(Error::Internal("cache owner"));
        }
        if o.version < label.version {
            return Err(Error::Internal("cache version"));
        }
        Ok((o.data, o.version))
    }

    /// Whether anything of a copy is in the folder.
    pub fn holds_copy(&self) -> bool {
        [COPY, COPY_NEW].iter().any(|n| self.folder.has(n))
    }

    /// Deletes the copy. An error means that something may still be on the disk.
    pub fn remove(&self) -> Result<()> {
        let folder = &self.folder;
        // The permission first: whatever stays then opens with the server's word only.
        let done = [
            folder.forbid(),
            folder.unlink(COPY),
            folder.unlink(COPY_NEW),
            folder.unlink(PERMIT),
            folder.0.sync_all(),
        ];
        if done.iter().all(io::Result::is_ok) {
            Ok(())
        } else {
            Err(Error::Internal("cache removal"))
        }
    }
}

fn same_file(a: &File, b: &File) -> bool {
    matches!((a.metadata(), b.metadata()), (Ok(a), Ok(b)) if (a.dev(), a.ino()) == (b.dev(), b.ino()))
}

/// Another process has it: `false`.
fn try_lock(f: &File) -> io::Result<bool> {
    // SAFETY: the descriptor is open.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    match io::Error::last_os_error() {
        e if e.kind() == ErrorKind::WouldBlock => Ok(false),
        e => Err(e),
    }
}

fn lock(folder: &Folder, dir: &Path) -> Result<File> {
    let refuse = |why| Error::folder(why, dir);
    let mine = (folder.file(LOCK, libc::O_RDWR | libc::O_CREAT))
        // A home that is read-only for now still has the file from before.
        .or_else(|e| folder.file(LOCK, libc::O_RDONLY).map_err(|_| e))
        .map_err(|_| refuse("not_writable"))?;
    match try_lock(&mine) {
        Ok(true) => {}
        Ok(false) => return Err(Error::InUse),
        Err(_) => return Err(refuse("no_locks")),
    }
    // The name must still mean the file that is locked, and a second try must fail. On a file system
    // that says yes to everybody, two copies of the app would be at work.
    let again = (folder.file(LOCK, libc::O_RDONLY)).map_err(|_| refuse("no_locks"))?;
    if !same_file(&again, &mine) {
        return Err(Error::InUse);
    }
    match try_lock(&again) {
        Ok(false) => Ok(mine),
        _ => Err(refuse("no_locks")),
    }
}
