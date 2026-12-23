//! Encrypted offline cache: one file, sealed with a random key that lives in the desktop
//! keyring. Vault items inside are additionally still end-to-end encrypted, so the cache key
//! alone reveals names of folders-by-id and the account email, never item contents.
//!
//! The seal covers the server, the account and a version that grows with every write. The keyring
//! remembers the last version, so a copy of another account or an older file is refused.

use std::{
    ffi::CStr,
    fs::{self, File},
    io::{self, ErrorKind, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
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
};

/// The layout of the sealed content. A file in another layout is not read; the user signs in again.
const FORMAT: u32 = 2;

/// Whose copy this is, and which one. The keyring holds the same values.
#[derive(Clone, Copy)]
pub struct Label<'a> {
    pub server: &'a str,
    pub user_id: &'a str,
    pub version: u64,
}

#[derive(Serialize)]
struct Sealed<'a> {
    format: u32,
    server: &'a str,
    user_id: &'a str,
    version: u64,
    data: &'a VaultData,
}

#[derive(Deserialize)]
struct Opened {
    format: u32,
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

/// These two say nothing about the copy itself. It may open next time, so it is never deleted for them.
const REFUSED: Error = Error::Unavailable("cache folder");
const UNREAD: Error = Error::Unavailable("cache read");

fn me() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// The folders above belong to the desktop and may be reached through a link, for example a home on
/// another disk. Where they really are, each must belong to this user or the system, and one that
/// everybody can write to must keep others from replacing what is in it (`/tmp` does).
fn check_parents(dir: &Path) -> Result<()> {
    /// How the system's own files look from inside a sandbox.
    const NOBODY: u32 = 65534;
    let real = dir.parent().and_then(|p| fs::canonicalize(p).ok());
    for p in real.ok_or(REFUSED)?.ancestors() {
        let m = fs::symlink_metadata(p).map_err(|_| REFUSED)?;
        let safe = m.is_dir()
            && [me(), 0, NOBODY].contains(&m.uid())
            && (m.mode() & 0o002 == 0 || m.mode() & 0o1000 != 0);
        if !safe {
            return Err(REFUSED);
        }
    }
    Ok(())
}

impl Folder {
    /// `None`: there is no such folder. Refuses a link and somebody else's folder, and closes one that
    /// is open to others.
    fn open(dir: &Path) -> Result<Option<Self>> {
        match fs::symlink_metadata(dir) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(REFUSED),
            Ok(_) => check_parents(dir)?,
        }
        let f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(dir)
            .map_err(|_| REFUSED)?;
        let m = f.metadata().map_err(|_| REFUSED)?;
        if m.uid() != me() {
            return Err(REFUSED);
        }
        if m.mode() & 0o077 != 0 {
            f.set_permissions(fs::Permissions::from_mode(0o700))
                .map_err(|_| REFUSED)?;
        }
        Ok(Some(Self(f)))
    }

    fn create(dir: &Path) -> Result<Self> {
        let _ = fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir);
        Self::open(dir)?.ok_or(REFUSED)
    }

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

/// Lets the password alone open the copy, without asking the server. Given after a sign-in or a sync
/// that the server answered, and taken back before anything else happens when it refuses the account.
/// A permission instead of a ban: when it is missing, damaged or cannot be written, the server is asked.
pub fn allow_offline(dir: &Path) -> Result<()> {
    let folder = Folder::open(dir)?.ok_or(Error::NotFound)?;
    if folder.permitted() {
        return Ok(());
    }
    (folder.write(PERMIT, PERMITTED))
        .and_then(|()| folder.0.sync_all())
        .map_err(|_| Error::Internal("cache write"))
}

pub fn offline_allowed(dir: &Path) -> bool {
    matches!(Folder::open(dir), Ok(Some(f)) if f.permitted())
}

/// Returns when it is on the disk.
pub fn forbid_offline(dir: &Path) -> Result<()> {
    match Folder::open(dir)? {
        Some(folder) => folder.forbid().map_err(|_| Error::Internal("cache write")),
        None => Ok(()),
    }
}

pub fn save(dir: &Path, key_b64: &str, label: Label, data: &VaultData) -> Result<()> {
    let Label {
        server,
        user_id,
        version,
    } = label;
    let plain = serde_json::to_string(&Sealed {
        format: FORMAT,
        server,
        user_id,
        version,
        data,
    })?;
    let sealed: EncString = plain
        .encrypt_with_key(&key(key_b64)?)
        .map_err(|_| Error::Internal("cache encryption"))?;
    let folder = Folder::create(dir)?;
    folder
        .write(COPY_NEW, sealed.to_string().as_bytes())
        .and_then(|()| folder.rename(COPY_NEW, COPY))
        .and_then(|()| folder.0.sync_all())
        .map_err(|_| Error::Internal("cache write"))
}

/// Opens the copy for this account and returns it with its version. A version below the label's is
/// an older file put back; one above it was written just before the keyring could be told.
pub fn load(dir: &Path, key_b64: &str, label: Label) -> Result<(VaultData, u64)> {
    let folder = Folder::open(dir)?.ok_or(Error::NotFound)?;
    let mut f = folder
        .file(COPY, libc::O_RDONLY)
        .map_err(|e| match e.kind() {
            ErrorKind::NotFound => Error::NotFound,
            // A link, or a file that others own or can read.
            ErrorKind::PermissionDenied => Error::Internal("cache file"),
            _ => UNREAD,
        })?;
    let mut sealed = String::new();
    f.read_to_string(&mut sealed).map_err(|e| match e.kind() {
        ErrorKind::InvalidData => Error::Internal("cache format"),
        _ => UNREAD,
    })?;
    let sealed: EncString = sealed
        .parse()
        .map_err(|_| Error::Internal("cache format"))?;
    let plain: String = sealed
        .decrypt_with_key(&key(key_b64)?)
        .map_err(|_| Error::Internal("cache decryption"))?;
    let o: Opened = serde_json::from_str(&plain)?;
    if o.format != FORMAT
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

/// Deletes the copy. An error means that something may still be on the disk.
pub fn remove(dir: &Path) -> Result<()> {
    // A folder that never existed holds nothing.
    let Some(folder) = Folder::open(dir)? else {
        return Ok(());
    };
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
