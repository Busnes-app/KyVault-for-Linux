//! Encrypted offline cache: one file, sealed with a random key that lives in the desktop
//! keyring. Vault items inside are additionally still end-to-end encrypted, so the cache key
//! alone reveals names of folders-by-id and the account email, never item contents.
//!
//! The seal covers the server, the account and a version that grows with every write. The keyring
//! remembers the last version, so a copy of another account or an older file is refused.

use std::{
    fs::{self, File},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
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

pub fn path(dir: &Path) -> PathBuf {
    dir.join("vault.cache")
}

fn temporary(dir: &Path) -> PathBuf {
    dir.join("vault.cache.new")
}

pub fn new_key() -> String {
    SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac)
        .to_base64()
        .to_string()
}

fn key(b64: &str) -> Result<SymmetricCryptoKey> {
    SymmetricCryptoKey::try_from(b64.to_string()).map_err(|_| Error::Internal("cache key"))
}

/// Opens without following a link, and only what belongs to this user.
fn open_own(path: &Path, flags: i32) -> Option<(File, fs::Metadata)> {
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | flags)
        .open(path)
        .ok()?;
    let m = f.metadata().ok()?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    (m.uid() == unsafe { libc::geteuid() }).then_some((f, m))
}

/// The folder, private to this user. Refuses a link or somebody else's folder.
fn folder(dir: &Path) -> Result<File> {
    let refused = Error::Internal("cache folder");
    let _ = fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir);
    let (f, m) = open_own(dir, libc::O_DIRECTORY).ok_or(refused.clone())?;
    if m.mode() & 0o077 != 0 {
        // SAFETY: the descriptor is open for as long as `f` lives.
        if unsafe { libc::fchmod(f.as_raw_fd(), 0o700) } != 0 {
            return Err(refused);
        }
    }
    Ok(f)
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
    let folder = folder(dir)?;
    let io = |_| Error::Internal("cache write");
    let tmp = temporary(dir);
    // Left over from a crash, or put there: the entry goes, whatever it points to stays.
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io(e)),
        _ => {}
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(io)?;
    f.write_all(sealed.to_string().as_bytes()).map_err(io)?;
    f.sync_all().map_err(io)?;
    fs::rename(&tmp, path(dir)).map_err(io)?;
    folder.sync_all().map_err(io)
}

/// Opens the copy for this account and returns it with its version. A version below the label's is
/// an older file put back; one above it was written just before the keyring could be told.
pub fn load(dir: &Path, key_b64: &str, label: Label) -> Result<(VaultData, u64)> {
    let (mut f, m) = open_own(&path(dir), 0).ok_or(Error::NotFound)?;
    if !m.is_file() || m.mode() & 0o077 != 0 {
        return Err(Error::Internal("cache file"));
    }
    let mut sealed = String::new();
    f.read_to_string(&mut sealed)
        .map_err(|_| Error::Internal("cache read"))?;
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
    let mut left = false;
    for f in [path(dir), temporary(dir)] {
        if let Err(e) = fs::remove_file(f) {
            left |= e.kind() != std::io::ErrorKind::NotFound;
        }
    }
    // A folder that never existed holds nothing. Otherwise the removal itself must reach the disk.
    if let Ok(d) = File::open(dir) {
        left |= d.sync_all().is_err();
    }
    if left {
        Err(Error::Internal("cache removal"))
    } else {
        Ok(())
    }
}
