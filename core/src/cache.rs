//! Encrypted offline cache: one file, sealed with a random key that lives in the desktop
//! keyring. Vault items inside are additionally still end-to-end encrypted, so the cache key
//! alone reveals names of folders-by-id and the account email, never item contents.

use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use bitwarden_crypto::{
    EncString, KeyDecryptable, KeyEncryptable, SymmetricCryptoKey, SymmetricKeyAlgorithm,
};

use crate::{
    data::VaultData,
    error::{Error, Result},
};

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

pub fn save(dir: &Path, key_b64: &str, data: &VaultData) -> Result<()> {
    let plain = serde_json::to_string(data)?;
    let sealed: EncString = plain
        .encrypt_with_key(&key(key_b64)?)
        .map_err(|_| Error::Internal("cache encryption"))?;
    let io = |_| Error::Internal("cache write");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(io)?;
    let tmp = dir.join("vault.cache.new");
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(io)?;
    f.write_all(sealed.to_string().as_bytes()).map_err(io)?;
    f.sync_all().map_err(io)?;
    fs::rename(&tmp, path(dir)).map_err(io)
}

pub fn load(dir: &Path, key_b64: &str) -> Result<VaultData> {
    let sealed = fs::read_to_string(path(dir)).map_err(|_| Error::NotFound)?;
    let sealed: EncString = sealed
        .parse()
        .map_err(|_| Error::Internal("cache format"))?;
    let plain: String = sealed
        .decrypt_with_key(&key(key_b64)?)
        .map_err(|_| Error::Internal("cache decryption"))?;
    Ok(serde_json::from_str(&plain)?)
}

pub fn remove(dir: &Path) {
    for f in [path(dir), dir.join("vault.cache.new")] {
        let _ = fs::remove_file(f);
    }
}
