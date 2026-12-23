//! The account's vault as the server sent it: everything in here is still encrypted except ids,
//! dates, the email address, organisation names and the security stamp.

use std::{collections::HashMap, num::NonZeroU32, ops::RangeInclusive};

use bitwarden_api_api::models::{
    CipherDetailsResponseModel, CollectionDetailsResponseModel, FolderResponseModel,
    PrivateKeysResponseModel,
};
use bitwarden_collections::collection::Collection;
use bitwarden_core::{
    OrganizationId,
    key_management::{
        MasterPasswordUnlockData, account_cryptographic_state::WrappedAccountCryptographicState,
    },
};
use bitwarden_crypto::{Kdf, UnsignedSharedKey};
use bitwarden_vault::{Cipher, Folder};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Error, Result};

#[derive(Serialize, Deserialize, Clone)]
pub struct Organization {
    pub id: OrganizationId,
    pub name: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct VaultData {
    pub user_id: String,
    pub email: String,
    pub name: Option<String>,
    pub unlock: MasterPasswordUnlockData,
    pub account_keys: WrappedAccountCryptographicState,
    pub org_keys: HashMap<OrganizationId, UnsignedSharedKey>,
    pub organizations: Vec<Organization>,
    pub folders: Vec<Folder>,
    pub collections: Vec<Collection>,
    pub ciphers: Vec<Cipher>,
    /// Items the server sent that this version cannot read. Shown as a count, never dropped silently.
    pub unreadable: usize,
    /// The same for folders, collections and organisations whose keys do not parse.
    #[serde(default)]
    pub unreadable_places: usize,
    /// The server's own time of the account's last change, in milliseconds. Never this computer's clock.
    #[serde(default)]
    pub revision: i64,
    /// Changes when every session was ended, for example with a new master password.
    #[serde(default)]
    pub security_stamp: Option<String>,
    /// When this copy was fetched, by this computer's clock. Only shown.
    pub synced_at: DateTime<Utc>,
}

/// What this app derives a key with, checked before any work is done. The minimums are the official
/// clients' limits at sign-in (`validateKdfConfigForPrelogin`), the maximums their largest setting
/// (`PBKDF2KdfConfig` and `Argon2KdfConfig` in `libs/legacy-crypto/src/models/kdf-config.ts`).
/// Below them a server could collect hashes that are cheap to guess, and the SDK derives nothing (some
/// servers accept Argon2id from 15 MiB and one round); above them it could use up the computer's memory
/// or time. Argon2 memory is in MiB.
pub const PBKDF2_ITERATIONS: RangeInclusive<u32> = 5_000..=2_000_000;
pub const ARGON2_ITERATIONS: RangeInclusive<u32> = 2..=10;
pub const ARGON2_MEMORY: RangeInclusive<u32> = 16..=1_024;
pub const ARGON2_PARALLELISM: RangeInclusive<u32> = 1..=16;

fn within_limits(kdf: Kdf) -> Result<Kdf> {
    let all = match &kdf {
        Kdf::PBKDF2 { iterations } => vec![(iterations.get(), PBKDF2_ITERATIONS)],
        Kdf::Argon2id {
            iterations,
            memory,
            parallelism,
        } => vec![
            (iterations.get(), ARGON2_ITERATIONS),
            (memory.get(), ARGON2_MEMORY),
            (parallelism.get(), ARGON2_PARALLELISM),
        ],
    };
    if all.iter().any(|(n, limits)| n > limits.end()) {
        return Err(Error::Kdf);
    }
    if all.iter().any(|(n, limits)| n < limits.start()) {
        return Err(Error::KdfTooLow);
    }
    Ok(kdf)
}

/// The only way settings from a server get in, at sign-in and at every sync.
pub fn parse_kdf(v: &Value) -> Result<Kdf> {
    let bad = || Error::NotAVault;
    // A number that does not fit is out of the limits, not missing.
    let num = |names: &[&str]| {
        let n = names
            .iter()
            .find_map(|n| v.get(n).and_then(Value::as_u64))
            .ok_or_else(bad)?;
        let n = u32::try_from(n).map_err(|_| Error::Kdf)?;
        NonZeroU32::new(n).ok_or(Error::KdfTooLow)
    };
    let kind = ["kdfType", "kdf", "KdfType"]
        .iter()
        .find_map(|n| v.get(n).and_then(Value::as_u64))
        .ok_or_else(bad)?;
    let iterations = num(&["iterations", "kdfIterations", "Iterations"])?;
    within_limits(match kind {
        0 => Kdf::PBKDF2 { iterations },
        1 => Kdf::Argon2id {
            iterations,
            memory: num(&["memory", "kdfMemory", "Memory"])?,
            parallelism: num(&["parallelism", "kdfParallelism", "Parallelism"])?,
        },
        _ => return Err(bad()),
    })
}

/// The answer to `accounts/revision-date`. A negative number is not a time: it means that the
/// account no longer exists.
pub fn parse_revision(v: &Value) -> Result<i64> {
    match v.as_i64() {
        Some(r) if r < 0 => Err(Error::AccountRemoved),
        r => r.ok_or(Error::NotAVault),
    }
}

pub fn parse_cipher(v: Value) -> Result<Cipher> {
    let model: CipherDetailsResponseModel = serde_json::from_value(v)?;
    Cipher::try_from(model).map_err(|_| Error::Internal("item format"))
}

pub fn parse_folder(v: Value) -> Result<Folder> {
    let model: FolderResponseModel = serde_json::from_value(v)?;
    Folder::try_from(model).map_err(|_| Error::Internal("folder format"))
}

/// A missing list is a broken answer. Reading it as "nothing there" would empty the vault.
fn list(v: &mut Value, name: &str) -> Result<Vec<Value>> {
    match v.get_mut(name).map(Value::take) {
        Some(Value::Array(a)) => Ok(a),
        _ => Err(Error::NotAVault),
    }
}

/// What parses, and how many entries did not.
fn readable<T>(all: Vec<Value>, parse: impl Fn(Value) -> Result<T>) -> (Vec<T>, usize) {
    let total = all.len();
    let good: Vec<T> = all.into_iter().filter_map(|v| parse(v).ok()).collect();
    let bad = total - good.len();
    (good, bad)
}

fn parse_collection(v: Value) -> Result<Collection> {
    let model: CollectionDetailsResponseModel = serde_json::from_value(v)?;
    Collection::try_from(model).map_err(|_| Error::Internal("collection format"))
}

/// Parses `GET /api/sync`. One unreadable entry is counted and shown, not fatal; missing account
/// keys and missing lists are. `revision` was asked for before this answer, so a change in between
/// is fetched again and never missed.
pub fn parse_sync(mut v: Value, revision: i64) -> Result<VaultData> {
    let text = |v: &Value, p: &str| v.pointer(p).and_then(Value::as_str).map(str::to_owned);
    let bad = || Error::NotAVault;

    let user_id = text(&v, "/profile/id").ok_or_else(bad)?;
    let email = text(&v, "/profile/email").ok_or_else(bad)?;

    let up = v
        .pointer("/userDecryption/masterPasswordUnlock")
        .filter(|u| u.is_object())
        .ok_or(Error::Invalid("no_master_password"))?;
    let unlock = MasterPasswordUnlockData {
        kdf: parse_kdf(up.get("kdf").unwrap_or(&Value::Null))?,
        master_key_wrapped_user_key: text(up, "/masterKeyWrappedUserKey")
            .or_else(|| text(up, "/masterKeyEncryptedUserKey"))
            .and_then(|k| k.parse().ok())
            .ok_or_else(bad)?,
        salt: text(up, "/salt").ok_or_else(bad)?,
        contained_key_id: None,
    };

    let account_keys = match v.pointer("/profile/accountKeys").filter(|k| k.is_object()) {
        Some(k) => {
            let m: PrivateKeysResponseModel = serde_json::from_value(k.clone())?;
            WrappedAccountCryptographicState::try_from(&m).map_err(|_| bad())?
        }
        None => WrappedAccountCryptographicState::V1 {
            private_key: text(&v, "/profile/privateKey")
                .and_then(|k| k.parse().ok())
                .ok_or_else(bad)?,
        },
    };

    let mut unreadable_places = 0;
    let mut org_keys = HashMap::new();
    let mut organizations = Vec::new();
    for o in v
        .pointer("/profile/organizations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let id = text(o, "/id").and_then(|i| i.parse::<OrganizationId>().ok());
        let key = text(o, "/key").and_then(|k| k.parse::<UnsignedSharedKey>().ok());
        if let (Some(id), Some(key)) = (id, key) {
            org_keys.insert(id, key);
            organizations.push(Organization {
                id,
                name: text(o, "/name").unwrap_or_default(),
            });
        } else {
            unreadable_places += 1;
        }
    }

    let (ciphers, unreadable) = readable(list(&mut v, "ciphers")?, parse_cipher);
    let (folders, bad_folders) = readable(list(&mut v, "folders")?, parse_folder);
    let (collections, bad_collections) = readable(list(&mut v, "collections")?, parse_collection);
    unreadable_places += bad_folders + bad_collections;

    Ok(VaultData {
        name: text(&v, "/profile/name"),
        user_id,
        email,
        unlock,
        account_keys,
        org_keys,
        organizations,
        folders,
        collections,
        ciphers,
        unreadable,
        unreadable_places,
        revision,
        security_stamp: text(&v, "/profile/securityStamp"),
        synced_at: Utc::now(),
    })
}
