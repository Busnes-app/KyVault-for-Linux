//! The account's vault as the server sent it: everything in here is still encrypted except ids,
//! dates, the email address and organisation names.

use std::collections::HashMap;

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
    pub synced_at: DateTime<Utc>,
}

pub fn parse_kdf(v: &Value) -> Result<Kdf> {
    let num = |names: &[&str]| {
        names
            .iter()
            .find_map(|n| v.get(n).and_then(Value::as_u64))
            .and_then(|n| u32::try_from(n).ok())
            .and_then(std::num::NonZeroU32::new)
    };
    let bad = || Error::NotAVault;
    let kind = ["kdfType", "kdf", "KdfType"]
        .iter()
        .find_map(|n| v.get(n).and_then(Value::as_u64))
        .ok_or_else(bad)?;
    let iterations = num(&["iterations", "kdfIterations", "Iterations"]).ok_or_else(bad)?;
    match kind {
        0 => Ok(Kdf::PBKDF2 { iterations }),
        1 => Ok(Kdf::Argon2id {
            iterations,
            memory: num(&["memory", "kdfMemory", "Memory"]).ok_or_else(bad)?,
            parallelism: num(&["parallelism", "kdfParallelism", "Parallelism"]).ok_or_else(bad)?,
        }),
        _ => Err(bad()),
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

fn list(v: &mut Value, name: &str) -> Vec<Value> {
    match v.get_mut(name).map(Value::take) {
        Some(Value::Array(a)) => a,
        _ => Vec::new(),
    }
}

/// Parses `GET /api/sync`. One unreadable item is counted, not fatal; missing account keys are.
pub fn parse_sync(mut v: Value) -> Result<VaultData> {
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
        }
    }

    let mut unreadable = 0;
    let mut ciphers = Vec::new();
    for c in list(&mut v, "ciphers") {
        match parse_cipher(c) {
            Ok(c) => ciphers.push(c),
            Err(_) => unreadable += 1,
        }
    }
    let folders = list(&mut v, "folders")
        .into_iter()
        .filter_map(|f| parse_folder(f).ok())
        .collect();
    let collections = list(&mut v, "collections")
        .into_iter()
        .filter_map(|c| serde_json::from_value::<CollectionDetailsResponseModel>(c).ok())
        .filter_map(|c| Collection::try_from(c).ok())
        .collect();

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
        synced_at: Utc::now(),
    })
}
