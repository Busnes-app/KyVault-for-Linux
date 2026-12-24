//! "Try demo": a real, locally generated vault with sample data. It never touches the network,
//! the keyring or the disk, and disappears when the demo ends.

#![allow(deprecated)] // FoldersClient encrypt/decrypt: the replacements need the SDK state database.

use std::{collections::HashMap, num::NonZeroU32};

use bitwarden_collections::collection::{Collection, CollectionType, CollectionView};
use bitwarden_core::{
    Client, OrganizationId,
    key_management::{
        MasterPasswordUnlockData, account_cryptographic_state::WrappedAccountCryptographicState,
    },
};
use bitwarden_crypto::{
    Kdf, PublicKey, SymmetricCryptoKey, SymmetricKeyAlgorithm, UnsignedSharedKey,
};
use bitwarden_vault::{Folder, FolderView, VaultClientExt};
use chrono::Utc;
use serde_json::json;
use uuid::Uuid;

use crate::{
    data::{Organization, VaultData},
    error::{Error, Result},
    item,
    keys::unlock_client,
};

/// Shown on the demo lock screen, so locking can be tried too. No secret: it opens only the sample data
/// made here, never an account on a server.
pub const PASSWORD: &str = "demo";
pub const EMAIL: &str = "demo@example.com";

fn int<E>(_: E) -> Error {
    Error::Internal("demo")
}

pub async fn create() -> Result<(VaultData, Client)> {
    let kdf = Kdf::PBKDF2 {
        iterations: NonZeroU32::new(5000).ok_or(Error::Internal("demo"))?,
    };
    let keys = Client::new(None)
        .auth()
        .make_register_keys(EMAIL.into(), PASSWORD.into(), kdf.clone())
        .map_err(int)?;
    let org: OrganizationId = Uuid::new_v4().to_string().parse().map_err(int)?;
    let org_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
    let public = PublicKey::from_der(&keys.keys.public.as_bytes().to_vec().into()).map_err(int)?;
    // The demo plays the server's part of handing a member the organisation key.
    #[expect(deprecated)]
    let shared = UnsignedSharedKey::encapsulate_key_unsigned(&org_key, &public).map_err(int)?;

    let mut data = VaultData {
        user_id: Uuid::new_v4().to_string(),
        email: EMAIL.into(),
        name: Some("Demo".into()),
        unlock: MasterPasswordUnlockData {
            kdf,
            master_key_wrapped_user_key: keys.encrypted_user_key,
            salt: EMAIL.into(),
            contained_key_id: None,
        },
        account_keys: WrappedAccountCryptographicState::V1 {
            private_key: keys.keys.private,
        },
        org_keys: HashMap::from([(org, shared)]),
        organizations: vec![Organization {
            id: org,
            name: "Sample Family".into(),
        }],
        folders: vec![],
        collections: vec![],
        ciphers: vec![],
        unreadable: 0,
        unreadable_places: 0,
        revision: 0,
        security_stamp: None,
        synced_at: Utc::now(),
    };
    let client = unlock_client(&data, PASSWORD).await?;

    let mut folder_ids = Vec::new();
    for name in ["Home", "Work"] {
        let id = Uuid::new_v4().to_string();
        let view = FolderView {
            id: Some(id.parse().map_err(int)?),
            name: name.into(),
            revision_date: Utc::now(),
        };
        let folder: Folder = client.vault().folders().encrypt(view).map_err(int)?;
        data.folders.push(folder);
        folder_ids.push(id);
    }
    let collection = Uuid::new_v4().to_string();
    let view = CollectionView {
        id: Some(collection.parse().map_err(int)?),
        organization_id: org,
        name: "Household".into(),
        external_id: None,
        hide_passwords: false,
        read_only: false,
        manage: true,
        r#type: CollectionType::SharedCollection,
        has_enabled_access_rule: None,
    };
    data.collections = client
        .vault()
        .collections()
        .encrypt_list(vec![view])
        .map_err(int)? as Vec<Collection>;

    let (home, work) = (&folder_ids[0], &folder_ids[1]);
    let address = |uri: &str| json!({ "uri": uri, "match": null });
    let samples = [
        json!({ "type": "login", "name": "Example Mail", "favorite": true, "folderId": home,
            "login": { "username": "robin@example.com", "password": "sample-Harbour-41-lantern",
                       "totp": "JBSWY3DPEHPK3PXP", "uris": [address("https://mail.example.com")] } }),
        json!({ "type": "login", "name": "Example Shop", "folderId": home,
            "login": { "username": "robin@example.com", "password": "sample-Meadow-77-copper",
                       "uris": [address("https://shop.example.com")] },
            "fields": [{ "name": "Customer number", "value": "000-1234", "type": 0 },
                       { "name": "Security answer", "value": "sample answer", "type": 1 }] }),
        json!({ "type": "login", "name": "Project board", "folderId": work, "reprompt": true,
            "login": { "username": "robin", "password": "sample-Willow-19-anchor",
                       "uris": [address("https://board.example.org")] } }),
        json!({ "type": "card", "name": "Sample card",
            "card": { "cardholderName": "Robin Sample", "brand": "Visa", "number": "4111111111111111",
                      "expMonth": "4", "expYear": "2030", "code": "123" } }),
        json!({ "type": "identity", "name": "Robin Sample",
            "identity": { "firstName": "Robin", "lastName": "Sample", "email": "robin@example.com",
                          "phone": "+1 555 0100", "address1": "1 Example Street", "city": "Sampletown",
                          "country": "US", "passportNumber": "X0000000" } }),
        json!({ "type": "note", "name": "Welcome to the demo", "favorite": true,
            "notes": "Everything here is made-up sample data. Changes stay in memory and are gone when you leave the demo." }),
        json!({ "type": "login", "name": "Home Wi-Fi", "organization": true,
            "login": { "username": "sample-network", "password": "sample-Pebble-58-orchard" } }),
    ];
    for s in samples {
        let mut v = item::blank(s["type"].as_str().unwrap_or_default(), Utc::now())?;
        item::apply(&mut v, &s, Utc::now())?;
        v.id = Some(Uuid::new_v4().to_string().parse().map_err(int)?);
        if s["organization"] == json!(true) {
            v.organization_id = Some(org);
            v.collection_ids = vec![collection.parse().map_err(int)?];
        }
        data.ciphers.push(
            client
                .vault()
                .ciphers()
                .encrypt(v)
                .await
                .map_err(int)?
                .cipher,
        );
    }
    Ok((data, client))
}
