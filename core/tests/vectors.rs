//! The pinned SDK must unlock and decrypt the published test accounts exactly as recorded.

use bitwarden_core::key_management::MasterPasswordAuthenticationData;
use bitwarden_vault::{Cipher, Folder, VaultClientExt};
use kyvault_core::{data::VaultData, error::Error, keys::unlock_client};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PINS: [(&str, &str, &str); 4] = [
    (
        "example-org",
        include_str!("vectors/example-org.json"),
        "8f3697e74fb6735477dab4a1dea5d509ffc3889884e8f40eda2783f18ce56beb",
    ),
    (
        "v1-argon2id-password",
        include_str!("vectors/v1-argon2id-password.json"),
        "6a2d875fc7d135e8209c60cde5636ea5e14e72e366753b08b4f20edf241f4e77",
    ),
    (
        "v1-pbkdf2-password",
        include_str!("vectors/v1-pbkdf2-password.json"),
        "f4415efeb05ec3c63d5ea9adbd4a4804a0468fb56ea26abf0a076d44ea10d636",
    ),
    (
        "v2-argon2id-blob",
        include_str!("vectors/v2-argon2id-blob.json"),
        "ca339f27c16bbb9c250ec13e0ba469f308b5ab075bd05d04be50a0c27906a991",
    ),
];

fn vector(name: &str) -> Value {
    let v = PINS.iter().find(|p| p.0 == name).expect("known vector").1;
    serde_json::from_str(v).expect("vector is JSON")
}

fn account(v: &Value, ciphers: Vec<Cipher>) -> (VaultData, String) {
    let unlock = v["unlockMethods"][0]["masterPasswordUnlock"].clone();
    let data = json!({
        "user_id": v["account"]["userId"], "email": v["account"]["email"], "name": null,
        "unlock": unlock["master_password_unlock"],
        "account_keys": v["account"]["accountCryptographicState"],
        "org_keys": v["account"]["organizationKeys"], "organizations": [], "folders": [],
        "collections": [], "ciphers": [], "unreadable": 0, "unreadable_places": 0, "revision": 0, "synced_at": "2026-12-22T00:00:00Z",
    });
    let mut data: VaultData = serde_json::from_value(data).expect("vector fits VaultData");
    data.ciphers = ciphers;
    (
        data,
        unlock["password"].as_str().expect("password").to_owned(),
    )
}

#[test]
fn vectors_are_unchanged() {
    for (name, text, pin) in PINS {
        assert_eq!(hex::encode(Sha256::digest(text)), pin, "{name}");
    }
}

#[tokio::test]
async fn accounts_unlock_and_decrypt() {
    for name in [
        "v1-pbkdf2-password",
        "v1-argon2id-password",
        "v2-argon2id-blob",
    ] {
        let v = vector(name);
        let (data, password) = account(&v, vec![]);

        let hash = MasterPasswordAuthenticationData::derive(
            &password,
            &data.unlock.kdf,
            &data.unlock.salt,
        )
        .expect("derives")
        .master_password_authentication_hash
        .to_string();
        assert_eq!(json!(hash), v["masterPasswordAuthenticationHash"], "{name}");

        let client = unlock_client(&data, &password)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        for c in v["vault"]["ciphers"].as_array().expect("ciphers") {
            let sealed: Cipher = serde_json::from_value(c["encrypted"].clone()).expect("cipher");
            let open = client
                .vault()
                .ciphers()
                .decrypt(sealed)
                .await
                .expect("decrypts");
            let want = &c["decrypted"];
            assert_eq!(json!(open.name), want["name"], "{name}");
            assert_eq!(json!(open.notes), want["notes"], "{name}");
            assert_eq!(
                json!(open.login.as_ref().and_then(|l| l.password.clone())),
                want["login"]["password"],
                "{name}"
            );
        }
        for f in v["vault"]["folders"].as_array().expect("folders") {
            let sealed: Folder = serde_json::from_value(f["encrypted"].clone()).expect("folder");
            #[allow(deprecated)]
            let open = client.vault().folders().decrypt(sealed).expect("decrypts");
            assert_eq!(json!(open.name), f["decrypted"]["name"], "{name}");
        }
        // Not a real password: it must open nothing.
        assert_eq!(
            unlock_client(&data, "wrong").await.err(),
            Some(Error::WrongPassword),
            "{name}"
        );
    }
}

#[tokio::test]
async fn organisation_items_decrypt_through_the_member_key() {
    let member = vector("v1-pbkdf2-password");
    let org = vector("example-org");
    let (data, password) = account(&member, vec![]);
    let client = unlock_client(&data, &password).await.expect("unlocks");
    for c in org["vault"]["ciphers"].as_array().expect("ciphers") {
        let sealed: Cipher = serde_json::from_value(c["encrypted"].clone()).expect("cipher");
        let open = client
            .vault()
            .ciphers()
            .decrypt(sealed)
            .await
            .expect("decrypts");
        assert_eq!(json!(open.name), c["decrypted"]["name"]);
        assert_eq!(
            json!(open.login.and_then(|l| l.password)),
            c["decrypted"]["login"]["password"]
        );
    }
}
