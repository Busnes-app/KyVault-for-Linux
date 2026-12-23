//! What the UI is given for an item: secrets only when it asks for one by name.

use bitwarden_vault::{CipherView, VaultClientExt};
use kyvault_core::{demo, error::Error, item, keys::unlock_client};

async fn views() -> Vec<CipherView> {
    let (data, _) = demo::create().await.expect("sample data");
    let client = unlock_client(&data, demo::PASSWORD).await.expect("opens");
    let mut out = vec![];
    for c in data.ciphers {
        out.push(client.vault().ciphers().decrypt(c).await.expect("decrypts"));
    }
    out
}

#[tokio::test]
async fn wrong_password_opens_nothing() {
    let (data, _) = demo::create().await.expect("sample data");
    assert_eq!(
        unlock_client(&data, "wrong").await.err(),
        Some(Error::WrongPassword)
    );
}

#[tokio::test]
async fn rows_and_details_carry_no_secret() {
    let views = views().await;
    assert_eq!(views.len(), 7);
    let mut found = 0;
    for v in &views {
        let shown = format!(
            "{}{}{}",
            item::summary(v),
            item::detail(v, true),
            item::search_text(v)
        );
        for field in ["password", "number", "code", "passportNumber", "field:1"] {
            if let Ok(secret) = item::secret(v, field) {
                assert!(
                    !shown.contains(&format!("\"{secret}\"")),
                    "{} shows {field}",
                    v.name
                );
                found += 1;
            }
        }
    }
    assert!(found >= 8, "only {found} secrets were looked for");
}
