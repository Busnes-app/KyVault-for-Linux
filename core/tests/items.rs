//! What the UI is given for an item: secrets only when it asks for one by name.

use bitwarden_vault::{CipherView, VaultClientExt};
use kyvault_core::{demo, error::Error, item, keys::unlock_client};
use serde_json::json;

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
    // Not a real password: it must open nothing.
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
            item::search_text(v, true)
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

#[tokio::test]
async fn a_protected_item_shows_only_its_list_row_before_the_password() {
    let views = views().await;
    let v = views.iter().find(|v| v.name == "Project board");
    let v = v.expect("the item with the reprompt");
    let mut row = item::summary(v);
    for (name, value) in [
        ("editable", json!(true)),
        ("viewPassword", json!(true)),
        ("needsReprompt", json!(true)),
        ("base", json!(item::base(v))),
    ] {
        row[name] = value;
    }
    assert_eq!(item::detail(v, false), row);
    // Nor can it be found by anything the row does not show.
    let mut hidden = v.clone();
    hidden.notes = Some("written down".into());
    for (granted, text) in [
        (false, "project board\nrobin"),
        (
            true,
            "project board\nrobin\nhttps://board.example.org\nwritten down",
        ),
    ] {
        assert_eq!(item::search_text(&hidden, granted), text);
    }
    assert_eq!(
        item::detail(v, true)["uris"],
        json!(["https://board.example.org"])
    );
}
