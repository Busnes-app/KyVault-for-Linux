//! What the UI is given for an item: secrets only when it asks for one by name.

use bitwarden_vault::{
    CipherView, FieldType, FieldView, LoginUriView, UriMatchType, VaultClientExt,
};
use chrono::Utc;
use kyvault_core::{demo, error::Error, item, keys::unlock_client};
use serde_json::{Value, json};

async fn views() -> Vec<CipherView> {
    let (data, _) = demo::create().await.expect("sample data");
    let client = unlock_client(&data, demo::PASSWORD).await.expect("opens");
    let mut out = vec![];
    for c in data.ciphers {
        out.push(client.vault().ciphers().decrypt(c).await.expect("decrypts"));
    }
    out
}

/// As after the master password was given, for the items that ask for it.
fn open(v: &CipherView) -> item::Granted<'_> {
    item::Granted::new(v, true).expect("granted")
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
            if let Ok(secret) = item::secret(&open(v), field) {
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
    // Without the password there is nothing that `secret` or `form` would take.
    assert_eq!(item::Granted::new(v, false).err(), Some(Error::Reprompt));
    assert!(item::Granted::new(v, true).is_ok());
    let free = views.iter().find(|v| v.name == "Example Mail");
    assert!(item::Granted::new(free.expect("one that asks nothing"), false).is_ok());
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

/// A login with every kind of thing the form has to carry.
async fn full() -> CipherView {
    let mut v = (views().await.into_iter())
        .find(|v| v.name == "Example Mail")
        .expect("a login");
    let uri = |uri: &str, r#match| LoginUriView {
        uri: Some(uri.into()),
        r#match,
        uri_checksum: None,
    };
    let login = v.login.as_mut().expect("login");
    login.uris = Some(vec![
        uri("https://a.example/login", Some(UriMatchType::Exact)),
        uri("https://space.example ", Some(UriMatchType::Never)),
        uri("https://twice.example", Some(UriMatchType::Host)),
        uri("https://twice.example", Some(UriMatchType::StartsWith)),
        uri(
            "^https://r\\.example",
            Some(UriMatchType::RegularExpression),
        ),
        uri("https://d.example", Some(UriMatchType::Domain)),
        uri("https://plain.example", None),
    ]);
    let field = |name: &str, value: Option<&str>, r#type, linked: Option<u32>| FieldView {
        name: Some(name.into()),
        value: value.map(Into::into),
        r#type,
        linked_id: linked.map(|l| serde_json::from_value(json!(l)).expect("a target")),
    };
    v.fields = Some(vec![
        field("pin", Some("hidden-4711"), FieldType::Hidden, None),
        field("same name", None, FieldType::Linked, Some(100)),
        field("same name", None, FieldType::Linked, Some(101)),
    ]);
    v
}

fn rules(v: &CipherView) -> Vec<Option<UriMatchType>> {
    let uris = v.login.as_ref().and_then(|l| l.uris.as_ref());
    uris.expect("addresses").iter().map(|u| u.r#match).collect()
}

fn targets(v: &CipherView) -> Value {
    let fields = v.fields.iter().flatten();
    json!(fields.map(|f| f.linked_id).collect::<Vec<_>>())
}

/// An edit changes what was edited. Whatever the form cannot show stays with its entry.
#[tokio::test]
async fn an_edit_keeps_the_rule_of_every_address_and_the_target_of_every_link() {
    let old = full().await;
    let (want, links) = (rules(&old), targets(&old));
    let form = item::form(&open(&old)).expect("form");

    let mut v = old.clone();
    item::apply(&mut v, &form, Utc::now()).expect("applies");
    assert_eq!((rules(&v), targets(&v)), (want.clone(), links.clone()));

    // Every address and every field gets another text.
    let mut f = form.clone();
    for u in f["login"]["uris"].as_array_mut().expect("addresses") {
        u["uri"] = json!(format!("{}/new", u["uri"].as_str().expect("text").trim()));
    }
    for x in f["fields"].as_array_mut().expect("fields") {
        x["name"] = json!(format!("{} new", x["name"].as_str().expect("text")));
    }
    let mut v = old.clone();
    item::apply(&mut v, &f, Utc::now()).expect("applies");
    assert_eq!((rules(&v), targets(&v)), (want.clone(), links));

    // One goes, the others change places, and a new one has no rule.
    let mut f = form.clone();
    let uris = f["login"]["uris"].as_array_mut().expect("addresses");
    uris.remove(1);
    uris.reverse();
    uris.push(json!({ "uri": "https://new.example", "match": null }));
    let mut left = want;
    left.remove(1);
    left.reverse();
    left.push(None);
    let mut v = old.clone();
    item::apply(&mut v, &f, Utc::now()).expect("applies");
    assert_eq!(rules(&v), left);
}

/// A rule or a target that is missing or unknown stops the edit. Nothing falls back to a wider rule.
#[tokio::test]
async fn an_edit_without_a_rule_or_a_target_is_refused() {
    let old = full().await;
    let form = item::form(&open(&old)).expect("form");
    for bad in [
        json!("https://a.example"),
        json!({ "uri": "https://a.example" }),
        json!({ "uri": "https://a.example", "match": 9 }),
        json!({ "match": 3 }),
    ] {
        let mut f = form.clone();
        f["login"]["uris"][0] = bad;
        let got = item::apply(&mut old.clone(), &f, Utc::now());
        assert_eq!(got, Err(Error::Invalid("uri")));
    }
    for (key, bad) in [
        ("linkedId", json!(null)),
        ("linkedId", json!(7)),
        ("type", json!(9)),
        ("type", json!(0)),
    ] {
        let mut f = form.clone();
        f["fields"][1][key] = bad;
        let got = item::apply(&mut old.clone(), &f, Utc::now());
        assert_eq!(got, Err(Error::Invalid("field")), "{key}");
    }
}

/// A newer app may save rules and targets that this one does not know. Such an item is not opened, so
/// this app cannot save it with a number left out. What it knows arrives as it was sent.
#[tokio::test]
async fn an_item_with_an_unknown_rule_or_target_is_left_alone() {
    let (data, _) = demo::create().await.expect("sample data");
    let client = unlock_client(&data, demo::PASSWORD).await.expect("opens");
    let sent = async |value: &Value, name: &str, change: &dyn Fn(&mut Value)| {
        let mut v = value.clone();
        change(&mut v);
        let c = kyvault_core::data::parse_cipher(v);
        match c {
            Ok(c) => Some(client.vault().ciphers().decrypt(c).await.expect(name)),
            Err(_) => None,
        }
    };
    let all: Vec<Value> = (data.ciphers.iter())
        .map(|c| serde_json::to_value(c).expect("json"))
        .collect();
    let (mail, shop) = (&all[0], &all[1]);
    let rule = |n: u8| move |v: &mut Value| v["login"]["uris"][0]["match"] = json!(n);
    let known = sent(mail, "a known rule", &rule(3)).await.expect("opens");
    assert_eq!(rules(&known), [Some(UriMatchType::Exact)]);
    assert!(sent(mail, "a rule", &rule(9)).await.is_none(), "rule 9");

    let link = |n: u32| {
        move |v: &mut Value| {
            v["fields"][0]["type"] = json!(3);
            v["fields"][0]["linkedId"] = json!(n);
        }
    };
    let known = sent(shop, "a known target", &link(100)).await;
    assert_eq!(targets(&known.expect("opens")), json!([100, null]));
    assert!(
        sent(shop, "a target", &link(999)).await.is_none(),
        "target 999"
    );
    let kind = |v: &mut Value| v["fields"][0]["type"] = json!(9);
    assert!(sent(shop, "a kind", &kind).await.is_none(), "kind 9");
}

/// A member who may use a password but not see it gets it on no way, and cannot change the item.
#[tokio::test]
async fn a_password_that_may_not_be_seen_is_in_no_form() {
    let mut v = full().await;
    v.view_password = false;
    assert_eq!(item::form(&open(&v)), Err(Error::ReadOnly));
    for field in ["password", "totp", "field:0", "history:0"] {
        assert_eq!(
            item::secret(&open(&v), field),
            Err(Error::ReadOnly),
            "{field}"
        );
    }
    let shown = format!(
        "{}{}{}",
        item::summary(&v),
        item::detail(&v, true),
        item::search_text(&v, true)
    );
    let login = v.login.as_ref().expect("login");
    for secret in [
        login.password.as_deref().expect("password"),
        login.totp.as_deref().expect("key"),
        "hidden-4711",
    ] {
        assert!(!shown.contains(secret));
    }
    let got = item::apply(&mut v, &json!({ "name": "Changed" }), Utc::now());
    assert_eq!((got, &*v.name), (Err(Error::ReadOnly), "Example Mail"));
}
