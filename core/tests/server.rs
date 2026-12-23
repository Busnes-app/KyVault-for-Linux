//! End-to-end against a real KyVault server on loopback: `scripts/test-server.sh` starts one with
//! disposable data and sets KY_TEST_SERVER. Accounts are created here, never real ones.

use std::path::PathBuf;

use bitwarden_core::Client;
use bitwarden_crypto::{
    EncString, Kdf, KeyEncryptable, PublicKey, SymmetricCryptoKey, SymmetricKeyAlgorithm,
    UnsignedSharedKey,
};
mod common;

use common::{Go, answers};
use kyvault_core::{engine::Engine, error::Error};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery staple";

fn server() -> String {
    std::env::var("KY_TEST_SERVER").expect("run through scripts/test-server.sh")
}

struct Account {
    email: String,
    hash: String,
    public: Vec<u8>,
}

/// The helper's own requests trust what the app trusts: the system's certificate authorities.
fn client() -> reqwest::Client {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let tls = kyvault_core::tls::system_config().expect("roots");
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .build()
        .expect("client")
}

async fn post(
    token: Option<&str>,
    method: reqwest::Method,
    path: &str,
    body: Value,
) -> (u16, Value) {
    let mut r = client()
        .request(method, format!("{}/{path}", server()))
        .json(&body);
    if let Some(t) = token {
        r = r.bearer_auth(t);
    }
    let r = r
        .header("Accept", "application/json")
        .send()
        .await
        .expect("server answers");
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(Value::Null))
}

async fn register(kdf: Kdf) -> Account {
    register_as(
        format!("t{}@example.com", uuid::Uuid::new_v4().simple()),
        kdf,
    )
    .await
}

async fn register_as(email: String, kdf: Kdf) -> Account {
    let keys = Client::new(None)
        .auth()
        .make_register_keys(email.clone(), PASSWORD.into(), kdf.clone())
        .expect("keys");
    let k = match kdf {
        Kdf::PBKDF2 { iterations } => json!({ "kdf": 0, "kdfIterations": iterations }),
        Kdf::Argon2id {
            iterations,
            memory,
            parallelism,
        } => {
            json!({ "kdf": 1, "kdfIterations": iterations, "kdfMemory": memory, "kdfParallelism": parallelism })
        }
    };
    let (s, token) = post(
        None,
        reqwest::Method::POST,
        "identity/accounts/register/send-verification-email",
        json!({ "email": email, "name": "Test" }),
    )
    .await;
    assert_eq!(s, 200, "{token}");
    let mut body = json!({
        "email": email, "masterPasswordHash": keys.master_password_hash.to_string(),
        "key": keys.encrypted_user_key.to_string(), "emailVerificationToken": token,
        "userAsymmetricKeys": { "publicKey": keys.keys.public.to_string(), "encryptedPrivateKey": keys.keys.private.to_string() },
    });
    body.as_object_mut()
        .expect("object")
        .extend(k.as_object().expect("object").clone());
    let (s, b) = post(
        None,
        reqwest::Method::POST,
        "identity/accounts/register/finish",
        body,
    )
    .await;
    assert_eq!(s, 200, "{b}");
    Account {
        email,
        hash: keys.master_password_hash.to_string(),
        public: keys.keys.public.as_bytes().to_vec(),
    }
}

fn pbkdf2() -> Kdf {
    Kdf::PBKDF2 {
        iterations: 600_000.try_into().expect("nonzero"),
    }
}

fn engine() -> (Engine, PathBuf) {
    let d = std::env::temp_dir().join(format!("kyvault-live-{}", uuid::Uuid::new_v4()));
    (Engine::new(d.clone()), d)
}

fn login(a: &Account) -> Value {
    json!({ "server": server(), "email": a.email, "password": PASSWORD })
}

async fn token(a: &Account) -> String {
    let (status, r) = password_login(a).await;
    assert_eq!(status, 200, "{r}");
    r["access_token"].as_str().expect("token").to_owned()
}

/// Asks for tokens. The status and the body, as they are.
async fn identity(form: &[(&str, &str)]) -> (u16, Value) {
    let r = client()
        .post(format!("{}/identity/connect/token", server()))
        .header("Accept", "application/json")
        .form(form)
        .send()
        .await
        .expect("answers");
    (r.status().as_u16(), r.json().await.expect("json"))
}

async fn password_login(a: &Account) -> (u16, Value) {
    identity(&[
        ("grant_type", "password"),
        ("client_id", "web"),
        ("scope", "api offline_access"),
        ("username", &a.email),
        ("password", &a.hash),
        ("device_identifier", &uuid::Uuid::new_v4().to_string()),
        ("device_name", "helper"),
        ("device_type", "9"),
    ])
    .await
}

/// What the person who runs the server does to an account.
async fn admin(email: &str, action: &str) {
    let secret = std::env::var("KY_TEST_ADMIN").expect("run through scripts/test-server.sh");
    let r = client()
        .post(format!("{}/admin", server()))
        .form(&[("token", secret)])
        .send()
        .await
        .expect("answers");
    let cookie = r.headers()["set-cookie"].to_str().expect("text");
    let cookie = cookie.split(';').next().expect("cookie").to_owned();
    let call = |method, path: String| {
        let r = client().request(method, format!("{}/admin/users/{path}", server()));
        r.header("Cookie", &cookie)
            .header("Content-Type", "application/json")
            .send()
    };
    let user = call(reqwest::Method::GET, format!("by-mail/{email}"));
    let user: Value = user.await.expect("answers").json().await.expect("json");
    let id = user["id"].as_str().expect("id");
    let done = call(reqwest::Method::POST, format!("{id}/{action}"));
    assert_eq!(done.await.expect("answers").status(), 200, "{action}");
}

/// Run by the script without its test authority in the system's list: the same server must be refused.
#[tokio::test]
#[ignore = "needs a server whose certificate is not trusted"]
async fn untrusted_certificate_is_refused() {
    let (e, _) = engine();
    let p = json!({ "server": server(), "email": "a@example.com", "password": PASSWORD });
    assert_eq!(e.go("sign_in", p).await, Err(Error::Tls));
}

/// A server that answers with a redirect to another one: nothing may follow it there.
#[cfg(feature = "loopback-test")]
#[tokio::test]
async fn redirects_are_not_followed() {
    use std::io::{Read, Write};
    let listen = || std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
    let (first, other) = (listen(), listen());
    let (from, to) = (
        first.local_addr().expect("address"),
        other.local_addr().expect("address"),
    );
    std::thread::spawn(move || {
        for mut c in first.incoming().flatten() {
            let _ = c.read(&mut [0; 4096]);
            let _ = write!(
                c,
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{to}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
        }
    });
    let (e, _) = engine();
    let p = json!({ "server": format!("http://{from}"), "email": "a@example.com", "password": PASSWORD });
    assert_eq!(e.go("sign_in", p).await, Err(Error::NotAVault));
    other.set_nonblocking(true).expect("nonblocking");
    assert!(other.accept().is_err(), "the redirect was followed");
}

#[tokio::test]
async fn sign_in_write_sync_offline_and_resume() {
    let a = register(pbkdf2()).await;
    let (one, dir) = engine();
    let mut wrong = login(&a);
    wrong["password"] = json!("nope");
    assert_eq!(one.go("sign_in", wrong).await, Err(Error::WrongPassword));
    let st = one.go("sign_in", login(&a)).await.expect("signs in");
    assert_eq!(
        (&st["phase"], &st["demo"]),
        (&json!("unlocked"), &json!(false))
    );
    let stored = one.take_session().expect("changed").expect("session");
    one.go("persist", json!({ "on": true }))
        .await
        .expect("persists");

    // Every item type, a folder, then a second device sees all of it.
    let f = one
        .go("save_folder", json!({ "name": "Bills" }))
        .await
        .expect("folder");
    let forms = [
        json!({ "type": "login", "name": "Site", "folderId": f["id"], "login": { "username": "u", "password": "first",
            "totp": "JBSWY3DPEHPK3PXP", "uris": ["https://site.example"] }, "fields": [{ "name": "pin", "value": "99", "type": 1 }] }),
        json!({ "type": "card", "name": "Card", "card": { "number": "4111111111111111", "code": "123", "brand": "Visa" } }),
        json!({ "type": "identity", "name": "Me", "identity": { "firstName": "Sam", "ssn": "000-00-0000" } }),
        json!({ "type": "note", "name": "Note", "notes": "hello" }),
    ];
    let mut ids = vec![];
    for form in forms {
        let r = one
            .go("save", json!({ "form": form }))
            .await
            .expect("saves");
        ids.push(r["id"].as_str().expect("id").to_owned());
    }
    let (two, dir2) = engine();
    two.go("sign_in", login(&a)).await.expect("second device");
    assert_eq!(
        two.go("list", json!({}))
            .await
            .expect("list")
            .as_array()
            .map(Vec::len),
        Some(4)
    );
    let get = async |e: &Engine, id: &str, f: &str| {
        e.go("secret", json!({ "id": id, "field": f }))
            .await
            .map(|v| v["value"].clone())
    };
    assert_eq!(get(&two, &ids[0], "password").await, Ok(json!("first")));
    assert_eq!(
        get(&two, &ids[1], "number").await,
        Ok(json!("4111111111111111"))
    );
    assert_eq!(get(&two, &ids[2], "ssn").await, Ok(json!("000-00-0000")));
    assert_eq!(
        two.go("item", json!({ "id": ids[3] })).await.expect("note")["notes"],
        "hello"
    );

    // An edit on one device reaches the other; a stale edit is refused by the server.
    let mut form = two
        .go("edit_form", json!({ "id": ids[0] }))
        .await
        .expect("form");
    form["login"]["password"] = json!("second");
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    two.go("save", json!({ "form": form }))
        .await
        .expect("edits");
    two.go("set_favorite", json!({ "id": ids[0], "on": true }))
        .await
        .expect("favourite");
    one.go("sync", json!({ "force": false }))
        .await
        .expect("syncs");
    assert_eq!(get(&one, &ids[0], "password").await, Ok(json!("second")));
    assert_eq!(get(&one, &ids[0], "history:0").await, Ok(json!("first")));
    assert_eq!(
        one.go("item", json!({ "id": ids[0] })).await.expect("item")["favorite"],
        true
    );

    two.go("trash", json!({ "id": ids[3] }))
        .await
        .expect("trash");
    two.go("restore_item", json!({ "id": ids[3] }))
        .await
        .expect("restore");
    two.go("delete", json!({ "id": ids[3] }))
        .await
        .expect("delete");
    two.go("delete_folder", json!({ "id": f["id"] }))
        .await
        .expect("folder delete");
    one.go("sync", json!({ "force": true }))
        .await
        .expect("syncs");
    assert_eq!(
        one.go("list", json!({}))
            .await
            .expect("list")
            .as_array()
            .map(Vec::len),
        Some(3)
    );
    assert_eq!(
        one.go("sections", Value::Null).await.expect("sections")["folders"],
        json!([])
    );

    // The sealed copy opens with the password alone, and only for the server it came from.
    let mut elsewhere = stored.clone();
    elsewhere["server"] = json!("https://127.0.0.1:9");
    let three = Engine::new(dir.clone());
    assert!(three.go("restore", elsewhere).await.is_err());
    assert_eq!(
        three.go("restore", stored.clone()).await.expect("restores")["phase"],
        "locked"
    );
    three
        .go("unlock", json!({ "password": PASSWORD }))
        .await
        .expect("unlocks without the server");
    assert_eq!(get(&three, &ids[0], "password").await, Ok(json!("second")));

    // Restart online: the refresh token still works.
    let four = Engine::new(dir.clone());
    four.go("restore", stored).await.expect("restores");
    four.go("sync", json!({ "force": true }))
        .await
        .expect("syncs with refresh token");

    // Signing every session out on the server locks. The copy stays, and opens after a new sign-in.
    let (s, b) = post(
        Some(&token(&a).await),
        reqwest::Method::POST,
        "api/accounts/security-stamp",
        json!({ "masterPasswordHash": a.hash }),
    )
    .await;
    assert_eq!(s, 200, "{b}");
    assert_eq!(
        four.go("sync", json!({ "force": true })).await,
        Err(Error::SessionEnded)
    );
    let st = four.status();
    assert_eq!(
        (&st["phase"], &st["ended"]),
        (&json!("locked"), &json!(true))
    );
    assert!(dir.join("vault.cache").exists());
    assert_eq!(
        four.go("unlock", json!({ "password": PASSWORD })).await,
        Err(Error::SessionEnded)
    );
    four.go("sign_in", login(&a)).await.expect("signs in again");
    assert_eq!(get(&four, &ids[0], "password").await, Ok(json!("second")));
    four.go("sign_out", Value::Null).await.expect("signs out");
    assert!(!dir.join("vault.cache").exists());
    let _ = (std::fs::remove_dir_all(dir), std::fs::remove_dir_all(dir2));
}

/// What this server really says when an account is switched off, removed or signed out everywhere: the
/// same in every case, until somebody signs in with the password.
#[tokio::test]
async fn a_session_ends_without_a_reason_and_the_copy_waits_for_the_server() {
    for action in ["disable", "delete", "deauth", "new stamp"] {
        let a = register(pbkdf2()).await;
        let (one, dir) = engine();
        one.go("sign_in", login(&a)).await.expect("signs in");
        let note = json!({ "form": { "type": "note", "name": "Kept", "notes": "hello" } });
        one.go("save", note).await.expect("saves");
        let active = one.take_session().expect("changed").expect("session");
        one.go("persist", json!({ "on": true }))
            .await
            .expect("keeps");
        let (_, raw) = password_login(&a).await;
        let raw = |name: &str| raw[name].as_str().expect("token").to_owned();
        let (access, refresh) = (raw("access_token"), raw("refresh_token"));

        if action == "new stamp" {
            let body = json!({ "masterPasswordHash": a.hash });
            let path = "api/accounts/security-stamp";
            let (s, b) = post(Some(&access), reqwest::Method::POST, path, body).await;
            assert_eq!(s, 200, "{b}");
        } else {
            admin(&a.email, action).await;
        }
        for path in ["api/accounts/revision-date", "api/sync"] {
            let got = post(Some(&access), reqwest::Method::GET, path, Value::Null).await;
            assert_eq!(got, (401, answers::unauthorized()), "{action}: {path}");
        }
        let form = [
            ("grant_type", "refresh_token"),
            ("client_id", "desktop"),
            ("refresh_token", refresh.as_str()),
        ];
        assert_eq!(identity(&form).await, (400, answers::ended()), "{action}");
        let says = match action {
            "disable" => Some((answers::SWITCHED_OFF, Error::AccountDisabled)),
            "delete" => Some((answers::WRONG_LOGIN, Error::WrongPassword)),
            _ => None,
        };
        if let Some((text, _)) = &says {
            let got = password_login(&a).await;
            assert_eq!(got, (400, answers::no_login(text)), "{action}");
        }

        let force = json!({ "force": true });
        let password = json!({ "password": PASSWORD });
        assert_eq!(one.go("sync", force).await, Err(Error::SessionEnded));
        let ended = one.take_session().expect("changed").expect("session");
        let copy = dir.join("vault.cache");
        // The app started again: with what the keyring has now, and with what it had before.
        for (session, knows) in [(&ended, true), (&active, false)] {
            let two = Engine::new(dir.clone());
            let st = two.go("restore", session.clone()).await.expect("restores");
            assert_eq!(
                (&st["ended"], &st["unconfirmed"]),
                (&json!(knows), &json!(true)),
                "{action}"
            );
            assert_eq!(
                two.go("unlock", password.clone()).await,
                Err(Error::SessionEnded),
                "{action}"
            );
            assert_eq!(two.status()["phase"], "locked");
            assert!(copy.exists());
        }
        if let Some((_, error)) = says {
            assert_eq!(one.go("sign_in", login(&a)).await, Err(error), "{action}");
            assert_eq!(one.status()["ended"], true);
            assert!(copy.exists());
        }
        if action == "disable" {
            admin(&a.email, "enable").await;
        }
        if action != "delete" {
            one.go("sign_in", login(&a)).await.expect("signs in again");
            let rows = one.go("list", json!({})).await.expect("lists");
            assert_eq!(rows[0]["name"], "Kept", "{action}");
        }
        one.go("sign_out", Value::Null).await.expect("signs out");
        assert!(!copy.exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[tokio::test]
async fn authenticator_code_is_asked_for_and_checked() {
    let a = register(Kdf::Argon2id {
        iterations: 3.try_into().expect("nz"),
        memory: 64.try_into().expect("nz"),
        parallelism: 4.try_into().expect("nz"),
    })
    .await;
    let t = token(&a).await;
    let (s, r) = post(
        Some(&t),
        reqwest::Method::POST,
        "api/two-factor/get-authenticator",
        json!({ "masterPasswordHash": a.hash }),
    )
    .await;
    assert_eq!(s, 200, "{r}");
    let key = r["authenticator"]["key"].as_str().expect("key").to_owned();
    let code = |offset| {
        let at = chrono::Utc::now() + chrono::Duration::seconds(offset);
        bitwarden_vault::generate_totp(key.clone(), Some(at))
            .expect("code")
            .code
    };
    let (s, b) = post(Some(&t), reqwest::Method::PUT, "api/two-factor/authenticator",
        json!({ "key": key, "token": code(0), "userVerificationToken": r["userVerificationToken"] })).await;
    assert_eq!(s, 200, "{b}");

    let (e, _) = engine();
    assert_eq!(
        e.go("sign_in", login(&a)).await,
        Err(Error::TwoFactorRequired(vec![0]))
    );
    let mut p = login(&a);
    p["provider"] = json!(0);
    p["code"] = json!("000000");
    assert_eq!(e.go("sign_in", p.clone()).await, Err(Error::WrongTwoFactor));
    // The server refuses a code step it has already seen, so use the next one.
    p["code"] = json!(code(30));
    e.go("sign_in", p).await.expect("signs in with the code");
}

#[tokio::test]
async fn organisation_collections_are_read_and_written() {
    let a = register(pbkdf2()).await;
    let t = token(&a).await;
    let org_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
    let public = PublicKey::from_der(&a.public.clone().into()).expect("public key");
    #[allow(deprecated)]
    let shared = UnsignedSharedKey::encapsulate_key_unsigned(&org_key, &public).expect("wraps");
    let name: EncString = "Shared".encrypt_with_key(&org_key).expect("encrypts");
    let (s, b) = post(Some(&t), reqwest::Method::POST, "api/organizations", json!({
        "billingEmail": a.email, "collectionName": name.to_string(), "key": shared.to_string(), "name": "Team", "planType": 0 })).await;
    assert_eq!(s, 200, "{b}");

    let (e, _) = engine();
    e.go("sign_in", login(&a)).await.expect("signs in");
    let sec = e.go("sections", Value::Null).await.expect("sections");
    assert_eq!(
        (
            &sec["collections"][0]["name"],
            &sec["collections"][0]["organization"]
        ),
        (&json!("Shared"), &json!("Team"))
    );
    let col = sec["collections"][0]["id"].clone();
    let form = json!({ "type": "login", "name": "Team login", "organizationId": sec["organizations"][0]["id"],
        "collectionIds": [col], "login": { "password": "team" } });
    let mut none = form.clone();
    none["collectionIds"] = json!([]);
    assert_eq!(
        e.go("save", json!({ "form": none })).await,
        Err(Error::Invalid("collection"))
    );
    let id = e
        .go("save", json!({ "form": form }))
        .await
        .expect("creates")["id"]
        .clone();
    let mut edit = e.go("edit_form", json!({ "id": id })).await.expect("form");
    edit["login"]["password"] = json!("team two");
    e.go("save", json!({ "form": edit })).await.expect("edits");

    let (two, _) = engine();
    two.go("sign_in", login(&a)).await.expect("second device");
    let rows = two
        .go("list", json!({ "section": "collection", "id": col }))
        .await
        .expect("lists");
    assert_eq!(rows[0]["name"], "Team login");
    assert_eq!(
        two.go("secret", json!({ "id": id, "field": "password" }))
            .await
            .expect("secret")["value"],
        "team two"
    );
}

/// Not a test of its own: scripts/test-server.sh makes the account tests/app/LiveTest.cpp signs in to.
#[tokio::test]
#[ignore = "run by scripts/test-server.sh before the UI test"]
async fn register_for_ui() {
    register_as("ui@example.com".to_owned(), pbkdf2()).await;
    register_as("second@example.com".to_owned(), pbkdf2()).await;
}
