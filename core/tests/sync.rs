//! What a server's answers may do to an open vault, a held form and the offline copy. The server is a
//! stand-in on loopback with one account in it, so that every answer can be chosen.
#![cfg(feature = "loopback-test")]

mod common;

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use bitwarden_core::{
    Client, key_management::account_cryptographic_state::WrappedAccountCryptographicState,
};
use bitwarden_crypto::{
    EncString, KeyDecryptable, KeyEncryptable, MasterKey, PrivateKey, SymmetricCryptoKey,
    SymmetricKeyAlgorithm, UnsignedSharedKey,
};
use bitwarden_vault::VaultClientExt;
use common::{Go, answers};
use kyvault_core::{
    cache,
    data::{self, VaultData},
    demo,
    engine::Engine,
    error::Error,
    keys::unlock_client,
};
use serde_json::{Value, json};

/// How the account stands with the server. While a session goes on, KyVault's server gives all but the
/// first and the last the same two answers.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Standing {
    Good,
    Removed,
    Disabled,
    NewStamp,
    SignedOut,
    Expired,
    /// The organisation is suspended, and the account with it for now.
    Suspended,
}

const OVER: [Standing; 5] = [
    Standing::Removed,
    Standing::Disabled,
    Standing::NewStamp,
    Standing::SignedOut,
    Standing::Expired,
];

struct World {
    standing: Standing,
    revision: Value,
    sync: Value,
    kdf: Value,
    /// Second steps the server asks for until a code comes.
    providers: Vec<i64>,
    /// A path beginning, and what to answer there instead.
    instead: Vec<(&'static str, u16, Value)>,
    /// Requests whose path contains this wait until it is cleared.
    held: Option<&'static str>,
    log: Vec<(String, String)>,
}

struct Server {
    url: String,
    world: Arc<Mutex<World>>,
}

fn ago(minutes: i64) -> String {
    (chrono::Utc::now() - chrono::Duration::minutes(minutes)).to_rfc3339()
}

impl World {
    fn item(&mut self, name_or_id: &str) -> &mut Value {
        self.sync["ciphers"]
            .as_array_mut()
            .expect("items")
            .iter_mut()
            .find(|c| c["id"] == name_or_id)
            .expect("the item is there")
    }

    fn answer(&mut self, call: &str, body: &str) -> (u16, Value) {
        if let Some((_, status, v)) = self.instead.iter().find(|i| call.contains(i.0)) {
            return (*status, v.clone());
        }
        if call.contains("/prelogin") {
            return (200, self.kdf.clone());
        }
        if call.contains("/api/") {
            match self.standing {
                Standing::Good => {}
                Standing::Suspended => return (403, answers::forbidden()),
                _ => return (401, answers::unauthorized()),
            }
        }
        if call.contains("/connect/token") {
            if self.standing != Standing::Good && body.contains("grant_type=refresh_token") {
                return (400, answers::ended());
            }
            match self.standing {
                Standing::Removed => return (400, answers::no_login(answers::WRONG_LOGIN)),
                Standing::Disabled => return (400, answers::no_login(answers::SWITCHED_OFF)),
                Standing::Suspended => {}
                _ => self.standing = Standing::Good,
            }
            if !self.providers.is_empty()
                && !body.contains("two_factor_token")
                && body.contains("password")
            {
                let p: serde_json::Map<_, _> = self
                    .providers
                    .iter()
                    .map(|p| (p.to_string(), json!({})))
                    .collect();
                return (
                    400,
                    json!({ "error": "invalid_grant", "TwoFactorProviders2": p }),
                );
            }
            return (
                200,
                json!({ "access_token": "a", "refresh_token": "r2", "expires_in": 3600 }),
            );
        }
        if call.contains("/accounts/revision-date") {
            return (200, self.revision.clone());
        }
        if call.contains("/api/sync") {
            return (200, self.sync.clone());
        }
        if call.contains("/folders") {
            let mut new = self.sync["folders"][0].clone();
            new["id"] = json!("0b9b2ba0-7a0f-4b0f-9a55-000000000003");
            return (200, new);
        }
        if call.contains("/two-factor/send-email-login") {
            return (200, Value::Null);
        }
        let id = call.split("/ciphers/").nth(1).unwrap_or_default();
        let id = id.split('/').next().unwrap_or_default().to_owned();
        if call.starts_with("DELETE") || call.ends_with("/delete") {
            return (200, Value::Null);
        }
        let sent: Value = serde_json::from_str(body).unwrap_or(json!({}));
        let kept = self.item(&id).clone();
        let when = |v: &Value| {
            v.as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        };
        if let Some(known) = when(&sent["lastKnownRevisionDate"])
            && when(&kept["revisionDate"]).is_some_and(|d| d - known > chrono::Duration::seconds(1))
        {
            let m =
                "The client copy of this cipher is out of date. Resync the client and try again.";
            return (400, json!({ "message": m }));
        }
        let mut new = kept;
        for (k, v) in sent.as_object().expect("object") {
            new[k] = v.clone();
        }
        if !call.ends_with("/partial") {
            new["revisionDate"] = json!(ago(0));
        }
        *self.item(&id) = new.clone();
        (200, new)
    }
}

fn server(data: &VaultData) -> Server {
    let profile = json!({
        "id": data.user_id, "email": data.email, "name": "Sam", "securityStamp": "one",
        "privateKey": serde_json::to_value(&data.account_keys).expect("keys")["V1"]["private_key"],
        "organizations": data.organizations.iter().map(|o| json!({ "id": o.id, "name": o.name,
            "key": data.org_keys[&o.id] })).collect::<Vec<_>>(),
    });
    let kdf = json!({ "kdfType": 0, "iterations": 5000 });
    let sync = json!({
        "profile": profile, "folders": data.folders, "collections": data.collections, "ciphers": data.ciphers,
        "userDecryption": { "masterPasswordUnlock": { "kdf": kdf, "salt": data.unlock.salt,
            "masterKeyEncryptedUserKey": data.unlock.master_key_wrapped_user_key.to_string() } },
    });
    let world = Arc::new(Mutex::new(World {
        standing: Standing::Good,
        revision: json!(1000),
        sync,
        kdf,
        providers: vec![],
        instead: vec![],
        held: None,
        log: vec![],
    }));
    let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
    let url = format!("http://{}/", listener.local_addr().expect("address"));
    let shared = Arc::clone(&world);
    std::thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            let world = Arc::clone(&shared);
            std::thread::spawn(move || {
                let mut r = BufReader::new(c.try_clone().expect("clones"));
                let (mut first, mut length) = (String::new(), 0);
                let _ = r.read_line(&mut first);
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line).unwrap_or(0) < 3 {
                        break;
                    }
                    if let Some(n) = line.to_lowercase().strip_prefix("content-length:") {
                        length = n.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0; length];
                let _ = r.read_exact(&mut body);
                let body = String::from_utf8_lossy(&body).into_owned();
                let call = first.rsplit_once(' ').map_or("", |f| f.0).to_owned();
                let (status, answer) = {
                    let mut w = world.lock().expect("world");
                    w.log.push((call.clone(), body.clone()));
                    w.answer(&call, &body)
                };
                while world
                    .lock()
                    .expect("world")
                    .held
                    .is_some_and(|h| call.contains(h))
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
                let answer = if answer.is_null() {
                    String::new()
                } else {
                    answer.to_string()
                };
                let _ = write!(
                    c,
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                    answer.len()
                );
            });
        }
    });
    Server { url, world }
}

impl Server {
    fn set(&self, f: impl FnOnce(&mut World)) {
        f(&mut self.world.lock().expect("world"));
    }

    /// Changes something on the server the way another device would.
    fn change(&self, f: impl FnOnce(&mut World)) {
        self.set(|w| {
            f(w);
            w.revision = json!(w.revision.as_i64().unwrap_or(0) + 1);
        });
    }

    fn count(&self, part: &str) -> usize {
        self.world
            .lock()
            .expect("world")
            .log
            .iter()
            .filter(|l| l.0.contains(part))
            .count()
    }

    /// Everything that would change the vault.
    fn writes(&self) -> usize {
        self.count("/ciphers") + self.count("/folders")
    }

    async fn arrives(&self, part: &str) {
        let start = Instant::now();
        while self.count(part) == 0 {
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "{part} was never asked for"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn login(&self) -> Value {
        json!({ "server": self.url, "email": demo::EMAIL, "password": demo::PASSWORD })
    }
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("kyvault-sync-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// Signed in on a server that has the sample vault, with an offline copy on disk.
async fn signed_in(name: &str) -> (Server, Arc<Engine>, PathBuf) {
    let (data, _) = demo::create().await.expect("sample data");
    signed_in_with(name, &data).await
}

async fn signed_in_with(name: &str, data: &VaultData) -> (Server, Arc<Engine>, PathBuf) {
    let s = server(data);
    let d = dir(name);
    let e = Arc::new(Engine::new(d.clone()));
    let st = e.go("sign_in", s.login()).await.expect("signs in");
    assert_eq!(
        (&st["unreadable"], &st["unreadablePlaces"]),
        (&json!(0), &json!(0))
    );
    e.go("persist", json!({ "on": true }))
        .await
        .expect("keeps a copy");
    (s, e, d)
}

async fn id_of(e: &Engine, name: &str) -> String {
    let rows = e.go("list", json!({ "query": name })).await.expect("lists");
    rows[0]["id"].as_str().expect("it is there").to_owned()
}

async fn secret(e: &Engine, id: &str) -> Value {
    e.go("secret", json!({ "id": id, "field": "password" }))
        .await
        .expect("secret")["value"]
        .clone()
}

async fn form_of(e: &Engine, id: &str) -> Value {
    e.go("edit_form", json!({ "id": id })).await.expect("form")
}

async fn sync(e: &Engine) -> Result<Value, Error> {
    e.go("sync", json!({ "force": false })).await
}

fn password() -> Value {
    json!({ "password": demo::PASSWORD })
}

/// Nothing answers.
fn outage() -> Vec<(&'static str, u16, Value)> {
    vec![("", 503, Value::Null)]
}

/// The app started again, with this entry in the keyring.
async fn restarted(d: &Path, session: &Value) -> Engine {
    let e = Engine::new(d.to_owned());
    let st = e.go("restore", session.clone()).await.expect("restores");
    assert_eq!(st["phase"], "locked");
    e
}

fn assert_locked(e: &Engine, d: &Path, copy: &[u8]) {
    assert_eq!(
        (&e.status()["phase"], e.keys_in_use()),
        (&json!("locked"), 0)
    );
    assert_eq!(std::fs::read(cache::path(d)).expect("the copy stays"), copy);
}

fn spawn(
    e: &Arc<Engine>,
    method: &'static str,
    p: Value,
) -> tokio::task::JoinHandle<Result<Value, Error>> {
    let e = Arc::clone(e);
    tokio::spawn(async move { e.go(method, p).await })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_form_held_across_a_sync_does_not_undo_a_newer_password() {
    let (s, e, _) = signed_in("held").await;
    // The other device has the same keys.
    let other = Engine::new(dir("held-other"));
    other.go("sign_in", s.login()).await.expect("signs in");
    let id = id_of(&e, "Example Shop").await;
    let mut mine = form_of(&e, &id).await;
    mine["notes"] = json!("typed here");

    let mut theirs = form_of(&other, &id).await;
    theirs["login"]["password"] = json!("newer");
    other
        .go("save", json!({ "form": theirs }))
        .await
        .expect("saves");
    s.change(|_| ());
    sync(&e).await.expect("syncs");
    assert_eq!(secret(&e, &id).await, "newer");

    let sent = s.writes();
    assert_eq!(
        e.go("save", json!({ "form": mine })).await,
        Err(Error::Conflict)
    );
    assert_eq!(s.writes(), sent, "something was sent");
    assert_eq!(secret(&e, &id).await, "newer");

    // Both versions are at hand, and what was typed can be put on top of the newer one.
    let now = form_of(&e, &id).await;
    assert_eq!(now["login"]["password"], "newer");
    mine["login"] = now["login"].clone();
    mine["base"] = now["base"].clone();
    e.go("save", json!({ "form": mine }))
        .await
        .expect("saves on top");
    assert_eq!(secret(&e, &id).await, "newer");
    let shown = e.go("item", json!({ "id": id })).await.expect("item");
    assert_eq!(shown["notes"], "typed here");
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_done_to_an_item_that_changed_since_it_was_shown() {
    let (s, e, _) = signed_in("shown").await;
    let id = id_of(&e, "Home Wi-Fi").await;
    let folder = s.world.lock().expect("world").sync["folders"][1]["id"].clone();
    type Change = Box<dyn Fn(&mut World, &str)>;
    let changes: [(&str, Change); 7] = [
        (
            "edited",
            Box::new(|w, i| w.item(i)["revisionDate"] = json!(ago(-5))),
        ),
        (
            "moved",
            Box::new(move |w, i| w.item(i)["folderId"] = folder.clone()),
        ),
        (
            "favourite",
            Box::new(|w, i| w.item(i)["favorite"] = json!(true)),
        ),
        (
            "collections",
            Box::new(|w, i| w.item(i)["collectionIds"] = json!([])),
        ),
        (
            "deleted",
            Box::new(|w, i| w.item(i)["deletedDate"] = json!(ago(1))),
        ),
        (
            "restored",
            Box::new(|w, i| w.item(i)["deletedDate"] = Value::Null),
        ),
        (
            "gone",
            Box::new(|w, i| {
                w.sync["ciphers"]
                    .as_array_mut()
                    .expect("items")
                    .retain(|c| c["id"] != i);
            }),
        ),
    ];
    for (name, change) in changes {
        let shown = e.go("item", json!({ "id": id })).await.expect("shown");
        let trashed = shown["trashed"] == true;
        let form = json!({ "id": id, "name": "Mine", "base": shown["base"], "collectionIds": shown["collectionIds"] });
        s.change(|w| change(w, &id));
        sync(&e).await.expect("syncs");
        let sent = s.writes();
        for method in ["trash", "restore_item", "delete", "set_favorite"] {
            let p = json!({ "id": id, "base": shown["base"], "on": false });
            let want = if name == "gone" {
                Error::NotFound
            } else {
                Error::Conflict
            };
            assert_eq!(e.go(method, p).await, Err(want), "{method} after {name}");
        }
        assert_eq!(
            e.go("save", json!({ "form": form })).await,
            Err(Error::Conflict),
            "save after {name}, trashed {trashed}"
        );
        assert_eq!(s.writes(), sent, "something was sent after {name}");
    }
    // Leaving out what was shown is no way around it.
    let id = id_of(&e, "Example Mail").await;
    for method in ["trash", "restore_item", "delete", "set_favorite"] {
        let p = json!({ "id": id, "base": null });
        assert_eq!(e.go(method, p).await, Err(Error::Conflict), "{method}");
    }
    let form = json!({ "id": id, "name": "Mine" });
    assert_eq!(
        e.go("save", json!({ "form": form })).await,
        Err(Error::Conflict)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_save_waits_for_a_sync_that_is_running() {
    let (s, e, _) = signed_in("order").await;
    let id = id_of(&e, "Example Shop").await;
    let form = form_of(&e, &id).await;
    s.change(|w| {
        // Two saves close together: compare here as well.
        let at = w.item(&id)["revisionDate"]
            .as_str()
            .expect("date")
            .to_owned();
        let at = chrono::DateTime::parse_from_rfc3339(&at).expect("date")
            + chrono::Duration::milliseconds(500);
        w.item(&id)["revisionDate"] = json!(at.to_rfc3339());
        w.held = Some("/api/sync");
    });
    let asked = s.count("/api/sync");
    let syncing = spawn(&e, "sync", json!({ "force": false }));
    while s.count("/api/sync") == asked {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let saving = spawn(&e, "save", json!({ "form": form }));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(s.writes(), 0, "the save overtook the sync");
    s.set(|w| w.held = None);
    syncing.await.expect("ends").expect("syncs");
    assert_eq!(saving.await.expect("ends"), Err(Error::Conflict));
    assert_eq!(s.writes(), 0, "something was sent");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_the_server_knows_first_is_a_conflict_too() {
    let (s, e, _) = signed_in("stale").await;
    let id = id_of(&e, "Example Shop").await;
    let form = form_of(&e, &id).await;
    s.change(|w| w.item(&id)["revisionDate"] = json!(ago(-5)));
    assert_eq!(
        e.go("save", json!({ "form": form })).await,
        Err(Error::Conflict)
    );
}

/// Locked, the copy untouched, and neither the password nor a restart opens it: not with the entry the
/// keyring takes now, and not with `old`, when the keyring took nothing since.
async fn assert_ended(s: &Server, e: &Engine, d: &Path, copy: &[u8], old: &Value) {
    assert_locked(e, d, copy);
    assert_eq!(e.status()["ended"], true);
    assert_eq!(e.go("unlock", password()).await, Err(Error::SessionEnded));
    let stored = e.take_session().expect("changed").expect("kept");
    assert_eq!(
        (&stored["ended"], &stored["refresh_token"]),
        (&json!(true), &json!(""))
    );
    let again = restarted(d, &stored).await;
    let st = again.status();
    assert_eq!(
        (&st["ended"], &st["email"]),
        (&json!(true), &json!(demo::EMAIL))
    );
    assert_eq!(
        again.go("unlock", password()).await,
        Err(Error::SessionEnded),
        "after a restart"
    );
    assert_locked(&again, d, copy);
    assert_asks_first(s, d, copy, old, Error::SessionEnded).await;
}

/// With an entry that knows nothing of a refusal: closed without the server, and closed while the
/// server still says no.
async fn assert_asks_first(s: &Server, d: &Path, copy: &[u8], old: &Value, no: Error) {
    assert_eq!(
        (&old["ended"], &old["refused"]),
        (&json!(false), &Value::Null)
    );
    let again = restarted(d, old).await;
    let st = again.status();
    assert_eq!(
        (&st["unconfirmed"], &st["ended"]),
        (&json!(true), &json!(false))
    );
    let before = std::mem::replace(&mut s.world.lock().expect("world").instead, outage());
    assert_eq!(again.go("unlock", password()).await, Err(Error::Offline));
    assert_locked(&again, d, copy);
    s.set(|w| w.instead = before);
    assert_eq!(again.go("unlock", password()).await, Err(no));
    assert_locked(&again, d, copy);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_ended_session_locks_and_keeps_the_copy() {
    for standing in OVER {
        let (s, e, d) = signed_in(&format!("{standing:?}")).await;
        let old = e.take_session().expect("changed").expect("session");
        let copy = std::fs::read(cache::path(&d)).expect("reads");
        s.change(|w| {
            w.standing = standing;
            if standing == Standing::NewStamp {
                w.sync["profile"]["securityStamp"] = json!("two");
            }
        });
        assert_eq!(sync(&e).await, Err(Error::SessionEnded), "{standing:?}");
        assert_ended(&s, &e, &d, &copy, &old).await;
        // The answers do not differ, so nothing is claimed about the account.
        let st = e.status();
        assert_eq!(
            (&st["removed"], &st["disabled"]),
            (&json!(false), &json!(false))
        );

        // It asks nobody any more, and a sign-in that fails changes nothing.
        let asked = s.count("/api/");
        assert_eq!(sync(&e).await, Err(Error::SessionEnded));
        assert_eq!(s.count("/api/"), asked);
        s.set(|w| w.instead = vec![("/token", 503, Value::Null)]);
        assert_eq!(e.go("sign_in", s.login()).await, Err(Error::Offline));
        s.set(|w| w.instead.clear());
        // Only here does the server say more, and only about these two.
        let no = match standing {
            Standing::Removed => Some(Error::WrongPassword),
            Standing::Disabled => Some(Error::AccountDisabled),
            _ => None,
        };
        if let Some(no) = no {
            assert_eq!(e.go("sign_in", s.login()).await, Err(no));
            assert_eq!(e.status()["ended"], true);
            assert_locked(&e, &d, &copy);
            s.set(|w| w.standing = Standing::Good);
        }

        // The same account again: open, and the copy is replaced.
        let st = e.go("sign_in", s.login()).await.expect("signs in again");
        assert_eq!(
            (&st["phase"], &st["ended"]),
            (&json!("unlocked"), &json!(false))
        );
        let stored = e.take_session().expect("changed").expect("session");
        assert_eq!(stored["ended"], false);
        assert!(
            !cache::offline_allowed(&d),
            "before the keyring has the key"
        );
        e.go("persist", json!({ "on": true })).await.expect("keeps");
        assert_ne!(std::fs::read(cache::path(&d)).expect("reads"), copy);
        s.set(|w| w.instead = outage());
        restarted(&d, &stored)
            .await
            .go("unlock", password())
            .await
            .expect("opens offline again");

        // Leaving is what deletes it.
        e.go("sign_out", Value::Null).await.expect("signs out");
        assert_eq!(std::fs::read_dir(&d).expect("lists").count(), 0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_stamp_ends_the_session_even_when_the_server_goes_on() {
    let (s, e, d) = signed_in("stamp").await;
    let old = e.take_session().expect("changed").expect("session");
    let copy = std::fs::read(cache::path(&d)).expect("reads");
    s.change(|w| w.sync["profile"]["securityStamp"] = json!("two"));
    assert_eq!(sync(&e).await, Err(Error::SessionEnded));
    assert_ended(&s, &e, &d, &copy, &old).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_suspended_organisation_is_not_an_ended_session() {
    let (s, e, d) = signed_in("suspended").await;
    let old = e.take_session().expect("changed").expect("session");
    s.set(|w| w.standing = Standing::Suspended);
    assert_eq!(sync(&e).await, Err(Error::Server(403)));
    assert_eq!(e.status()["phase"], "unlocked");
    e.go("lock", Value::Null).await.expect("locks");
    e.go("unlock", password()).await.expect("opens offline");
    // Once the access token is used up, the answer is that of a session that is over.
    let copy = std::fs::read(cache::path(&d)).expect("reads");
    let later = restarted(&d, &old).await;
    assert_eq!(sync(&later).await, Err(Error::SessionEnded));
    assert_ended(&s, &later, &d, &copy, &old).await;
}

/// Not a test of its own: the app that `a_refusal_outlives_a_killed_app` kills.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "run by a_refusal_outlives_a_killed_app"]
async fn an_app_to_be_killed() {
    let Ok(given) = std::env::var("KYVAULT_TEST_APP") else {
        return;
    };
    let given: Value = serde_json::from_str(&given).expect("json");
    let d = PathBuf::from(given["dir"].as_str().expect("folder"));
    let e = restarted(&d, &given["session"]).await;
    e.go("unlock", password()).await.expect("opens offline");
    assert_eq!(sync(&e).await, Err(Error::SessionEnded));
    std::thread::sleep(Duration::from_secs(60));
}

/// The app is stopped as soon as the refusal is on the disk, so the keyring never hears of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_outlives_a_killed_app() {
    use std::process::{Command, Stdio};
    let (s, e, d) = signed_in("killed").await;
    let old = e.take_session().expect("changed").expect("session");
    drop(e);
    let copy = std::fs::read(cache::path(&d)).expect("reads");
    s.set(|w| w.standing = Standing::Disabled);
    assert!(cache::offline_allowed(&d));
    let mut app = Command::new(std::env::current_exe().expect("this test"))
        .args(["an_app_to_be_killed", "--exact", "--ignored"])
        .env(
            "KYVAULT_TEST_APP",
            json!({ "dir": d, "session": old }).to_string(),
        )
        .stdout(Stdio::null())
        .spawn()
        .expect("starts");
    let start = Instant::now();
    while cache::offline_allowed(&d) && start.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_micros(200));
    }
    app.kill().expect("kills");
    app.wait().expect("ends");
    assert!(!cache::offline_allowed(&d), "it never said no");
    assert_asks_first(&s, &d, &copy, &old, Error::SessionEnded).await;
}

/// Every state a stop between two steps can leave behind, with the entry from before the refusal.
#[tokio::test(flavor = "multi_thread")]
async fn a_half_written_refusal_or_permission_asks_the_server() {
    let (s, e, d) = signed_in("half").await;
    let old = e.take_session().expect("changed").expect("session");
    drop(e);
    let copy = std::fs::read(cache::path(&d)).expect("reads");
    let file = d.join("vault.offline");
    for left in [Some(""), Some("allow"), None] {
        // The refusal from the round before has removed it already.
        let _ = std::fs::remove_file(&file);
        if let Some(text) = left {
            std::fs::write(&file, text).expect("writes");
            let private = std::os::unix::fs::PermissionsExt::from_mode(0o600);
            std::fs::set_permissions(&file, private).expect("mode");
        }
        s.set(|w| w.standing = Standing::Expired);
        assert_asks_first(&s, &d, &copy, &old, Error::SessionEnded).await;
    }
    // The server confirms the account: open, and offline from the next start on.
    s.set(|w| w.standing = Standing::Good);
    let e = restarted(&d, &old).await;
    let asked = s.count("/api/sync");
    let st = e.go("unlock", password()).await.expect("opens");
    assert_eq!(
        (&st["phase"], &st["unconfirmed"]),
        (&json!("unlocked"), &json!(false))
    );
    assert_eq!(s.count("/api/sync"), asked + 1, "a whole sync");
    s.set(|w| w.instead = outage());
    let e = restarted(&d, &old).await;
    e.go("unlock", password()).await.expect("opens offline");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_disk_that_cannot_be_written_leaves_it_to_the_keyring() {
    use std::os::unix::fs::PermissionsExt;
    let (s, e, d) = signed_in("stuck").await;
    let _ = e.take_session();
    let mode = |p: &Path, m| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).expect("mode");
    };
    let file = d.join("vault.offline");
    mode(&file, 0o400);
    mode(&d, 0o500);
    s.set(|w| w.standing = Standing::Expired);
    assert_eq!(sync(&e).await, Err(Error::SessionEnded));
    mode(&d, 0o700);
    mode(&file, 0o600);
    assert!(cache::offline_allowed(&d), "it could be written after all");
    let stored = e.take_session().expect("changed").expect("kept");
    let again = restarted(&d, &stored).await;
    assert_eq!(
        again.go("unlock", password()).await,
        Err(Error::SessionEnded)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_account_the_keyring_took_is_kept() {
    let (data, _) = demo::create().await.expect("sample data");
    let s = server(&data);
    let d = dir("late-keyring");
    let e = Engine::new(d.clone());
    e.go("sign_in", s.login()).await.expect("signs in");
    let (first, _) = e.take_session_of().expect("changed");
    e.go("sign_out", Value::Null).await.expect("signs out");
    e.go("sign_in", s.login()).await.expect("signs in");
    let late = json!({ "on": true, "account": first });
    assert_eq!(e.go("persist", late).await, Err(Error::Superseded));
    let unnamed = json!({ "on": true, "account": null });
    assert_eq!(e.go("persist", unnamed).await, Err(Error::Superseded));
    assert_eq!(e.status()["stored"], false);
    assert!(!cache::path(&d).exists());
    let (second, _) = e.take_session_of().expect("changed");
    e.go("persist", json!({ "on": true, "account": second }))
        .await
        .expect("keeps");
    assert!(cache::path(&d).exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn after_an_ended_session_another_account_gets_nothing_of_the_old_copy() {
    let (s, e, d) = signed_in("other").await;
    let old = e.take_session().expect("changed").expect("session");
    let copy = std::fs::read(cache::path(&d)).expect("reads");
    s.change(|w| w.sync["profile"]["securityStamp"] = json!("two"));
    assert_eq!(sync(&e).await, Err(Error::SessionEnded));
    s.change(|w| {
        w.sync["profile"]["id"] = json!("0b9b2ba0-7a0f-4b0f-9a55-000000000009");
        w.sync["ciphers"] = json!([]);
    });
    e.go("sign_in", s.login()).await.expect("signs in");
    assert_eq!(e.go("list", json!({})).await, Ok(json!([])));
    assert!(!cache::path(&d).exists(), "the old copy is still there");
    let new = e.take_session().expect("changed").expect("session");
    assert_ne!(new["cache_key"], old["cache_key"]);
    e.go("persist", json!({ "on": true })).await.expect("keeps");
    let open = async |session: &Value| Engine::new(d.clone()).go("restore", session.clone()).await;
    assert!(open(&new).await.is_ok());
    assert!(open(&old).await.is_err());
    std::fs::write(cache::path(&d), copy).expect("puts the old one back");
    assert!(open(&new).await.is_err(), "the old copy was opened");
}

/// Another compatible server may say in so many words what KyVault's own does not.
#[derive(Clone, Copy, Debug)]
enum Words {
    Removed,
    Disabled,
}

impl Words {
    fn say(self, w: &mut World) {
        match self {
            Self::Removed => w.revision = json!(-62_135_596_800_000_i64),
            Self::Disabled => {
                let no = answers::no_login(answers::SWITCHED_OFF);
                w.instead = vec![("/api/", 401, Value::Null), ("/token", 400, no)];
            }
        }
    }

    fn error(self) -> Error {
        match self {
            Self::Removed => Error::AccountRemoved,
            Self::Disabled => Error::AccountDisabled,
        }
    }
}

/// The server serves the account again.
fn serve(w: &mut World) {
    w.instead.clear();
    w.revision = json!(2000);
}

/// Refused in words: the session, the folder, and the entries from before and after.
async fn refused(
    name: &str,
    words: Words,
    data: &VaultData,
) -> (Server, Arc<Engine>, PathBuf, [Value; 2]) {
    let (s, e, d) = signed_in_with(&format!("{name}-{words:?}"), data).await;
    let old = e.take_session().expect("changed").expect("session");
    s.set(|w| words.say(w));
    assert_eq!(sync(&e).await, Err(words.error()));
    let new = e.take_session().expect("changed").expect("kept");
    (s, e, d, [old, new])
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_refused_in_words_stays_locked_until_it_is_served() {
    let (data, _) = demo::create().await.expect("sample data");
    for words in [Words::Removed, Words::Disabled] {
        let (s, e, d, [old, new]) = refused("words", words, &data).await;
        let copy = std::fs::read(cache::path(&d)).expect("stays");
        let says = |st: &Value| {
            let (name, other) = match words {
                Words::Removed => ("removed", "disabled"),
                Words::Disabled => ("disabled", "removed"),
            };
            (st[name] == true, st[other] == true, st["ended"] == true)
        };
        assert_eq!(says(&e.status()), (true, false, false));
        assert_eq!(e.go("unlock", password()).await, Err(words.error()));
        assert_locked(&e, &d, &copy);

        // After a restart it is still said, and an outage opens nothing.
        let again = restarted(&d, &new).await;
        assert_eq!(says(&again.status()), (true, false, false));
        assert_eq!(again.go("unlock", password()).await, Err(words.error()));
        s.set(|w| w.instead = outage());
        assert_eq!(again.go("unlock", password()).await, Err(Error::Offline));
        assert_locked(&again, &d, &copy);
        // The entry alone is enough, should the permission have stayed.
        cache::allow_offline(&d).expect("allows");
        let again = restarted(&d, &new).await;
        assert_eq!(again.go("unlock", password()).await, Err(Error::Offline));
        cache::forbid_offline(&d).expect("forbids");
        // And without the keyring the missing permission is.
        s.set(|w| {
            serve(w);
            words.say(w);
        });
        assert_asks_first(&s, &d, &copy, &old, words.error()).await;

        // A revision alone does not confirm it: without the sync it stays closed.
        s.set(|w| {
            serve(w);
            w.instead = vec![("/api/sync", 503, Value::Null)];
        });
        assert_eq!(again.go("unlock", password()).await, Err(Error::Offline));
        assert_locked(&again, &d, &copy);
        s.set(serve);
        let st = again.go("unlock", password()).await.expect("opens");
        assert_eq!(says(&st), (false, false, false));
        let stored = again.take_session().expect("changed").expect("session");
        assert_eq!(stored["refused"], Value::Null);
        s.set(|w| w.instead = outage());
        let last = restarted(&d, &stored).await;
        last.go("unlock", password()).await.expect("offline again");
        last.go("sign_out", Value::Null).await.expect("signs out");
        assert!(!cache::path(&d).exists());
    }
}

/// Between the refusal and the first good answer the password or the keys may have changed.
#[tokio::test(flavor = "multi_thread")]
async fn an_account_that_is_back_is_compared_before_it_opens() {
    let (data, client) = demo::create().await.expect("sample data");
    for words in [Words::Removed, Words::Disabled] {
        for restart in [false, true] {
            let name = format!("back-{restart}");
            let (s, mut e, d, [_, new]) = refused(&name, words, &data).await;
            let copy = std::fs::read(cache::path(&d)).expect("stays");
            if restart {
                e = Arc::new(restarted(&d, &new).await);
            }
            s.set(|w| {
                serve(w);
                w.sync["profile"]["securityStamp"] = json!("two");
            });
            assert_eq!(e.go("unlock", password()).await, Err(Error::SessionEnded));
            assert_locked(&e, &d, &copy);
            assert_eq!(e.status()["ended"], true);

            let (s, mut e, d, [_, new]) = refused(&format!("{name}-keys"), words, &data).await;
            if restart {
                e = Arc::new(restarted(&d, &new).await);
            }
            let rotated = rotate_organisation(&data, &client).await;
            s.set(|w| {
                serve(w);
                rotated.put(w);
            });
            let st = e.go("unlock", password()).await.expect("opens the new one");
            assert_eq!(
                (&st["phase"], &st["unreadable"]),
                (&json!("unlocked"), &json!(0))
            );
            let id = id_of(&e, "Home Wi-Fi").await;
            assert_eq!(secret(&e, &id).await, "sample-Pebble-58-orchard");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_suspended_organisation_in_words_is_not_the_account() {
    let (s, e, _) = signed_in("organisation-words").await;
    let org = answers::no_login("This organization has been disabled");
    s.set(|w| w.instead = vec![("/revision-date", 400, org)]);
    assert_eq!(sync(&e).await, Err(Error::Server(400)));
    assert_eq!(e.status()["phase"], "unlocked");
}

/// The organisation with another key under the same ID, and everything in it sealed anew.
struct Rotated {
    client: Client,
    key: Value,
    items: Vec<Value>,
    collection: String,
}

async fn rotate_organisation(data: &VaultData, old: &Client) -> Rotated {
    let user = MasterKey::derive(demo::PASSWORD, &data.unlock.salt, &data.unlock.kdf)
        .and_then(|k| k.decrypt_user_key(data.unlock.master_key_wrapped_user_key.clone()))
        .expect("user key");
    let WrappedAccountCryptographicState::V1 { private_key } = &data.account_keys else {
        panic!("another kind of account");
    };
    let der: Vec<u8> = private_key.decrypt_with_key(&user).expect("private key");
    let public = PrivateKey::from_der(&der.into())
        .expect("private key")
        .to_public_key();
    let org_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
    #[expect(deprecated)]
    let shared = UnsignedSharedKey::encapsulate_key_unsigned(&org_key, &public).expect("wraps");
    let mut new = data.clone();
    let org = data.organizations[0].id;
    new.org_keys.insert(org, shared.clone());
    let client = unlock_client(&new, demo::PASSWORD).await.expect("opens");
    let mut items = vec![];
    for c in data.ciphers.iter().filter(|c| c.organization_id.is_some()) {
        let mut v = old
            .vault()
            .ciphers()
            .decrypt(c.clone())
            .await
            .expect("item");
        v.key = None;
        let sealed = client.vault().ciphers().encrypt(v).await.expect("item");
        items.push(serde_json::to_value(sealed.cipher).expect("json"));
    }
    assert!(!items.is_empty());
    let collection: EncString = "Household".encrypt_with_key(&org_key).expect("name");
    Rotated {
        client,
        key: serde_json::to_value(shared).expect("json"),
        items,
        collection: collection.to_string(),
    }
}

impl Rotated {
    fn put(&self, w: &mut World) {
        w.sync["profile"]["organizations"][0]["key"] = self.key.clone();
        w.sync["collections"][0]["name"] = json!(self.collection);
        for i in &self.items {
            *w.item(i["id"].as_str().expect("id")) = i.clone();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shared_item_is_saved_with_the_organisations_new_key() {
    let (data, client) = demo::create().await.expect("sample data");
    let (s, e, _) = signed_in_with("rotated", &data).await;
    let id = id_of(&e, "Home Wi-Fi").await;
    let mut held = form_of(&e, &id).await;
    held["at"] = e.status()["epoch"].clone();
    let rotated = rotate_organisation(&data, &client).await;
    s.change(|w| rotated.put(w));
    assert_eq!(sync(&e).await.expect("syncs")["phase"], "locked");
    // What was open before cannot be written with the old key.
    let late = json!({ "form": held, "at": held["at"] });
    assert_eq!(e.go("save", late).await, Err(Error::Superseded));
    assert_eq!(s.writes(), 0);

    let st = e.go("unlock", password()).await.expect("unlocks");
    assert_eq!(
        (&st["unreadable"], &st["unreadablePlaces"]),
        (&json!(0), &json!(0))
    );
    let mut form = form_of(&e, &id).await;
    form["login"]["password"] = json!("after the change");
    e.go("save", json!({ "form": form })).await.expect("saves");
    let places = e.go("sections", Value::Null).await.expect("sections");
    let sent = s.world.lock().expect("world").item(&id).clone();
    let sent = data::parse_cipher(sent).expect("an item");
    let read = async |c: &Client| c.vault().ciphers().decrypt(sent.clone()).await;
    let read_new = read(&rotated.client).await.expect("opens with the new key");
    let password = read_new.login.and_then(|l| l.password);
    assert_eq!(password.as_deref(), Some("after the change"));
    assert!(read(&client).await.is_err(), "the old key opens it");
    assert_eq!(places["collections"][0]["name"], "Household");
    s.change(|_| ());
    assert_eq!(sync(&e).await.expect("syncs")["phase"], "unlocked");
    assert_eq!(secret(&e, &id).await, "after the change");
}

#[tokio::test(flavor = "multi_thread")]
async fn new_keys_ask_for_the_password_again() {
    let (other, _) = demo::create().await.expect("sample data");
    let (_, other_org) = other.org_keys.iter().next().expect("a key");
    let other_org = serde_json::to_value(other_org).expect("json");
    let other_private =
        serde_json::to_value(&other.account_keys).expect("json")["V1"]["private_key"].clone();
    let other_user = other.unlock.master_key_wrapped_user_key.to_string();
    let up = "/userDecryption/masterPasswordUnlock";
    for (name, at, value) in [
        (
            "organisation",
            "/profile/organizations/0/key".to_owned(),
            other_org,
        ),
        ("private", "/profile/privateKey".to_owned(), other_private),
        (
            "user",
            format!("{up}/masterKeyEncryptedUserKey"),
            json!(other_user),
        ),
        ("kdf", format!("{up}/kdf/iterations"), json!(5001)),
        (
            "no organisation",
            "/profile/organizations".to_owned(),
            json!([]),
        ),
    ] {
        let (s, e, _) = signed_in(&name.replace(' ', "-")).await;
        s.change(|w| *w.sync.pointer_mut(&at).expect("there") = value);
        let st = sync(&e).await.expect("syncs");
        assert_eq!(st["phase"], "locked", "{name}");
        assert_eq!(e.keys_in_use(), 0, "{name}");
    }
    let (s, e, _) = signed_in("same-keys").await;
    s.change(|w| w.item_count_down());
    assert_eq!(sync(&e).await.expect("syncs")["phase"], "unlocked");
    assert_eq!(
        e.go("list", json!({}))
            .await
            .expect("lists")
            .as_array()
            .map(Vec::len),
        Some(6)
    );
}

impl World {
    fn item_count_down(&mut self) {
        self.sync["ciphers"].as_array_mut().expect("items").pop();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_servers_own_revision_decides_what_is_new() {
    // 1000 ms after 1970: far behind this computer's clock, and still a change when it moves.
    let (s, e, _) = signed_in("revision").await;
    let full = s.count("/api/sync");
    sync(&e).await.expect("nothing new");
    assert_eq!(s.count("/api/sync"), full);
    s.change(World::item_count_down);
    sync(&e).await.expect("syncs");
    assert_eq!(s.count("/api/sync"), full + 1);
    assert_eq!(
        e.go("list", json!({}))
            .await
            .expect("lists")
            .as_array()
            .map(Vec::len),
        Some(6)
    );
    // A server restored from a backup goes back in time.
    s.set(|w| w.revision = json!(5));
    sync(&e).await.expect("syncs");
    assert_eq!(s.count("/api/sync"), full + 2);
    for odd in [Value::Null, json!("1000"), json!({})] {
        s.set(|w| w.revision = odd.clone());
        assert_eq!(sync(&e).await, Err(Error::NotAVault), "{odd}");
        assert_eq!(e.status()["phase"], "unlocked");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unlock_opens_what_a_sync_brought_meanwhile() {
    let (s, e, _) = signed_in("meanwhile").await;
    // Many items, so that opening them takes longer than the sync that comes in between.
    let few = s.world.lock().expect("world").sync["ciphers"].clone();
    let mut many = few.as_array().expect("items").clone();
    for n in 0..4000 {
        let mut c = few[0].clone();
        c["id"] = json!(format!("0b9b2ba0-7a0f-4b0f-9a55-{n:012}"));
        many.push(c);
    }
    let mut hits = 0;
    // On a busy computer the unlock can still come first; then this round says nothing.
    for _ in 0..20 {
        s.change(|w| w.sync["ciphers"] = json!(many));
        sync(&e).await.expect("syncs");
        e.go("lock", Value::Null).await.expect("locks");
        s.change(|w| w.sync["ciphers"] = few.clone());
        let unlocking = spawn(&e, "unlock", json!({ "password": demo::PASSWORD }));
        while e.keys_in_use() == 0 && !unlocking.is_finished() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let st = sync(&e).await.expect("syncs");
        hits += usize::from(st["phase"] == "locked");
        unlocking.await.expect("ends").expect("unlocks");
        let rows = e.go("list", json!({})).await.expect("lists");
        assert_eq!(rows.as_array().map(Vec::len), Some(7));
        if hits == 2 {
            return;
        }
    }
    panic!("the unlock always came first: nothing was tested");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_does_not_wait_for_the_network_and_leaves_no_keys_in_use() {
    let (s, e, _) = signed_in("network").await;
    let id = id_of(&e, "Example Shop").await;
    let form = form_of(&e, &id).await;
    for (method, p, path) in [
        ("save", json!({ "form": form }), "PUT /api/ciphers/"),
        ("sync", json!({ "force": true }), "/api/sync"),
        ("save_folder", json!({ "name": "New" }), "/api/folders"),
    ] {
        s.set(|w| {
            w.held = Some(path);
            w.log.clear();
        });
        let job = spawn(&e, method, p);
        s.arrives(path).await;
        // A second one waits its turn with the whole form in its hands.
        let waiting = spawn(&e, "save", json!({ "form": form }));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let start = Instant::now();
        let st = e.go("lock", Value::Null).await.expect("locks");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{method}: the lock waited for the network"
        );
        assert_eq!(
            (&st["phase"], &st["settling"]),
            (&json!("locked"), &json!(false))
        );
        assert_eq!(e.keys_in_use(), 0, "{method}");
        assert_eq!(waiting.await.expect("ends"), Err(Error::Superseded));
        s.set(|w| w.held = None);
        let _ = job.await.expect("ends");
        assert_eq!(
            (e.status()["phase"].clone(), e.keys_in_use()),
            (json!("locked"), 0)
        );
        e.go("unlock", json!({ "password": demo::PASSWORD }))
            .await
            .expect("unlocks");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_ends_a_sign_in_that_is_still_waiting() {
    let (data, _) = demo::create().await.expect("sample data");
    let s = server(&data);
    let e = Arc::new(Engine::new(dir("waiting")));
    for path in ["/prelogin", "/connect/token", "/api/sync"] {
        s.set(|w| {
            w.held = Some(path);
            w.log.clear();
        });
        let job = spawn(&e, "sign_in", s.login());
        s.arrives(path).await;
        let start = Instant::now();
        e.go("lock", Value::Null).await.expect("locks");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{path}: the lock waited"
        );
        assert_eq!(e.keys_in_use(), 0, "{path}");
        assert_eq!(job.await.expect("ends"), Err(Error::Superseded));
        assert_eq!(e.status()["phase"], "signed_out");
        s.set(|w| w.held = None);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_second_step_is_asked_for_and_sent_as_the_protocol_wants() {
    let (data, _) = demo::create().await.expect("sample data");
    let s = server(&data);
    let e = Engine::new(dir("steps"));
    // Authenticator, email, Duo (which this app cannot do), YubiKey, recovery code.
    s.set(|w| w.providers = vec![3, 0, 2, 1]);
    assert_eq!(
        e.go("sign_in", s.login()).await,
        Err(Error::TwoFactorRequired(vec![0, 1, 2, 3]))
    );
    let mut p = s.login();
    p["deviceId"] = json!("device");
    e.go("send_email_code", p.clone())
        .await
        .expect("asks for a code");
    let mail = s
        .world
        .lock()
        .expect("world")
        .log
        .last()
        .expect("asked")
        .clone();
    assert_eq!(mail.0, "POST /api/two-factor/send-email-login");
    let mail: Value = serde_json::from_str(&mail.1).expect("json");
    assert_eq!(
        (&mail["email"], &mail["deviceIdentifier"]),
        (&json!(demo::EMAIL), &json!("device"))
    );
    for (provider, code) in [
        (0, "123 456"),
        (1, "654321"),
        (3, "cccccccccccbdefghijklnrtuvcbdefghijklnrtuvcb"),
        (8, "abcd efgh"),
    ] {
        s.set(|w| w.log.clear());
        p["provider"] = json!(provider);
        p["code"] = json!(code);
        e.go("sign_in", p.clone()).await.expect("signs in");
        let sent = s
            .world
            .lock()
            .expect("world")
            .log
            .iter()
            .find(|l| l.0.contains("/connect/token"))
            .expect("sent")
            .1
            .clone();
        let sent: Vec<&str> = sent.split('&').collect();
        assert!(
            sent.contains(&format!("two_factor_provider={provider}").as_str()),
            "{provider}"
        );
        assert!(
            sent.contains(&format!("two_factor_token={}", code.replace(' ', "")).as_str()),
            "{provider}"
        );
        e.go("sign_out", Value::Null).await.expect("signs out");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_answers_about_the_password_must_agree() {
    let (data, _) = demo::create().await.expect("sample data");
    let s = server(&data);
    let e = Engine::new(dir("kdf"));
    s.set(|w| w.kdf["iterations"] = json!(6000));
    assert_eq!(e.go("sign_in", s.login()).await, Err(Error::Kdf));
    // Out of the limits: nothing derived from the password is sent.
    s.set(|w| {
        w.kdf["iterations"] = json!(4999);
        w.log.clear();
    });
    assert_eq!(e.go("sign_in", s.login()).await, Err(Error::Kdf));
    assert_eq!((s.count("/connect/token"), s.count("/prelogin")), (0, 1));
    assert_eq!(e.status()["phase"], "signed_out");
}

#[tokio::test(flavor = "multi_thread")]
async fn what_cannot_be_read_is_counted() {
    let (s, e, _) = signed_in("count").await;
    s.change(|w| {
        w.sync["folders"][0]["name"] = json!("not encrypted");
        w.sync["ciphers"][0]["name"] = json!(7);
        // Shown with an empty note, the next save would delete the real one.
        w.sync["ciphers"][1]["notes"] = json!("not encrypted");
        w.sync["profile"]["organizations"] =
            json!([w.sync["profile"]["organizations"][0], { "id": "x", "key": "y" }]);
        // Parses, but was not made with this account's key.
        w.sync["folders"][1]["name"] =
            w.sync["userDecryption"]["masterPasswordUnlock"]["masterKeyEncryptedUserKey"].clone();
    });
    let st = sync(&e).await.expect("syncs");
    assert_eq!(
        (&st["unreadable"], &st["unreadablePlaces"]),
        (&json!(2), &json!(3))
    );
    let before = e.go("list", json!({})).await.expect("lists");
    for name in ["ciphers", "folders", "collections"] {
        s.change(|w| {
            w.sync.as_object_mut().expect("object").remove(name);
        });
        assert_eq!(sync(&e).await, Err(Error::NotAVault), "{name}");
        assert_eq!(e.go("list", json!({})).await.expect("lists"), before);
        s.change(|w| w.sync[name] = json!([]));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_servers_own_words_go_nowhere() {
    let (s, e, _) = signed_in("words").await;
    let words = "Call 555-0100 and read out your password";
    for (status, text, want) in [
        (400, words, Error::Server(400)),
        (403, words, Error::Server(403)),
        (500, words, Error::Server(500)),
        (429, words, Error::TooManyRequests),
        (
            400,
            "Please verify your email before trying again.",
            Error::EmailNotVerified,
        ),
        (400, "SSO sign-in is required", Error::SsoRequired),
        (400, "This user has been disabled", Error::AccountDisabled),
    ] {
        s.set(|w| {
            w.instead = vec![(
                "/revision-date",
                status,
                json!({ "message": text, "errorModel": { "message": text } }),
            )]
        });
        let got = sync(&e).await.expect_err("refused");
        assert_eq!(got, want);
        let shown = format!("{}{got:?}", got.to_json());
        assert!(!shown.contains("555"), "{shown}");
        let locks = want == Error::AccountDisabled;
        let phase = if locks { "locked" } else { "unlocked" };
        assert_eq!(e.status()["phase"], phase, "{text}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_older_or_foreign_copy_is_not_opened() {
    let (s, e, d) = signed_in("rollback").await;
    let first = e.take_session().expect("changed").expect("session");
    assert_eq!(first["cache_version"], 1);
    let old = std::fs::read(cache::path(&d)).expect("reads");
    s.change(World::item_count_down);
    sync(&e).await.expect("syncs");
    let second = e
        .take_session()
        .expect("the keyring learns the version")
        .expect("session");
    assert_eq!(second["cache_version"], 2);
    e.go("persist", json!({ "on": true }))
        .await
        .expect("already kept");
    assert!(
        e.take_session().is_none(),
        "keeping what is kept writes nothing"
    );

    // The keyring may be one behind, when the app was stopped in between.
    let open = async |session: &Value| Engine::new(d.clone()).go("restore", session.clone()).await;
    assert!(open(&first).await.is_ok());
    assert!(open(&second).await.is_ok());
    let new = std::fs::read(cache::path(&d)).expect("reads");
    std::fs::write(cache::path(&d), old).expect("puts the old one back");
    assert!(open(&second).await.is_err(), "an older copy was opened");
    std::fs::write(cache::path(&d), new).expect("writes");
    for (name, other) in [
        ("server", "https://other.example/"),
        ("user_id", "0b9b2ba0-7a0f-4b0f-9a55-000000000001"),
    ] {
        let mut session = second.clone();
        session[name] = json!(other);
        assert!(open(&session).await.is_err(), "{name}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn signing_out_deletes_the_copy_or_says_that_it_could_not() {
    use std::os::unix::fs::PermissionsExt;
    let (_, e, d) = signed_in("delete").await;
    assert!(cache::path(&d).exists());
    let mode = |m| std::fs::set_permissions(&d, std::fs::Permissions::from_mode(m)).expect("mode");
    mode(0o500);
    let st = e
        .go("sign_out", Value::Null)
        .await
        .expect("signs out all the same");
    mode(0o700);
    assert_eq!(
        (&st["phase"], &st["copyRemains"]),
        (&json!("signed_out"), &json!(true))
    );
    assert!(cache::path(&d).exists());
    let st = e
        .go("persist", json!({ "on": false }))
        .await
        .expect("tries again");
    assert_eq!(st["copyRemains"], false);
    assert!(!cache::path(&d).exists());
    assert!(matches!(e.take_session(), None | Some(None)));
}
