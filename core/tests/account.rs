//! What may cross from one account, or one unlocked spell, to the next: nothing. A server on loopback
//! holds its answer back until the test has locked or signed out.
#![cfg(feature = "loopback-test")]

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::PathBuf,
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};

mod common;

use common::Go;
use kyvault_core::{
    cache::{self, Store},
    demo,
    engine::Engine,
    error::Error,
};
use serde_json::{Value, json};

/// Refreshes tokens at once. For any other call it reports "METHOD path", then waits for the status to send.
struct Server {
    url: String,
    calls: mpsc::Receiver<String>,
    answer: mpsc::Sender<u16>,
}

fn server() -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    let ((seen, calls), (answer, answers)) = (mpsc::channel(), mpsc::channel());
    std::thread::spawn(move || {
        let mut dead = false;
        for mut c in listener.incoming().flatten() {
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
            let _ = r.read_exact(&mut vec![0; length]);
            let status = if first.contains("/identity/connect/token") {
                if dead { 401 } else { 200 }
            } else {
                let _ = seen.send(
                    first
                        .rsplit_once(' ')
                        .map_or(String::new(), |f| f.0.to_owned()),
                );
                answers.recv().unwrap_or(500)
            };
            dead |= status == 401;
            let body = json!({ "access_token": "a", "refresh_token": "r2", "expires_in": 3600, "token_type": "Bearer" }).to_string();
            let _ = write!(
                c,
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    Server { url, calls, answer }
}

/// An unlocked account that is not a demo, with one read-only collection.
async fn account(s: &Server, name: &str) -> (Arc<Engine>, PathBuf) {
    let dir = std::env::temp_dir().join(format!("kyvault-account-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (mut data, _) = demo::create().await.expect("sample data");
    data.collections[0].read_only = true;
    let key = cache::new_key();
    let label = cache::Label {
        key_id: "one",
        server: &s.url,
        user_id: &data.user_id,
        version: 1,
    };
    let store = Store::open(&dir).expect("opens");
    store.save(&key, label, &data).expect("saves");
    store.allow_offline().expect("allows");
    drop(store);
    let e = Arc::new(Engine::open(&dir).expect("opens"));
    let session = json!({ "server": s.url, "email": demo::EMAIL, "device_id": "d", "refresh_token": "r", "cache_key": key, "key_id": "one",
        "user_id": data.user_id, "cache_version": 1 });
    e.go("restore", session).await.expect("restores");
    e.go("unlock", json!({ "password": demo::PASSWORD }))
        .await
        .expect("unlocks");
    (e, dir)
}

async fn rows(e: &Engine, p: Value) -> Vec<Value> {
    e.go("list", p)
        .await
        .expect("lists")
        .as_array()
        .cloned()
        .unwrap_or_default()
}

/// Starts moving "Example Shop" to the trash and returns when the server has the request.
async fn trash_held(e: &Arc<Engine>, s: &Server) -> tokio::task::JoinHandle<Result<Value, Error>> {
    let id = rows(e, json!({ "query": "Example Shop" })).await[0]["id"].clone();
    let e = Arc::clone(e);
    let job = tokio::spawn(async move { e.go("trash", json!({ "id": id })).await });
    let call = s
        .calls
        .recv_timeout(Duration::from_secs(20))
        .expect("the request arrives");
    assert!(call.starts_with("PUT /api/ciphers/"), "{call}");
    job
}

#[tokio::test(flavor = "multi_thread")]
async fn a_late_answer_stays_out_of_the_next_account() {
    let s = server();
    let (e, dir) = account(&s, "late").await;
    let job = trash_held(&e, &s).await;
    let start = Instant::now();
    assert_eq!(
        e.go("sign_out", Value::Null).await.expect("signs out")["phase"],
        "signed_out"
    );
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "signing out waited for the network"
    );
    e.go("start_demo", Value::Null)
        .await
        .expect("the next account");
    s.answer.send(200).expect("answers");
    assert_eq!(job.await.expect("ends"), Err(Error::Superseded));
    // Locking and unlocking reads everything the new account holds.
    e.go("lock", Value::Null).await.expect("locks");
    e.go("unlock", json!({ "password": demo::PASSWORD }))
        .await
        .expect("unlocks");
    assert_eq!(
        rows(&e, json!({ "section": "trash" })).await,
        Vec::<Value>::new()
    );
    assert_eq!(rows(&e, json!({})).await.len(), 7);
    assert!(
        !cache::path(&dir).exists(),
        "the old account's copy came back"
    );
    assert!(
        !matches!(e.take_session(), Some(Some(_))),
        "the old session is offered to the keyring"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_late_refusal_does_not_sign_out_the_next_account() {
    let s = server();
    let (e, _) = account(&s, "refused").await;
    let job = trash_held(&e, &s).await;
    e.go("sign_out", Value::Null).await.expect("signs out");
    e.go("start_demo", Value::Null)
        .await
        .expect("the next account");
    s.answer.send(401).expect("answers");
    assert_eq!(job.await.expect("ends"), Err(Error::Superseded));
    assert_eq!(e.status()["phase"], "unlocked");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_after_a_lock_is_kept_but_opens_nothing() {
    let s = server();
    let (e, _) = account(&s, "lock").await;
    let job = trash_held(&e, &s).await;
    e.go("lock", Value::Null).await.expect("locks");
    s.answer.send(200).expect("answers");
    job.await.expect("ends").expect("the change is kept");
    assert_eq!(e.status()["phase"], "locked");
    assert_eq!(e.go("list", Value::Null).await, Err(Error::Locked));
    e.go("unlock", json!({ "password": demo::PASSWORD }))
        .await
        .expect("unlocks");
    assert_eq!(rows(&e, json!({ "section": "trash" })).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_save_that_must_fail_sends_nothing() {
    let s = server();
    let (e, _) = account(&s, "refuse").await;
    let places = e.go("sections", Value::Null).await.expect("sections");
    let (c, org) = (
        &places["collections"][0]["id"],
        &places["organizations"][0]["id"],
    );
    let new = |org: &Value, collection: &Value, folder: &str| {
        json!({ "form": { "type": "login", "name": "New", "organizationId": org,
        "collectionIds": if collection.is_null() { json!([]) } else { json!([collection]) }, "folderId": folder, "login": {} } })
    };
    let nowhere = json!("0b9b2ba0-7a0f-4b0f-9a55-000000000000");
    assert_eq!(e.go("save", new(org, c, "")).await, Err(Error::ReadOnly));
    assert_eq!(
        e.go("save", new(org, &nowhere, "")).await,
        Err(Error::Invalid("collection"))
    );
    assert_eq!(
        e.go(
            "save",
            new(&json!(""), &Value::Null, nowhere.as_str().expect("text"))
        )
        .await,
        Err(Error::NotFound)
    );
    // Moving a shared item out of a read-only collection would fail halfway.
    let id = rows(&e, json!({ "query": "Home Wi-Fi" })).await[0]["id"].clone();
    let mut form = e.go("edit_form", json!({ "id": id })).await.expect("form");
    form["collectionIds"] = json!([nowhere]);
    assert!(e.go("save", json!({ "form": form })).await.is_err());
    assert!(s.calls.try_recv().is_err(), "something was sent");
}
