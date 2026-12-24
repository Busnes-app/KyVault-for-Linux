//! The engine without a server, on the demo vault: locking, reprompt, editing, searching.

use std::path::PathBuf;

mod common;

use common::Go;
use kyvault_core::{cache, demo, engine::Engine, error::Error};
use serde_json::{Value, json};

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("kyvault-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

async fn demo_engine(name: &str) -> Engine {
    let e = Engine::open(&dir(name)).expect("opens");
    e.go("start_demo", Value::Null).await.expect("demo starts");
    e
}

async fn id_of(e: &Engine, name: &str) -> String {
    let rows = e.go("list", json!({ "query": name })).await.expect("lists");
    rows[0]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("{name} exists"))
        .to_owned()
}

#[tokio::test]
async fn demo_is_marked_and_leaves_nothing_behind() {
    let e = demo_engine("demo").await;
    let st = e.status();
    assert_eq!(
        (&st["phase"], &st["demo"], &st["stored"]),
        (&json!("unlocked"), &json!(true), &json!(false))
    );
    e.go("save_folder", json!({ "name": "Extra" }))
        .await
        .expect("saves");
    assert!(
        e.take_session().is_none(),
        "a demo has no session for the keyring"
    );
    assert!(!cache::path(&dir("demo")).exists());
    e.go("sign_out", Value::Null).await.expect("leaves");
    assert_eq!(e.status()["phase"], "signed_out");
}

#[tokio::test]
async fn sections_and_search() {
    let e = demo_engine("lists").await;
    let len = async |p: Value| {
        e.go("list", p)
            .await
            .expect("lists")
            .as_array()
            .map_or(0, Vec::len)
    };
    assert_eq!(len(json!({})).await, 7);
    assert_eq!(len(json!({ "section": "favorites" })).await, 2);
    assert_eq!(len(json!({ "section": "type", "id": "login" })).await, 4);
    assert_eq!(len(json!({ "query": "shop.example" })).await, 1);
    assert_eq!(len(json!({ "query": "nothing like this" })).await, 0);
    let s = e.go("sections", Value::Null).await.expect("sections");
    assert_eq!(
        len(json!({ "section": "folder", "id": s["folders"][0]["id"] })).await,
        2
    );
    assert_eq!(
        len(json!({ "section": "collection", "id": s["collections"][0]["id"] })).await,
        1
    );
    assert_eq!(s["collections"][0]["organization"], "Sample Family");
}

#[tokio::test]
async fn a_protected_item_is_not_found_by_what_it_hides() {
    let e = demo_engine("hidden").await;
    let found = async |q: &str| {
        let rows = e.go("list", json!({ "query": q })).await.expect("lists");
        rows.as_array().map_or(0, Vec::len)
    };
    let id = id_of(&e, "Project board").await;
    for hidden in ["board.example", "https board"] {
        assert_eq!(found(hidden).await, 0, "{hidden}");
    }
    assert_eq!(
        (found("project robin").await, found("shop.ex").await),
        (1, 1)
    );
    // Opening its page shows no more than the row, and finds no more.
    e.go("item", json!({ "id": id })).await.expect("item");
    assert_eq!(found("board.example").await, 0);
    let password = json!({ "id": id, "password": demo::PASSWORD });
    let verify = async || e.go("verify", password.clone()).await.expect("checks");
    verify().await;
    assert_eq!(found("board.example").await, 1);
    e.go("close_item", Value::Null).await.expect("closes");
    assert_eq!(found("board.example").await, 0);
    verify().await;
    e.go("lock", Value::Null).await.expect("locks");
    e.go("unlock", password.clone()).await.expect("unlocks");
    assert_eq!(found("board.example").await, 0);
}

#[tokio::test]
async fn detail_never_contains_secrets() {
    let e = demo_engine("detail").await;
    for (name, secrets) in [
        (
            "Example Shop",
            vec!["sample-Meadow-77-copper", "sample answer"],
        ),
        (
            "Example Mail",
            vec!["sample-Harbour-41-lantern", "JBSWY3DPEHPK3PXP"],
        ),
        ("Sample card", vec!["4111111111111111", "\"123\""]),
        ("Robin Sample", vec!["X0000000"]),
    ] {
        let id = id_of(&e, name).await;
        let d = e
            .go("item", json!({ "id": id }))
            .await
            .expect("detail")
            .to_string();
        for (n, s) in secrets.into_iter().enumerate() {
            assert!(!d.contains(s), "{name} leaks its secret number {n}");
        }
    }
    let id = id_of(&e, "Example Shop").await;
    let get = async |f: &str| e.go("secret", json!({ "id": id, "field": f })).await;
    assert_eq!(
        get("password").await.expect("password")["value"],
        "sample-Meadow-77-copper"
    );
    assert_eq!(
        get("field:1").await.expect("field")["value"],
        "sample answer"
    );
    assert_eq!(get("code").await, Err(Error::NotFound));
}

#[tokio::test]
async fn reprompt_items_need_the_master_password() {
    let e = demo_engine("reprompt").await;
    let id = id_of(&e, "Project board").await;
    let p = json!({ "id": id, "field": "password" });
    for cmd in ["secret", "edit_form", "totp"] {
        assert_eq!(e.go(cmd, p.clone()).await, Err(Error::Reprompt), "{cmd}");
    }
    // Nor does the page show more than the list does.
    let shown = e.go("item", json!({ "id": id })).await.expect("detail");
    let known = [
        "id",
        "type",
        "name",
        "subtitle",
        "favorite",
        "organizationId",
        "folderId",
        "collectionIds",
        "trashed",
        "archived",
        "hasTotp",
        "hasPassword",
        "reprompt",
        "editable",
        "viewPassword",
        "base",
        "needsReprompt",
    ];
    for (name, _) in shown.as_object().expect("object") {
        assert!(
            known.contains(&name.as_str()),
            "{name} is shown before the password"
        );
    }
    let save = json!({ "form": { "id": id, "name": "Renamed" } });
    assert_eq!(e.go("save", save).await, Err(Error::Reprompt));
    assert_eq!(
        e.go("verify", json!({ "id": id, "password": "no" })).await,
        Err(Error::WrongPassword)
    );
    e.go("verify", json!({ "id": id, "password": demo::PASSWORD }))
        .await
        .expect("verifies");
    assert!(e.go("secret", p.clone()).await.is_ok());
    let shown = e.go("item", json!({ "id": id })).await.expect("detail");
    assert_eq!(shown["uris"], json!(["https://board.example.org"]));
    e.go("close_item", Value::Null).await.expect("closes");
    assert_eq!(e.go("secret", p).await, Err(Error::Reprompt));
}

#[tokio::test]
async fn lock_drops_everything_until_the_password_is_entered() {
    let e = demo_engine("lock").await;
    let id = id_of(&e, "Example Mail").await;
    e.go("lock", Value::Null).await.expect("locks");
    assert_eq!(e.status()["phase"], "locked");
    for cmd in ["list", "sections", "item", "secret", "edit_form", "totp"] {
        assert_eq!(
            e.go(cmd, json!({ "id": id, "field": "password" })).await,
            Err(Error::Locked),
            "{cmd}"
        );
    }
    assert_eq!(
        e.go("unlock", json!({ "password": "x" })).await,
        Err(Error::WrongPassword)
    );
    assert_eq!(e.status()["phase"], "locked");
    e.go("unlock", json!({ "password": demo::PASSWORD }))
        .await
        .expect("unlocks");
    assert!(e.go("item", json!({ "id": id })).await.is_ok());
}

#[tokio::test]
async fn a_lock_during_unlock_wins() {
    let e = std::sync::Arc::new(demo_engine("race").await);
    e.go("lock", Value::Null).await.expect("locks");
    let unlocking = std::thread::spawn({
        let e = e.clone();
        move || {
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            runtime.block_on(e.go("unlock", json!({ "password": demo::PASSWORD })))
        }
    });
    // Deriving the key takes far longer than one round, so a lock always falls into it.
    while !unlocking.is_finished() {
        e.go("lock", Value::Null).await.expect("locks");
    }
    assert_eq!(unlocking.join().expect("ends"), Err(Error::Superseded));
    assert_eq!(e.status()["phase"], "locked");
}

/// The key takes its time, and the page can close meanwhile. Then the password was given for nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_given_for_a_closed_page_grants_nothing() {
    let e = std::sync::Arc::new(demo_engine("page").await);
    let id = id_of(&e, "Project board").await;
    let secret = json!({ "id": id, "field": "password" });
    let verify = json!({ "id": id, "password": demo::PASSWORD });
    let mut closed_in_time = 0;
    for _ in 0..500 {
        let checking = tokio::spawn({
            let (e, verify) = (e.clone(), verify.clone());
            async move { e.go("verify", verify).await }
        });
        while e.keys_in_use() == 0 && !checking.is_finished() {
            std::hint::spin_loop();
        }
        e.go("close_item", Value::Null).await.expect("closes");
        // Whoever was first: after the page closed, nothing of it is left open.
        let got = checking.await.expect("ends");
        assert_eq!(e.go("secret", secret.clone()).await, Err(Error::Reprompt));
        match got {
            Ok(_) => {}
            Err(no) => {
                assert_eq!(no, Error::Superseded);
                closed_in_time += 1;
            }
        }
        if closed_in_time == 5 {
            break;
        }
    }
    assert_eq!(closed_in_time, 5, "the page never closed during a check");

    // Given before the page closed, but run after it, because it had to wait for a worker.
    for close in [1, 2] {
        let mut waited = verify.clone();
        waited["page"] = e.status()["page"].clone();
        for _ in 0..close {
            e.go("close_item", Value::Null).await.expect("closes");
        }
        assert_eq!(e.go("verify", waited).await, Err(Error::Superseded));
        assert_eq!(e.go("secret", secret.clone()).await, Err(Error::Reprompt));
    }
    // Without its page it is refused as well, and a page that is open works.
    let at = e.status()["epoch"].clone();
    let bare = json!({ "id": id, "password": demo::PASSWORD, "at": at });
    assert_eq!(e.call("verify", bare).await, Err(Error::Superseded));
    let page = e.go("close_item", Value::Null).await.expect("closes");
    assert_eq!(page["page"], e.status()["page"]);
    e.go("verify", verify).await.expect("verifies");
    assert!(e.go("secret", secret).await.is_ok());
    // A sign-out does not start the pages over.
    e.go("sign_out", Value::Null).await.expect("leaves");
    assert_eq!(e.status()["page"], page["page"]);
}

#[tokio::test]
async fn a_command_given_before_a_lock_does_not_run_after_it() {
    let e = demo_engine("late").await;
    let given = |mut p: Value, at: &Value| {
        p["at"] = at.clone();
        p
    };
    let open = e.status()["epoch"].clone();
    // Not saying when is as good as too late.
    for (method, p) in [
        ("list", json!({})),
        ("sections", json!({})),
        ("save_folder", json!({ "name": "Whenever" })),
        ("verify", json!({ "password": demo::PASSWORD })),
        ("sync", json!({})),
        ("start_demo", json!({ "at": "0" })),
        ("unlock", json!({ "password": demo::PASSWORD, "at": -1 })),
    ] {
        assert_eq!(e.call(method, p).await, Err(Error::Superseded), "{method}");
    }
    e.go("save_folder", given(json!({ "name": "In time" }), &open))
        .await
        .expect("saves");
    e.go("lock", Value::Null).await.expect("locks");
    let locked = e.status()["epoch"].clone();
    e.go("lock", Value::Null).await.expect("locks"); // the screen lock, while the unlock still waits for a worker
    let password = json!({ "password": demo::PASSWORD });
    assert_eq!(
        e.go("unlock", given(password.clone(), &locked)).await,
        Err(Error::Superseded)
    );
    assert_eq!(e.status()["phase"], "locked");
    e.go("unlock", given(password, &e.status()["epoch"]))
        .await
        .expect("unlocks");

    // The same after a change of account: nothing of the first may be written into the second.
    let first = e.status()["epoch"].clone();
    e.go("sign_out", Value::Null).await.expect("leaves");
    let sign_in =
        json!({ "server": "https://127.0.0.1:9", "email": "a@example.org", "password": "x" });
    assert_eq!(
        e.go("sign_in", given(sign_in, &first)).await,
        Err(Error::Superseded)
    );
    assert_eq!(
        e.go("start_demo", given(json!({}), &first)).await,
        Err(Error::Superseded)
    );
    e.go("start_demo", json!({}))
        .await
        .expect("the next account");
    let id = id_of(&e, "Example Shop").await;
    for (method, p) in [
        (
            "save",
            json!({ "form": { "type": "login", "name": "First" } }),
        ),
        ("save_folder", json!({ "name": "First" })),
        ("trash", json!({ "id": id })),
        ("set_favorite", json!({ "id": id, "on": true })),
        ("delete_folder", json!({ "id": id })),
        ("sync", json!({ "force": true })),
        ("verify", json!({ "id": id, "password": demo::PASSWORD })),
    ] {
        assert_eq!(
            e.go(method, given(p, &first)).await,
            Err(Error::Superseded),
            "{method}"
        );
    }
}

#[tokio::test]
async fn items_round_trip_and_keep_history() {
    let e = demo_engine("edit").await;
    let id = id_of(&e, "Example Shop").await;
    let mut form = e.go("edit_form", json!({ "id": id })).await.expect("form");
    form["login"]["password"] = json!("new-password");
    form["name"] = json!("Renamed shop");
    e.go("save", json!({ "form": form })).await.expect("saves");
    let d = e.go("item", json!({ "id": id })).await.expect("detail");
    assert_eq!(
        (&d["name"], &d["historyCount"]),
        (&json!("Renamed shop"), &json!(1))
    );
    let old = e
        .go("secret", json!({ "id": id, "field": "history:0" }))
        .await
        .expect("history");
    assert_eq!(old["value"], "sample-Meadow-77-copper");

    e.go("trash", json!({ "id": id })).await.expect("trashes");
    assert_eq!(
        e.go("edit_form", json!({ "id": id })).await,
        Err(Error::ReadOnly)
    );
    e.go("restore_item", json!({ "id": id }))
        .await
        .expect("restores");
    e.go("delete", json!({ "id": id })).await.expect("deletes");
    assert_eq!(
        e.go("item", json!({ "id": id })).await,
        Err(Error::NotFound)
    );

    let bad =
        json!({ "form": { "type": "login", "name": "x", "login": { "totp": "not a key!" } } });
    assert_eq!(e.go("save", bad).await, Err(Error::Invalid("totp")));
    assert_eq!(
        e.go("save", json!({ "form": { "type": "note", "name": " " } }))
            .await,
        Err(Error::Invalid("name"))
    );
}

#[tokio::test]
async fn deleting_a_folder_keeps_its_items() {
    let e = demo_engine("folder").await;
    let s = e.go("sections", Value::Null).await.expect("sections");
    let id = s["folders"][0]["id"].clone();
    e.go("delete_folder", json!({ "id": id }))
        .await
        .expect("deletes");
    let rows = e.go("list", json!({})).await.expect("lists");
    assert_eq!(rows.as_array().map(Vec::len), Some(7));
}

#[tokio::test]
async fn totp_and_generator() {
    let e = demo_engine("totp").await;
    let id = id_of(&e, "Example Mail").await;
    let t = e.go("totp", json!({ "id": id })).await.expect("code");
    assert_eq!(t["code"].as_str().map(str::len), Some(6));
    assert!((1..=30).contains(&t["remaining"].as_i64().unwrap_or(0)));
    let g = e
        .go("generate", json!({ "length": 32, "special": false }))
        .await
        .expect("generates");
    let g = g["value"].as_str().unwrap_or_default().to_owned();
    assert!(g.len() == 32 && g.chars().all(|c| c.is_ascii_alphanumeric()));
    let w = e
        .go("generate", json!({ "kind": "passphrase", "words": 5 }))
        .await
        .expect("generates");
    assert_eq!(w["value"].as_str().map(|w| w.split('-').count()), Some(5));
    let none =
        json!({ "lowercase": false, "uppercase": false, "numbers": false, "special": false });
    assert!(e.go("generate", none).await.is_err());
}

/// The rule itself is tested in network.rs; here, that no command gets around it.
#[cfg(feature = "krotri")]
#[tokio::test]
async fn no_command_reaches_a_krotri_address() {
    let e = Engine::open(&dir("krotri")).expect("opens");
    let p = json!({ "server": "Vault.Krotri.app.", "email": "a@example.org", "password": "x" });
    for method in ["check_server", "sign_in", "send_email_code"] {
        assert_eq!(
            e.go(method, p.clone()).await,
            Err(Error::KrotriAddress),
            "{method}"
        );
    }
    let stored = json!({ "server": "https://krotri.app", "email": "a@example.org", "device_id": "d", "refresh_token": "r", "cache_key": "k" });
    assert_eq!(e.go("restore", stored).await, Err(Error::KrotriAddress));
}
