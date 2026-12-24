//! What the app adds to a command: the moment it was given in, the page it belongs to, the account whose session the keyring took,
//! and which version of an item its page shows. A test that is about these uses `Engine::call` or sets them itself.

use std::path::{Path, PathBuf};

use kyvault_core::{
    engine::Engine,
    error::{Error, Result},
};
use serde_json::{Value, json};

pub trait Go {
    fn go(&self, method: &str, p: Value) -> impl Future<Output = Result<Value>> + Send;
}

impl Go for Engine {
    async fn go(&self, method: &str, p: Value) -> Result<Value> {
        let mut p = if p.is_null() { json!({}) } else { p };
        if p.get("at").is_none() {
            p["at"] = self.status()["epoch"].clone();
        }
        if method == "verify" && p.get("page").is_none() {
            p["page"] = self.status()["page"].clone();
        }
        if method == "persist" && p.get("account").is_none() {
            p["account"] = self.status()["account"].clone();
        }
        let about_item = ["trash", "restore_item", "delete", "set_favorite"].contains(&method);
        if about_item && p.get("base").is_none() {
            let shown = json!({ "id": p["id"], "at": p["at"] });
            if let Ok(item) = self.call("item", shown).await {
                p["base"] = item["base"].clone();
            }
        }
        self.call(method, p).await
    }
}

/// The data folder as it is now, for an app that starts with it while the first one goes on. In one
/// folder two of them cannot be: `lock.rs` and `two_apps_and_a_refusal` are about that.
#[allow(dead_code)]
pub fn copied(d: &Path) -> PathBuf {
    let to = d.with_extension(uuid::Uuid::new_v4().simple().to_string());
    std::fs::create_dir(&to).expect("folder");
    for f in std::fs::read_dir(d).expect("lists").flatten() {
        if f.file_name() != "vault.lock" {
            std::fs::copy(f.path(), to.join(f.file_name())).expect("copies");
        }
    }
    to
}

/// An app in a folder that an earlier one had. A process that another test starts has a copy of every open
/// file for the moment before it is itself, so the lock may live that much longer.
#[allow(dead_code)]
pub fn again(d: &Path) -> Engine {
    for _ in 0..500 {
        match Engine::open(d) {
            Err(Error::InUse) => std::thread::sleep(std::time::Duration::from_millis(10)),
            e => return e.expect("opens"),
        }
    }
    panic!("still in use");
}

/// How KyVault's server refuses somebody. `server.rs` compares these with a real one, and the stand-in
/// in `sync.rs` answers with them.
#[allow(dead_code)]
pub mod answers {
    use serde_json::{Value, json};

    pub const WRONG_LOGIN: &str = "Username or password is incorrect. Try again";
    pub const SWITCHED_OFF: &str = "This user has been disabled";

    fn page(code: u16, reason: &str, description: &str) -> Value {
        json!({ "error": { "code": code, "reason": reason, "description": description } })
    }

    /// 401 to everything under `/api` once the session is over, whatever ended it.
    pub fn unauthorized() -> Value {
        page(
            401,
            "Unauthorized",
            "The request requires user authentication.",
        )
    }

    /// 403 under `/api` for an organisation that is suspended.
    pub fn forbidden() -> Value {
        page(
            403,
            "Forbidden",
            "The server refused to authorize the request.",
        )
    }

    /// 400 to the refresh token of a session that is over. Never a reason.
    pub fn ended() -> Value {
        json!({ "error": "invalid_grant" })
    }

    /// 400 to a sign-in with a password.
    pub fn no_login(text: &str) -> Value {
        json!({
            "message": text, "validationErrors": { "": [text] },
            "errorModel": { "message": text, "object": "error" }, "error": "", "error_description": "",
            "exceptionMessage": null, "exceptionStackTrace": null, "innerExceptionMessage": null, "object": "error",
        })
    }
}
