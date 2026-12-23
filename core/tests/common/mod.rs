//! What the app adds to a command: the moment it was given in, the account whose session the keyring took,
//! and which version of an item its page shows. A test that is about these uses `Engine::call` or sets them itself.

use kyvault_core::{engine::Engine, error::Result};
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
