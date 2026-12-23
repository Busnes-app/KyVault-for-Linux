//! What the app adds to a command: the moment it was given in, and which version of an item its page
//! shows. A test that is about these two uses `Engine::call` or sets them itself.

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
