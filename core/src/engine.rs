//! The account state machine: signed out, locked, unlocked. Every command takes and returns JSON.
//!
//! Slow work (key derivation, network) never holds the state lock, so locking is immediate. Each
//! lock or sign-out bumps `epoch`; work started before it cannot put decrypted data back. A command
//! may wait for a worker first, so the host sends the epoch it was given in, as `at`.

#![allow(deprecated)] // FoldersClient encrypt/decrypt: the replacements need the SDK state database.

use std::{
    collections::HashSet,
    path::PathBuf,
    sync::{Mutex, MutexGuard},
};

use bitwarden_collections::collection::CollectionView;
use bitwarden_core::{Client, key_management::MasterPasswordAuthenticationData};
use bitwarden_crypto::MasterKey;
use bitwarden_generators::{
    GeneratorClientsExt, PassphraseGeneratorRequest, PasswordGeneratorRequest,
};
use bitwarden_vault::{Cipher, CipherView, EncryptionContext, FolderView, VaultClientExt};
use chrono::Utc;
use reqwest::Method;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    cache,
    data::{self, VaultData},
    demo,
    error::{Error, Result},
    item,
    keys::unlock_client,
    net::{self, Http, Session, TwoFactor},
};

struct Open {
    client: Client,
    views: Vec<CipherView>,
    folders: Vec<FolderView>,
    collections: Vec<CollectionView>,
    /// Items whose decryption failed; shown as a count.
    failed: usize,
    /// Items the user re-entered the master password for. Cleared when the page closes.
    granted: HashSet<String>,
}

#[derive(Default)]
struct State {
    /// Moves with every lock and sign-out: an answer from before must not open anything.
    epoch: u64,
    /// Moves with every sign-out: an answer from before belongs to another account and is dropped.
    account: u64,
    demo: bool,
    data: Option<VaultData>,
    open: Option<Open>,
    /// Copy of the session's non-secret parts for the UI, plus the cache key.
    server: String,
    cache_key: Option<String>,
    /// Set by the host only after the keyring accepted the session.
    persist: bool,
}

impl State {
    /// The epoch to work in. Refuses a command that was given before the last lock or sign-out but
    /// had to wait for a worker: an unlock must not follow the lock, nor a save the next account.
    fn in_time(&self, p: &Value) -> Result<u64> {
        match p.get("at").and_then(Value::as_u64) {
            Some(at) if at != self.epoch => Err(Error::Superseded),
            _ => Ok(self.epoch),
        }
    }
}

/// When a command started. Its result counts only while this still holds.
#[derive(Clone, Copy)]
struct At {
    epoch: u64,
    account: u64,
}

pub struct Engine {
    dir: PathBuf,
    state: Mutex<State>,
    /// The session and the account number it was made for; any other number means it is dead.
    session: tokio::sync::Mutex<Option<(u64, Session)>>,
    /// Held while the offline copy is written or removed, so a late write cannot bring it back.
    disk: Mutex<()>,
    /// Last session handed to the host for the keyring.
    exported: Mutex<Option<Session>>,
    /// Kept in memory when the server is unreachable at start.
    http: Result<Http>,
}

async fn decrypt(client: Client, data: &VaultData) -> Open {
    let ciphers = client.vault().ciphers();
    let mut views = Vec::with_capacity(data.ciphers.len());
    let mut failed = 0;
    for c in &data.ciphers {
        match ciphers.decrypt(c.clone()).await {
            Ok(v) => views.push(v),
            Err(_) => failed += 1,
        }
    }
    let folders = data
        .folders
        .iter()
        .filter_map(|f| client.vault().folders().decrypt(f.clone()).ok())
        .collect();
    let collections = client
        .vault()
        .collections()
        .decrypt_list_with_failures(data.collections.clone())
        .successes;
    Open {
        client,
        views,
        folders,
        collections,
        failed,
        granted: HashSet::new(),
    }
}

fn s<'a>(p: &'a Value, name: &str) -> &'a str {
    p.get(name).and_then(Value::as_str).unwrap_or_default()
}

impl Engine {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            state: Mutex::default(),
            session: tokio::sync::Mutex::new(None),
            disk: Mutex::new(()),
            exported: Mutex::new(None),
            http: Http::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // A panic while holding the lock leaves plain data behind, never a half-made key.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn http(&self) -> Result<&Http> {
        self.http.as_ref().map_err(Clone::clone)
    }

    /// Runs one command. The larger state machines are boxed: together with the SDK's they would
    /// not fit a 2 MB thread stack.
    pub async fn call(&self, method: &str, p: Value) -> Result<Value> {
        match method {
            "status" => Ok(self.status()),
            "restore" => Box::pin(self.restore(p)).await,
            "persist" => self.persist(p.get("on").and_then(Value::as_bool).unwrap_or(false)),
            "start_demo" => Box::pin(self.start_demo(&p)).await,
            "sign_in" => Box::pin(self.sign_in(&p)).await,
            "check_server" => {
                Ok(json!({ "server": net::parse_server(s(&p, "server"))?.to_string() }))
            }
            "send_email_code" => Box::pin(self.send_email_code(&p)).await,
            "unlock" => Box::pin(self.unlock(&p)).await,
            "lock" => Ok(self.lock()),
            "sign_out" => Ok(self.sign_out()),
            "sync" => Box::pin(self.sync(&p)).await,
            "list" => self.list(&p),
            "sections" => self.sections(),
            "item" => self.with_item(&p, |o, v| {
                Ok(item::detail(v, o.granted.contains(s(&p, "id"))))
            }),
            "secret" => self.with_granted(&p, |v| {
                Ok(json!({ "value": item::secret(v, s(&p, "field"))? }))
            }),
            "edit_form" => self.with_granted(&p, |v| {
                if v.edit && v.view_password && v.deleted_date.is_none() {
                    Ok(item::form(v))
                } else {
                    Err(Error::ReadOnly)
                }
            }),
            "totp" => self.with_granted(&p, totp),
            "verify" => self.verify(&p).await,
            "close_item" => {
                if let Some(o) = self.state().open.as_mut() {
                    o.granted.clear();
                }
                Ok(Value::Null)
            }
            "save" => Box::pin(self.save(&p)).await,
            "set_favorite" => Box::pin(self.set_favorite(&p)).await,
            "trash" => Box::pin(self.remove(&p, "trash")).await,
            "restore_item" => Box::pin(self.remove(&p, "restore")).await,
            "delete" => Box::pin(self.remove(&p, "delete")).await,
            "save_folder" => Box::pin(self.save_folder(&p)).await,
            "delete_folder" => Box::pin(self.delete_folder(&p)).await,
            "generate" => generate(&p),
            _ => Err(Error::Internal("unknown command")),
        }
    }

    pub fn status(&self) -> Value {
        let st = self.state();
        let phase = match (&st.data, &st.open) {
            (None, _) => "signed_out",
            (Some(_), None) => "locked",
            _ => "unlocked",
        };
        json!({
            "phase": phase,
            "demo": st.demo,
            "email": st.data.as_ref().map(|d| d.email.clone()),
            "name": st.data.as_ref().and_then(|d| d.name.clone()),
            "server": st.server,
            "syncedAt": st.data.as_ref().map(|d| d.synced_at),
            "unreadable": st.data.as_ref().map_or(0, |d| d.unreadable) + st.open.as_ref().map_or(0, |o| o.failed),
            "stored": st.persist,
            "epoch": st.epoch,
        })
    }

    /// The session to put in the keyring, when it changed since the last call.
    /// `Some(None)` means: delete the stored one. Never waits: while a request holds the session
    /// this reports "no change", and the call made after that request picks the change up.
    pub fn take_session(&self) -> Option<Option<Value>> {
        let account = self.state().account;
        let now = self
            .session
            .try_lock()
            .ok()?
            .clone()
            .filter(|(a, _)| *a == account)
            .map(|(_, s)| s);
        let mut last = self
            .exported
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let same = match (&now, &*last) {
            (Some(a), Some(b)) => {
                a.refresh_token == b.refresh_token
                    && a.cache_key == b.cache_key
                    && a.two_factor_remember == b.two_factor_remember
            }
            (None, None) => true,
            _ => false,
        };
        if same {
            return None;
        }
        *last = now.clone();
        Some(now.and_then(|n| serde_json::to_value(n).ok()))
    }

    /// Continues a stored session. Without a readable cache the user signs in again.
    async fn restore(&self, p: Value) -> Result<Value> {
        let session: Session = serde_json::from_value(p.clone())?;
        net::parse_server(&session.server)?;
        let data = cache::load(&self.dir, &session.cache_key)?;
        let account = {
            let mut st = self.state();
            st.in_time(&p)?;
            if st.data.is_some() {
                return Err(Error::Superseded);
            }
            st.server = session.server.clone();
            st.cache_key = Some(session.cache_key.clone());
            st.data = Some(data);
            st.persist = true;
            st.account
        };
        *self
            .exported
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(session.clone());
        *self.session.lock().await = Some((account, session));
        Ok(self.status())
    }

    fn persist(&self, on: bool) -> Result<Value> {
        self.state().persist = on;
        if on {
            self.write_cache()?
        } else {
            self.remove_cache()
        }
        Ok(self.status())
    }

    fn disk(&self) -> MutexGuard<'_, ()> {
        self.disk
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn remove_cache(&self) {
        let _disk = self.disk();
        cache::remove(&self.dir);
    }

    fn write_cache(&self) -> Result<()> {
        let _disk = self.disk();
        let (key, data) = {
            let st = self.state();
            match (&st.cache_key, &st.data) {
                (Some(k), Some(d)) if st.persist && !st.demo => (k.clone(), d.clone()),
                _ => return Ok(()),
            }
        };
        cache::save(&self.dir, &key, &data)
    }

    async fn start_demo(&self, p: &Value) -> Result<Value> {
        let epoch = self.state().in_time(p)?;
        let (data, client) = demo::create().await?;
        let open = decrypt(client, &data).await;
        let mut st = self.state();
        if st.epoch != epoch || (st.data.is_some() && !st.demo) {
            return Err(Error::Superseded);
        }
        st.demo = true;
        st.data = Some(data);
        st.open = Some(open);
        drop(st);
        Ok(self.status())
    }

    async fn sign_in(&self, p: &Value) -> Result<Value> {
        let epoch = {
            let st = self.state();
            if st.data.is_some() {
                return Err(Error::Superseded);
            }
            st.in_time(p)?
        };
        let server = net::parse_server(s(p, "server"))?.to_string();
        let email = s(p, "email").trim().to_lowercase();
        let password = s(p, "password");
        if email.is_empty() || password.is_empty() {
            return Err(Error::Invalid("credentials"));
        }
        let http = self.http()?;
        let device = Some(s(p, "deviceId"))
            .filter(|d| !d.is_empty())
            .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned);
        let kdf = http.prelogin(&server, &email).await?;
        let hash = MasterPasswordAuthenticationData::derive(password, &kdf, &email)
            .map_err(|_| Error::NotAVault)?
            .master_password_authentication_hash
            .to_string();
        let code = s(p, "code").trim();
        let two_factor = (!code.is_empty()).then(|| TwoFactor {
            provider: p.get("provider").and_then(Value::as_i64).unwrap_or(0),
            token: code.replace(' ', ""),
            remember: false,
        });
        let mut session = http
            .password_login(&server, &email, &hash, &device, two_factor.as_ref())
            .await?;
        let raw = http
            .api(&mut session, Method::GET, "sync?excludeDomains=true", None)
            .await?;
        let data = data::parse_sync(raw)?;
        let client = unlock_client(&data, password).await?;
        let open = decrypt(client, &data).await;
        {
            let mut slot = self.session.lock().await;
            let mut st = self.state();
            if st.epoch != epoch || st.data.is_some() {
                return Err(Error::Superseded);
            }
            st.demo = false;
            st.server = server;
            st.cache_key = Some(session.cache_key.clone());
            st.data = Some(data);
            st.open = Some(open);
            st.persist = false;
            *slot = Some((st.account, session));
        }
        Ok(self.status())
    }

    async fn send_email_code(&self, p: &Value) -> Result<Value> {
        let server = net::parse_server(s(p, "server"))?.to_string();
        let email = s(p, "email").trim().to_lowercase();
        let http = self.http()?;
        let kdf = http.prelogin(&server, &email).await?;
        let hash = MasterPasswordAuthenticationData::derive(s(p, "password"), &kdf, &email)
            .map_err(|_| Error::NotAVault)?
            .master_password_authentication_hash
            .to_string();
        http.send_email_code(&server, &email, &hash, s(p, "deviceId"))
            .await?;
        Ok(Value::Null)
    }

    async fn unlock(&self, p: &Value) -> Result<Value> {
        let (epoch, data) = {
            let st = self.state();
            (st.in_time(p)?, st.data.clone().ok_or(Error::NotFound)?)
        };
        let client = unlock_client(&data, s(p, "password")).await?;
        let open = decrypt(client, &data).await;
        let mut st = self.state();
        if st.epoch != epoch {
            return Err(Error::Superseded);
        }
        st.open = Some(open);
        drop(st);
        Ok(self.status())
    }

    /// Drops every key and decrypted item. Never waits for the network.
    pub fn lock(&self) -> Value {
        {
            let mut st = self.state();
            st.epoch += 1;
            st.open = None;
        }
        self.status()
    }

    /// Forgets the account at once. Never waits for the network: a request still running finds the
    /// account number changed and drops its answer and the session it used.
    fn sign_out(&self) -> Value {
        self.end_account(None);
        self.status()
    }

    /// With a number, ends that account only.
    fn end_account(&self, only: Option<u64>) {
        {
            let mut st = self.state();
            if only.is_some_and(|a| a != st.account) {
                return;
            }
            *st = State {
                epoch: st.epoch + 1,
                account: st.account + 1,
                ..State::default()
            };
        }
        self.remove_cache();
        if let Ok(mut slot) = self.session.try_lock() {
            let account = self.state().account;
            slot.take_if(|(a, _)| *a != account);
        }
    }

    /// Runs an authenticated call for the account the command started in, never for a later one.
    /// A refused session signs out and removes the local copy.
    async fn api(
        &self,
        account: u64,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value> {
        let result = {
            let mut slot = self.session.lock().await;
            if self.state().account != account {
                return Err(Error::Superseded);
            }
            let (_, session) = slot
                .as_mut()
                .filter(|(a, _)| *a == account)
                .ok_or(Error::SessionEnded)?;
            let result = Box::pin(self.http()?.api(session, method, path, body)).await;
            if self.state().account != account {
                *slot = None;
                return Err(Error::Superseded);
            }
            result
        };
        if result == Err(Error::SessionEnded) {
            self.end_account(Some(account));
        }
        result
    }

    async fn sync(&self, p: &Value) -> Result<Value> {
        let force = p.get("force").and_then(Value::as_bool).unwrap_or(false);
        let (account, demo, synced_at) = {
            let st = self.state();
            st.in_time(p)?;
            (
                st.account,
                st.demo,
                st.data.as_ref().ok_or(Error::NotFound)?.synced_at,
            )
        };
        if demo {
            return Ok(self.status());
        }
        if !force {
            let rev = self
                .api(account, Method::GET, "accounts/revision-date", None)
                .await?;
            if rev
                .as_i64()
                .is_some_and(|r| r <= synced_at.timestamp_millis())
            {
                return Ok(self.status());
            }
        }
        // Items saved while this request runs must not be overwritten by its older answer.
        let before = self.state().data.as_ref().map(|d| d.synced_at);
        let raw = self
            .api(account, Method::GET, "sync?excludeDomains=true", None)
            .await?;
        let data = data::parse_sync(raw)?;
        let (epoch, client) = {
            let mut st = self.state();
            let old = st
                .data
                .as_ref()
                .filter(|_| st.account == account)
                .ok_or(Error::Superseded)?;
            if old.user_id != data.user_id || Some(old.synced_at) != before {
                return Err(Error::Superseded);
            }
            // A changed password or key set means the open keys no longer match the account.
            let same_keys = old.unlock == data.unlock
                && old.org_keys.len() == data.org_keys.len()
                && data.org_keys.keys().all(|k| old.org_keys.contains_key(k));
            let client = st.open.as_ref().map(|o| o.client.clone());
            if client.is_some() && !same_keys {
                st.epoch += 1;
                st.open = None;
                st.data = Some(data);
                drop(st);
                self.write_cache()?;
                return Ok(self.status());
            }
            (st.epoch, client)
        };
        let open = match client {
            Some(c) => Some(decrypt(c, &data).await),
            None => None,
        };
        {
            let mut st = self.state();
            if st.account != account || st.data.as_ref().map(|d| d.synced_at) != before {
                return Err(Error::Superseded);
            }
            st.data = Some(data);
            if st.epoch == epoch
                && let (Some(mut new), Some(old)) = (open, st.open.take())
            {
                new.granted = old.granted;
                st.open = Some(new);
            }
        }
        self.write_cache()?;
        Ok(self.status())
    }

    fn list(&self, p: &Value) -> Result<Value> {
        let st = self.state();
        let o = st.open.as_ref().ok_or(Error::Locked)?;
        let query = s(p, "query").trim().to_lowercase();
        let (section, id) = (s(p, "section"), s(p, "id"));
        let mut rows: Vec<(String, Value)> = o
            .views
            .iter()
            .filter(|v| {
                let live = v.deleted_date.is_none() && v.archived_date.is_none();
                match section {
                    "trash" => v.deleted_date.is_some(),
                    "archive" => v.archived_date.is_some() && v.deleted_date.is_none(),
                    "favorites" => live && v.favorite,
                    "folder" if id.is_empty() => live && v.folder_id.is_none(),
                    "folder" => live && v.folder_id.is_some_and(|f| f.to_string() == id),
                    "collection" => live && v.collection_ids.iter().any(|c| c.to_string() == id),
                    "type" => live && item::summary(v)["type"] == id,
                    _ => live,
                }
            })
            .filter(|v| {
                query.is_empty() || {
                    let t = item::search_text(v);
                    query.split_whitespace().all(|w| t.contains(w))
                }
            })
            .map(|v| (v.name.to_lowercase(), item::summary(v)))
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(Value::Array(rows.into_iter().map(|r| r.1).collect()))
    }

    fn sections(&self) -> Result<Value> {
        let st = self.state();
        let o = st.open.as_ref().ok_or(Error::Locked)?;
        let d = st.data.as_ref().ok_or(Error::Locked)?;
        let mut folders: Vec<_> = o
            .folders
            .iter()
            .map(|f| {
                (
                    f.name.to_lowercase(),
                    json!({ "id": f.id.map(|i| i.to_string()), "name": f.name }),
                )
            })
            .collect();
        folders.sort_by(|a, b| a.0.cmp(&b.0));
        let mut collections: Vec<_> = o
            .collections
            .iter()
            .map(|c| {
                let org = d.organizations.iter().find(|g| g.id == c.organization_id).map(|g| g.name.clone());
                (c.name.to_lowercase(), json!({ "id": c.id.map(|i| i.to_string()), "name": c.name, "readOnly": c.read_only,
                    "organizationId": c.organization_id.to_string(), "organization": org }))
            })
            .collect();
        collections.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(json!({
            "folders": folders.into_iter().map(|f| f.1).collect::<Vec<_>>(),
            "collections": collections.into_iter().map(|c| c.1).collect::<Vec<_>>(),
            "organizations": d.organizations.iter().map(|g| json!({ "id": g.id.to_string(), "name": g.name })).collect::<Vec<_>>(),
            "archived": o.views.iter().filter(|v| v.archived_date.is_some() && v.deleted_date.is_none()).count(),
            "trashed": o.views.iter().filter(|v| v.deleted_date.is_some()).count(),
        }))
    }

    fn with_item<T>(
        &self,
        p: &Value,
        f: impl FnOnce(&Open, &CipherView) -> Result<T>,
    ) -> Result<T> {
        let st = self.state();
        let o = st.open.as_ref().ok_or(Error::Locked)?;
        let id = s(p, "id");
        let v = o
            .views
            .iter()
            .find(|v| v.id.is_some_and(|i| i.to_string() == id))
            .ok_or(Error::NotFound)?;
        f(o, v)
    }

    /// Like `with_item`, but refuses items that ask for the master password until it was given.
    fn with_granted<T>(&self, p: &Value, f: impl FnOnce(&CipherView) -> Result<T>) -> Result<T> {
        self.with_item(p, |o, v| {
            if v.reprompt == bitwarden_vault::CipherRepromptType::Password
                && !o.granted.contains(s(p, "id"))
            {
                return Err(Error::Reprompt);
            }
            f(v)
        })
    }

    async fn verify(&self, p: &Value) -> Result<Value> {
        let (epoch, unlock) = {
            let st = self.state();
            (
                st.in_time(p)?,
                st.data.as_ref().ok_or(Error::Locked)?.unlock.clone(),
            )
        };
        MasterKey::derive(s(p, "password"), &unlock.salt, &unlock.kdf)
            .and_then(|k| k.decrypt_user_key(unlock.master_key_wrapped_user_key))
            .map_err(|_| Error::WrongPassword)?;
        let mut st = self.state();
        if st.epoch != epoch {
            return Err(Error::Superseded);
        }
        st.open
            .as_mut()
            .ok_or(Error::Locked)?
            .granted
            .insert(s(p, "id").to_owned());
        Ok(Value::Null)
    }

    /// The client holds the keys: drop it before waiting for the network, or they outlive a lock.
    fn client(&self, p: &Value) -> Result<(At, bool, Client)> {
        let st = self.state();
        let at = At {
            epoch: st.in_time(p)?,
            account: st.account,
        };
        Ok((
            at,
            st.demo,
            st.open.as_ref().ok_or(Error::Locked)?.client.clone(),
        ))
    }

    /// The same account as when the command started, with its keys if the vault stayed open since.
    fn still(&self, at: At) -> Result<Option<Client>> {
        let st = self.state();
        if st.account != at.account || st.data.is_none() {
            return Err(Error::Superseded);
        }
        Ok(st
            .open
            .as_ref()
            .filter(|_| st.epoch == at.epoch)
            .map(|o| o.client.clone()))
    }

    /// Puts one written item into the open vault and the cache.
    async fn store(&self, at: At, cipher: Cipher) -> Result<String> {
        let view = match self.still(at)? {
            Some(c) => Some(
                c.vault()
                    .ciphers()
                    .decrypt(cipher.clone())
                    .await
                    .map_err(|_| Error::Internal("item decryption"))?,
            ),
            None => None,
        };
        let id = cipher.id.ok_or(Error::NotAVault)?;
        {
            let mut st = self.state();
            if st.account != at.account {
                return Err(Error::Superseded);
            }
            let d = st.data.as_mut().ok_or(Error::Superseded)?;
            d.ciphers.retain(|c| c.id != Some(id));
            d.ciphers.push(cipher);
            d.synced_at = d.synced_at.max(Utc::now());
            if st.epoch == at.epoch
                && let (Some(o), Some(view)) = (st.open.as_mut(), view)
            {
                o.views.retain(|v| v.id != Some(id));
                o.views.push(view);
            }
        }
        self.write_cache()?;
        Ok(id.to_string())
    }

    fn body(ctx: EncryptionContext) -> Result<Value> {
        Ok(serde_json::to_value(
            bitwarden_api_api::models::CipherRequestModel::from(ctx),
        )?)
    }

    /// Refuses a folder or collection the server would turn down, before anything is sent. A changed
    /// shared item takes two requests, so a late refusal would leave it half saved.
    fn check_places(
        &self,
        view: &CipherView,
        new_folder: bool,
        old: &HashSet<String>,
        new: &[String],
    ) -> Result<()> {
        let st = self.state();
        let o = st.open.as_ref().ok_or(Error::Locked)?;
        if new_folder
            && view.folder_id.is_some()
            && !o.folders.iter().any(|f| f.id == view.folder_id)
        {
            return Err(Error::NotFound);
        }
        let Some(org) = view.organization_id else {
            return Ok(());
        };
        let new: HashSet<String> = new.iter().cloned().collect();
        for id in old.symmetric_difference(&new) {
            let known = o
                .collections
                .iter()
                .find(|c| c.organization_id == org && c.id.is_some_and(|i| i.to_string() == *id));
            if known.ok_or(Error::Invalid("collection"))?.read_only {
                return Err(Error::ReadOnly);
            }
        }
        Ok(())
    }

    async fn save(&self, p: &Value) -> Result<Value> {
        let (at, demo, client) = self.client(p)?;
        let account = at.account;
        let form = p.get("form").ok_or(Error::Invalid("form"))?;
        let id = s(form, "id");
        let mut view = if id.is_empty() {
            item::blank(s(form, "type"), Utc::now())?
        } else {
            self.with_granted(&json!({ "id": id }), |v| {
                if v.edit && v.view_password && v.deleted_date.is_none() {
                    Ok(v.clone())
                } else {
                    Err(Error::ReadOnly)
                }
            })?
        };
        let old_folder = view.folder_id;
        item::apply(&mut view, form, Utc::now())?;
        let collections: Vec<String> = form
            .get("collectionIds")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let org = s(form, "organizationId");
        if id.is_empty() && !org.is_empty() {
            view.organization_id = Some(org.parse().map_err(|_| Error::Invalid("organization"))?);
            view.folder_id = None;
        }
        let shared = view.organization_id.is_some();
        if shared && collections.is_empty() {
            return Err(Error::Invalid("collection"));
        }
        let old_collections: HashSet<String> = view
            .collection_ids
            .iter()
            .map(ToString::to_string)
            .collect();
        self.check_places(
            &view,
            view.folder_id != old_folder,
            &old_collections,
            &collections,
        )?;
        if shared {
            view.collection_ids = collections.iter().filter_map(|c| c.parse().ok()).collect();
        }
        let moved = shared && old_collections != collections.iter().cloned().collect();

        if demo {
            if view.id.is_none() {
                view.id = Some(
                    Uuid::new_v4()
                        .to_string()
                        .parse()
                        .map_err(|_| Error::Internal("id"))?,
                );
            }
            view.revision_date = Utc::now();
            let c = client
                .vault()
                .ciphers()
                .encrypt(view)
                .await
                .map_err(|_| Error::Internal("encryption"))?
                .cipher;
            return Ok(json!({ "id": self.store(at, c).await? }));
        }

        let ctx = client
            .vault()
            .ciphers()
            .encrypt(view)
            .await
            .map_err(|_| Error::Internal("encryption"))?;
        drop(client);
        let body = Self::body(ctx)?;
        let mut saved = if !id.is_empty() {
            self.api(account, Method::PUT, &format!("ciphers/{id}"), Some(&body))
                .await?
        } else if shared {
            let body = json!({ "cipher": body, "collectionIds": collections });
            self.api(account, Method::POST, "ciphers/create", Some(&body))
                .await?
        } else {
            self.api(account, Method::POST, "ciphers", Some(&body))
                .await?
        };
        if moved && !id.is_empty() {
            let r = self
                .api(
                    account,
                    Method::PUT,
                    &format!("ciphers/{id}/collections_v2"),
                    Some(&json!({ "collectionIds": collections })),
                )
                .await?;
            if let Some(c) = r.get("cipher").filter(|c| c.is_object()) {
                saved = c.clone();
            }
        }
        Ok(json!({ "id": self.store(at, data::parse_cipher(saved)?).await? }))
    }

    /// Favourite and folder are personal, so read-only shared items can change them too.
    async fn set_favorite(&self, p: &Value) -> Result<Value> {
        let (at, demo, _) = self.client(p)?;
        let account = at.account;
        let id = s(p, "id").to_owned();
        let on = p.get("on").and_then(Value::as_bool).unwrap_or(false);
        let mut cipher = self.cipher(&id)?;
        if !demo {
            let body =
                json!({ "folderId": cipher.folder_id.map(|f| f.to_string()), "favorite": on });
            let saved = self
                .api(
                    account,
                    Method::PUT,
                    &format!("ciphers/{id}/partial"),
                    Some(&body),
                )
                .await?;
            cipher = data::parse_cipher(saved)?;
        }
        cipher.favorite = on;
        Ok(json!({ "id": self.store(at, cipher).await? }))
    }

    fn cipher(&self, id: &str) -> Result<Cipher> {
        let st = self.state();
        let d = st.data.as_ref().ok_or(Error::Locked)?;
        d.ciphers
            .iter()
            .find(|c| c.id.is_some_and(|i| i.to_string() == id))
            .cloned()
            .ok_or(Error::NotFound)
    }

    async fn remove(&self, p: &Value, action: &str) -> Result<Value> {
        let (at, demo, _) = self.client(p)?;
        let account = at.account;
        let id = s(p, "id").to_owned();
        let mut cipher = self.cipher(&id)?;
        if !cipher.edit {
            return Err(Error::ReadOnly);
        }
        if !demo {
            let path = format!("ciphers/{id}");
            match action {
                "trash" => {
                    self.api(account, Method::PUT, &format!("{path}/delete"), None)
                        .await?
                }
                "restore" => {
                    self.api(account, Method::PUT, &format!("{path}/restore"), None)
                        .await?
                }
                _ => self.api(account, Method::DELETE, &path, None).await?,
            };
        }
        if action == "delete" {
            {
                let mut st = self.state();
                if st.account != account {
                    return Err(Error::Superseded);
                }
                let gone =
                    |i: Option<bitwarden_vault::CipherId>| i.is_some_and(|i| i.to_string() == id);
                if let Some(d) = st.data.as_mut() {
                    d.ciphers.retain(|c| !gone(c.id));
                    d.synced_at = d.synced_at.max(Utc::now());
                }
                if let Some(o) = st.open.as_mut() {
                    o.views.retain(|v| !gone(v.id));
                }
            }
            self.write_cache()?;
            return Ok(Value::Null);
        }
        cipher.deleted_date = (action == "trash").then(Utc::now);
        self.store(at, cipher).await?;
        Ok(Value::Null)
    }

    async fn save_folder(&self, p: &Value) -> Result<Value> {
        let (at, demo, client) = self.client(p)?;
        let account = at.account;
        let (id, name) = (s(p, "id"), s(p, "name").trim());
        if name.is_empty() {
            return Err(Error::Invalid("name"));
        }
        let fid = if id.is_empty() {
            None
        } else {
            Some(id.parse().map_err(|_| Error::NotFound)?)
        };
        let mut view = FolderView {
            id: fid,
            name: name.into(),
            revision_date: Utc::now(),
        };
        if demo && fid.is_none() {
            view.id = Some(
                Uuid::new_v4()
                    .to_string()
                    .parse()
                    .map_err(|_| Error::Internal("id"))?,
            );
        }
        let mut folder = client
            .vault()
            .folders()
            .encrypt(view)
            .map_err(|_| Error::Internal("encryption"))?;
        drop(client);
        if !demo {
            let body = json!({ "name": folder.name.to_string() });
            let saved = if id.is_empty() {
                self.api(account, Method::POST, "folders", Some(&body))
                    .await?
            } else {
                self.api(account, Method::PUT, &format!("folders/{id}"), Some(&body))
                    .await?
            };
            folder = data::parse_folder(saved)?;
        }
        let view = match self.still(at)? {
            Some(c) => Some(
                c.vault()
                    .folders()
                    .decrypt(folder.clone())
                    .map_err(|_| Error::Internal("folder decryption"))?,
            ),
            None => None,
        };
        let fid = folder.id;
        {
            let mut st = self.state();
            if st.account != account {
                return Err(Error::Superseded);
            }
            let d = st.data.as_mut().ok_or(Error::Superseded)?;
            d.folders.retain(|f| f.id != fid);
            d.folders.push(folder);
            d.synced_at = d.synced_at.max(Utc::now());
            if st.epoch == at.epoch
                && let (Some(o), Some(view)) = (st.open.as_mut(), view)
            {
                o.folders.retain(|f| f.id != fid);
                o.folders.push(view);
            }
        }
        self.write_cache()?;
        Ok(json!({ "id": fid.map(|i| i.to_string()) }))
    }

    /// The folder's items stay and become "No folder", as on the server.
    async fn delete_folder(&self, p: &Value) -> Result<Value> {
        let id = s(p, "id");
        let (At { account, .. }, demo, _) = self.client(p)?;
        if !demo {
            self.api(account, Method::DELETE, &format!("folders/{id}"), None)
                .await?;
        }
        {
            let mut st = self.state();
            if st.account != account {
                return Err(Error::Superseded);
            }
            let hit = |f: Option<bitwarden_vault::FolderId>| f.is_some_and(|f| f.to_string() == id);
            if let Some(d) = st.data.as_mut() {
                d.folders.retain(|f| !hit(f.id));
                d.ciphers
                    .iter_mut()
                    .filter(|c| hit(c.folder_id))
                    .for_each(|c| c.folder_id = None);
                d.synced_at = d.synced_at.max(Utc::now());
            }
            if let Some(o) = st.open.as_mut() {
                o.folders.retain(|f| !hit(f.id));
                o.views
                    .iter_mut()
                    .filter(|v| hit(v.folder_id))
                    .for_each(|v| v.folder_id = None);
            }
        }
        self.write_cache()?;
        Ok(Value::Null)
    }
}

fn totp(v: &CipherView) -> Result<Value> {
    let key = v
        .login
        .as_ref()
        .and_then(|l| l.totp.clone())
        .filter(|t| !t.is_empty())
        .ok_or(Error::NotFound)?;
    let now = Utc::now();
    let r = bitwarden_vault::generate_totp(key, Some(now)).map_err(|_| Error::Invalid("totp"))?;
    let period = i64::from(r.period).max(1);
    Ok(
        json!({ "code": r.code, "period": period, "remaining": period - now.timestamp().rem_euclid(period) }),
    )
}

fn generate(p: &Value) -> Result<Value> {
    let flag = |n: &str, d: bool| p.get(n).and_then(Value::as_bool).unwrap_or(d);
    let num = |n: &str, d: u8| {
        p.get(n)
            .and_then(Value::as_u64)
            .and_then(|v| u8::try_from(v).ok())
            .unwrap_or(d)
    };
    let g = Client::new(None).generator();
    let value = if s(p, "kind") == "passphrase" {
        g.passphrase(PassphraseGeneratorRequest {
            num_words: num("words", 6),
            word_separator: p
                .get("separator")
                .and_then(Value::as_str)
                .unwrap_or("-")
                .into(),
            capitalize: flag("capitalize", false),
            include_number: flag("number", false),
        })
        .map_err(|_| Error::Invalid("generator"))?
    } else {
        let min = |on: bool| on.then_some(1);
        let (lower, upper, digits, special) = (
            flag("lowercase", true),
            flag("uppercase", true),
            flag("numbers", true),
            flag("special", true),
        );
        g.password(PasswordGeneratorRequest {
            lowercase: lower,
            uppercase: upper,
            numbers: digits,
            special,
            length: num("length", 20),
            avoid_ambiguous: flag("avoidAmbiguous", false),
            min_lowercase: min(lower),
            min_uppercase: min(upper),
            min_number: min(digits),
            min_special: min(special),
            ..Default::default()
        })
        .map_err(|_| Error::Invalid("generator"))?
    };
    Ok(json!({ "value": value }))
}
