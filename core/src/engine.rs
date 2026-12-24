//! The account state machine: signed out, locked, unlocked. Every command takes and returns JSON.
//!
//! Slow work (key derivation, network) never holds the state lock, so the vault closes at once. Each
//! lock or sign-out bumps `epoch`; work started before it cannot put decrypted data back. A command
//! may wait for a worker first, so the host sends the epoch it was given in, as `at`.
//!
//! Work that has a password, keys or decrypted items in its hands carries a `Hold`. A lock says that
//! the keys are gone only when no such work is left. None of it waits for the network, except where
//! a lock ends that wait.
//!
//! An engine has its data folder for itself (`cache::Store`), from before it reads anything there until
//! it is dropped.
//!
//! A change that was sent and not confirmed is `Error::Unsure`. Then the engine syncs and looks for it by
//! something it made itself: the encrypted name, which is different every time. Until a sync worked, no
//! further change is made.

#![allow(deprecated)] // FoldersClient encrypt/decrypt: the replacements need the SDK state database.

use std::{
    collections::HashSet,
    future::Future,
    path::Path,
    sync::{
        Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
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
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::watch;
use uuid::Uuid;

use crate::{
    cache::{self, Store},
    data::{self, VaultData},
    demo,
    error::{Error, Result},
    item::{self, Granted},
    keys::unlock_client,
    net::{self, Http, Refused, Session, TwoFactor},
};

const REVISION: &str = "accounts/revision-date";
const SYNC: &str = "sync?excludeDomains=true";

struct Open {
    client: Client,
    views: Vec<CipherView>,
    folders: Vec<FolderView>,
    collections: Vec<CollectionView>,
    /// Items whose decryption failed; shown as a count.
    failed: usize,
    /// The same for folders and collections.
    failed_places: usize,
    /// Items the user re-entered the master password for. Cleared when the page closes.
    granted: HashSet<String>,
}

#[derive(Default)]
struct State {
    /// Moves with every lock and sign-out: an answer from before must not open anything.
    epoch: u64,
    /// Moves whenever a page closes: a master password given for a page from before grants nothing.
    page: u64,
    /// Moves with every sign-out: an answer from before belongs to another account and is dropped.
    account: u64,
    demo: bool,
    data: Option<VaultData>,
    open: Option<Open>,
    /// Copy of the session's non-secret parts for the UI, plus the cache key and its name.
    server: String,
    cache_key: Option<String>,
    key_id: String,
    /// The session whose copy is still the one on the disk. It goes when the copy of this one is there.
    old: Option<Box<Session>>,
    /// Of the offline copy written last. The keyring learns it with the session.
    cache_version: u64,
    /// The server ended the session. The copy stays, and nothing opens before a new sign-in.
    ended: bool,
    /// Set by `account_refused`, and kept with the session.
    refused: Option<Refused>,
    /// Nothing opens until the server confirmed the account and a new sync was compared with the copy:
    /// it refused the account, or the copy came without the permission to open it offline.
    unconfirmed: bool,
    /// Set by the host only after the keyring accepted the session.
    persist: bool,
    /// A change was sent and not confirmed. The next one waits for a whole sync.
    must_sync: bool,
    /// What forms sent that arrived, or may have, until the whole save has worked.
    drafts: Vec<Draft>,
}

/// The form of a new item or folder can be sent again. What came of the first time is found by the
/// encrypted name, and then changed instead of made twice.
struct Draft {
    /// The host's name for the form.
    form: String,
    sent_name: String,
}

fn has_name(c: &Cipher, sent: &str) -> bool {
    c.name.as_ref().is_some_and(|n| n.to_string() == sent)
}

fn has_id(c: &Cipher, id: &str) -> bool {
    c.id.is_some_and(|i| i.to_string() == id)
}

impl State {
    /// The keyring's entry for this session. It is `ended` rather than the token that decides later.
    fn entry(&self, s: &Session) -> Session {
        Session {
            cache_version: self.cache_version,
            ended: self.ended,
            refused: self.refused,
            old: self.old.clone(),
            refresh_token: if self.ended {
                String::new()
            } else {
                s.refresh_token.clone()
            },
            access_token: None,
            ..s.clone()
        }
    }

    /// The epoch to work in. Refuses a command that was given before the last lock or sign-out but
    /// had to wait for a worker: an unlock must not follow the lock, nor a save the next account.
    /// A command that does not say when it was given is refused as well.
    fn in_time(&self, p: &Value) -> Result<u64> {
        match p.get("at").and_then(Value::as_u64) {
            Some(at) if at == self.epoch => Ok(at),
            _ => Err(Error::Superseded),
        }
    }

    /// The page a master password was given for. Like `in_time`: a check that waited for a worker while
    /// its page closed is refused, and so is one that does not say its page.
    fn on_page(&self, p: &Value) -> Result<u64> {
        match p.get("page").and_then(Value::as_u64) {
            Some(page) if page == self.page => Ok(page),
            _ => Err(Error::Superseded),
        }
    }

    /// The open vault, for a command given while it was open.
    fn opened(&self, p: &Value) -> Result<&Open> {
        self.in_time(p)?;
        self.open.as_ref().ok_or(Error::Locked)
    }
}

/// Somebody is working with a password, keys or decrypted items. Taken under the state lock, right
/// after the epoch was checked, so no lock can miss it.
struct Hold<'a>(&'a watch::Sender<usize>);

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

/// The open vault's keys, for work outside the state lock. The fields drop in this order.
struct Keys<'a> {
    client: Client,
    _hold: Hold<'a>,
}

/// When a command started. Its result counts only while this still holds.
#[derive(Clone, Copy)]
struct At {
    epoch: u64,
    account: u64,
}

pub struct Engine {
    /// Also held while the copy is written or removed, so a late write cannot bring it back.
    disk: Mutex<Store>,
    state: Mutex<State>,
    /// The session and the account number it was made for; any other number means it is dead.
    session: tokio::sync::Mutex<Option<(u64, Session)>>,
    /// One change to the vault's content at a time, from the check to the stored answer: a save never
    /// overlaps with a sync that knows better.
    changes: tokio::sync::Mutex<()>,
    /// Follows `State::epoch` for work that waits for the network.
    epoch: watch::Sender<u64>,
    /// How many `Hold`s there are.
    holds: watch::Sender<usize>,
    /// An offline copy could not be deleted.
    copy_remains: AtomicBool,
    /// The last copy could not be written. The one from before, if there is one, is still there.
    copy_failed: AtomicBool,
    /// Last session handed to the host for the keyring.
    exported: Mutex<Option<Session>>,
    /// Kept in memory when the server is unreachable at start.
    http: Result<Http>,
}

/// The same content, for SDK types that cannot be compared directly.
fn same<T: Serialize>(a: &T, b: &T) -> bool {
    matches!((serde_json::to_value(a), serde_json::to_value(b)), (Ok(a), Ok(b)) if a == b)
}

/// What a sync found, next to the copy from before.
enum Found {
    /// The stamp moves when every session was ended, for example after a new master password. Like the
    /// web client, ask for a whole sign-in then.
    OtherSession,
    /// Other keys than the ones that are open: the password must open the new ones.
    OtherKeys,
    SameKeys,
}

impl Found {
    fn compare(old: &VaultData, new: &VaultData) -> Self {
        if old.security_stamp != new.security_stamp {
            return Self::OtherSession;
        }
        let same_keys = same(&old.unlock, &new.unlock)
            && same(&old.account_keys, &new.account_keys)
            && same(&old.org_keys, &new.org_keys);
        if same_keys {
            Self::SameKeys
        } else {
            Self::OtherKeys
        }
    }
}

fn s<'a>(p: &'a Value, name: &str) -> &'a str {
    p.get(name).and_then(Value::as_str).unwrap_or_default()
}

impl Engine {
    /// Refuses, and reads nothing, when another process has the folder or it cannot be used safely.
    pub fn open(dir: &Path) -> Result<Self> {
        let store = Store::open(dir)?;
        Ok(Self {
            disk: Mutex::new(store),
            state: Mutex::default(),
            session: tokio::sync::Mutex::new(None),
            changes: tokio::sync::Mutex::new(()),
            epoch: watch::Sender::new(0),
            holds: watch::Sender::new(0),
            copy_remains: AtomicBool::new(false),
            copy_failed: AtomicBool::new(false),
            exported: Mutex::new(None),
            http: Http::new(),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // A panic while holding the lock leaves plain data behind, never a half-made key.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Call it with the state lock held.
    fn hold(&self, _: &State) -> Hold<'_> {
        self.holds.send_modify(|n| *n += 1);
        Hold(&self.holds)
    }

    /// How much work still has a password, keys or decrypted items in its hands.
    pub fn keys_in_use(&self) -> usize {
        *self.holds.borrow()
    }

    /// Returns when nobody has keys any more. Never call it with a `Hold` of your own.
    async fn idle(&self) {
        let _ = self.holds.subscribe().wait_for(|n| *n == 0).await;
    }

    /// Ends every key in `st` and all work begun with them. The caller drops the lock and waits for
    /// `idle` before it says so.
    fn close(&self, st: &mut State) {
        st.epoch += 1;
        st.open = None;
        self.epoch.send_replace(st.epoch);
    }

    /// Runs work that waits, for the network or its turn, while it has secrets in its hands. A lock
    /// ends the wait and drops the work with everything in it.
    async fn until_locked<T>(
        &self,
        epoch: u64,
        work: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let mut moved = self.epoch.subscribe();
        tokio::select! {
            biased;
            _ = moved.wait_for(|e| *e != epoch) => Err(Error::Superseded),
            done = work => done,
        }
    }

    /// Waits for the turn to change the vault. A lock ends the wait. After a change that nobody
    /// confirmed the vault is fetched first.
    async fn turn(&self, at: At) -> Result<tokio::sync::MutexGuard<'_, ()>> {
        let turn = async {
            let turn = self.changes.lock().await;
            if self.state().must_sync {
                Box::pin(self.sync_in_turn(at.account, true)).await?;
            }
            Ok(turn)
        };
        self.until_locked(at.epoch, turn).await
    }

    /// After `Error::Unsure`: fetches the vault and looks whether the change is in it. When it is not, it
    /// may still come. The caller has the turn, and no `Hold`.
    async fn look<T>(&self, account: u64, found: impl Fn(&VaultData) -> Option<T>) -> Result<T> {
        {
            let mut st = self.state();
            if st.account != account {
                return Err(Error::Superseded);
            }
            st.must_sync = true;
        }
        let synced = Box::pin(self.sync_in_turn(account, true)).await;
        let st = self.state();
        if st.account != account {
            return Err(Error::Superseded);
        }
        synced
            .ok()
            .and_then(|()| st.data.as_ref().and_then(found))
            .ok_or(Error::Unsure)
    }

    /// Sends a change and returns what the server made of it, also when its answer got lost. Without a
    /// `body` the answer may be empty.
    async fn send<T>(
        &self,
        account: u64,
        (method, path): (Method, &str),
        body: Option<&Value>,
        parse: impl Fn(Value) -> Result<T>,
        found: impl Fn(&VaultData) -> Option<T>,
    ) -> Result<T> {
        let answer = self.api(account, method, path, body).await;
        // It says yes and then something else: what it did is not known either.
        match answer.and_then(|v| parse(v).map_err(|_| Error::Unsure)) {
            Err(Error::Unsure) => self.look(account, found).await,
            done => done,
        }
    }

    /// Notes what this form sent, when it arrived or may have. The names from before stay, whatever came
    /// of this request: an error here says nothing about those, and any of them may have arrived.
    fn note_draft<T>(&self, account: u64, form: &str, sent_name: &str, answer: &Result<T>) {
        let mut st = self.state();
        if st.account != account || form.is_empty() {
            return;
        }
        if matches!(answer, Ok(_) | Err(Error::Unsure)) {
            st.drafts.push(Draft {
                form: form.into(),
                sent_name: sent_name.into(),
            });
        }
    }

    /// Only once the whole save has worked: until then the form can be sent again.
    fn forget_draft(&self, account: u64, form: &str) {
        let mut st = self.state();
        if st.account == account {
            st.drafts.retain(|d| d.form != form);
        }
    }

    /// The names this form was sent with before, without an answer. The vault is fetched again then: one
    /// of the requests may have arrived since.
    async fn sent_before(&self, at: At, form: &str) -> Result<Vec<String>> {
        let sent: Vec<_> = {
            let st = self.state();
            let mine = st.drafts.iter().filter(|d| d.form == form);
            mine.map(|d| d.sent_name.clone()).collect()
        };
        if !sent.is_empty() {
            self.until_locked(at.epoch, Box::pin(self.sync_in_turn(at.account, true)))
                .await?;
        }
        Ok(sent)
    }

    /// Opens the items. Stops when the vault was locked since; the caller has a `Hold`.
    async fn decrypt(&self, epoch: u64, client: Client, data: &VaultData) -> Result<Open> {
        let ciphers = client.vault().ciphers();
        let mut views = Vec::with_capacity(data.ciphers.len());
        for c in &data.ciphers {
            if *self.epoch.borrow() != epoch {
                return Err(Error::Superseded);
            }
            views.extend(ciphers.decrypt(c.clone()).await.ok());
        }
        let folders: Vec<_> = data
            .folders
            .iter()
            .filter_map(|f| client.vault().folders().decrypt(f.clone()).ok())
            // The SDK gives a name it cannot open as an empty one.
            .filter(|f| !f.name.is_empty())
            .collect();
        let collections = client
            .vault()
            .collections()
            .decrypt_list_with_failures(data.collections.clone())
            .successes;
        Ok(Open {
            failed: data.ciphers.len() - views.len(),
            failed_places: data.folders.len() - folders.len() + data.collections.len()
                - collections.len(),
            client,
            views,
            folders,
            collections,
            granted: HashSet::new(),
        })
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
            "persist" => self.persist(&p),
            "start_demo" => Box::pin(self.start_demo(&p)).await,
            "sign_in" => Box::pin(self.sign_in(&p)).await,
            "check_server" => {
                Ok(json!({ "server": net::parse_server(s(&p, "server"))?.to_string() }))
            }
            "send_email_code" => Box::pin(self.send_email_code(&p)).await,
            "unlock" => Box::pin(self.unlock(&p)).await,
            "lock" => {
                self.close(&mut self.state());
                // `"wait": false` answers at once; `settling` then says whether keys are still in use.
                if p.get("wait") != Some(&json!(false)) {
                    self.idle().await;
                }
                Ok(self.status())
            }
            "settle" => {
                self.idle().await;
                Ok(self.status())
            }
            "sign_out" => {
                self.sign_out();
                if p.get("wait") != Some(&json!(false)) {
                    self.idle().await;
                }
                Ok(self.status())
            }
            "sync" => Box::pin(self.sync(&p)).await,
            "list" => self.list(&p),
            "sections" => self.sections(&p),
            "item" => self.with_item(&p, |o, v| {
                Ok(item::detail(v, o.granted.contains(s(&p, "id"))))
            }),
            "secret" => self.with_granted(&p, |v| {
                Ok(json!({ "value": item::secret(v, s(&p, "field"))? }))
            }),
            "edit_form" => self.with_granted(&p, |v| {
                if v.edit && v.deleted_date.is_none() {
                    item::form(v)
                } else {
                    Err(Error::ReadOnly)
                }
            }),
            "totp" => self.with_granted(&p, totp),
            "verify" => self.verify(&p).await,
            "close_item" => {
                let mut st = self.state();
                st.page += 1;
                if let Some(o) = st.open.as_mut() {
                    o.granted.clear();
                }
                Ok(json!({ "page": st.page }))
            }
            "save" => Box::pin(self.save(p)).await,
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
            "unreadablePlaces": st.data.as_ref().map_or(0, |d| d.unreadable_places) + st.open.as_ref().map_or(0, |o| o.failed_places),
            "ended": st.ended,
            "removed": st.refused == Some(Refused::Removed),
            "disabled": st.refused == Some(Refused::Disabled),
            "unconfirmed": st.unconfirmed,
            "copyRemains": self.copy_remains.load(Ordering::Relaxed),
            "copyFailed": self.copy_failed.load(Ordering::Relaxed),
            "settling": self.keys_in_use() > 0 && st.open.is_none(),
            "stored": st.persist,
            "epoch": st.epoch,
            "page": st.page,
            "account": st.account,
        })
    }

    /// The session to put in the keyring, when it changed since the last call.
    /// `Some(None)` means: delete the stored one. Never waits: while a request holds the session
    /// this reports "no change", and the call made after that request picks the change up.
    pub fn take_session(&self) -> Option<Option<Value>> {
        self.take_session_of().map(|(_, session)| session)
    }

    /// The same with the number of the account it belongs to, which `persist` wants back.
    pub fn take_session_of(&self) -> Option<(u64, Option<Value>)> {
        let slot = self.session.try_lock().ok()?;
        let (account, now) = {
            let st = self.state();
            let mine = slot.as_ref().filter(|(a, _)| *a == st.account);
            (st.account, mine.map(|(_, s)| st.entry(s)))
        };
        let mut last = self
            .exported
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if now == *last {
            return None;
        }
        *last = now.clone();
        Some((account, now.and_then(|n| serde_json::to_value(n).ok())))
    }

    /// Continues a stored session. Without a readable cache the user signs in again. The keyring has two
    /// when the app was stopped after a new sign-in, before the new copy was on the disk: the copy says
    /// whose it is.
    async fn restore(&self, p: Value) -> Result<Value> {
        let given: Session = serde_json::from_value(p.clone())?;
        for s in [Some(&given), given.old.as_deref()].into_iter().flatten() {
            net::parse_server(&s.server)?;
        }
        let (session, allowed, (data, version)) = {
            let store = self.disk();
            let key_id = store.key_id()?;
            let session = match &given.old {
                Some(old) if old.key_id == key_id => (**old).clone(),
                _ => Session {
                    old: None,
                    ..given.clone()
                },
            };
            let label = cache::Label {
                key_id: &session.key_id,
                server: &session.server,
                user_id: &session.user_id,
                version: session.cache_version,
            };
            let copy = store.load(&session.cache_key, label)?;
            (session, store.offline_allowed(), copy)
        };
        let account = {
            let mut st = self.state();
            st.in_time(&p)?;
            if st.data.is_some() {
                return Err(Error::Superseded);
            }
            st.server = session.server.clone();
            st.cache_key = Some(session.cache_key.clone());
            st.key_id = session.key_id.clone();
            st.cache_version = version;
            st.ended = session.ended;
            st.refused = session.refused;
            st.unconfirmed = !allowed || session.refused.is_some();
            st.data = Some(data);
            st.persist = true;
            st.account
        };
        *self
            .exported
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(given);
        *self.session.lock().await = Some((account, session));
        Ok(self.status())
    }

    /// `on` comes after the keyring took a session, and says of which account it was: the next one's
    /// key may not be there yet. Off means that nothing can open the copy; `dropped` says that there
    /// was one.
    fn persist(&self, p: &Value) -> Result<Value> {
        let on = p.get("on").and_then(Value::as_bool).unwrap_or(false);
        let was = {
            let mut st = self.state();
            if on && p.get("account").and_then(Value::as_u64) != Some(st.account) {
                return Err(Error::Superseded);
            }
            std::mem::replace(&mut st.persist, on)
        };
        let mut dropped = false;
        if !on {
            dropped = self.disk().holds_copy();
            // Reported in `status`, where it stays until a later attempt works.
            self.remove_cache();
            dropped &= !self.copy_remains.load(Ordering::Relaxed);
        } else if !was {
            self.write_cache();
        }
        let mut status = self.status();
        status["dropped"] = json!(dropped);
        Ok(status)
    }

    fn disk(&self) -> MutexGuard<'_, Store> {
        self.disk
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `status` says when something is left.
    fn remove_cache(&self) {
        let failed = self.disk().remove().is_err();
        self.copy_remains.store(failed, Ordering::Relaxed);
        self.copy_failed.store(false, Ordering::Relaxed);
    }

    /// The vault is what the server confirmed, with or without a copy of it: `status` says when it could
    /// not be written, for example in a home that is read-only.
    fn write_cache(&self) {
        let store = self.disk();
        let (account, key, key_id, server, version, data) = {
            let st = self.state();
            match (&st.cache_key, &st.data) {
                // What comes in for an ended session is fetched again by the next sign-in.
                (Some(k), Some(d)) if st.persist && !st.demo && !st.ended => (
                    st.account,
                    k.clone(),
                    st.key_id.clone(),
                    st.server.clone(),
                    st.cache_version + 1,
                    d.clone(),
                ),
                _ => return,
            }
        };
        let label = cache::Label {
            key_id: &key_id,
            server: &server,
            user_id: &data.user_id,
            version,
        };
        let saved = store.save(&key, label, &data);
        self.copy_failed.store(saved.is_err(), Ordering::Relaxed);
        if saved.is_err() {
            return;
        }
        let open = {
            let mut st = self.state();
            if st.account == account {
                st.cache_version = version;
                // Its copy is gone now, and `take_session` lets the keyring forget its key.
                st.old = None;
            }
            st.account == account && !st.ended && !st.unconfirmed
        };
        // `close_offline` waits for `disk`, so a refusal that comes now takes it back again.
        if open {
            // Without it the next start asks the server first.
            let _ = store.allow_offline();
        }
    }

    /// Locks, takes back the permission to open the copy offline, and only then makes `mark` visible.
    /// So the disk says no before the host hears of it and turns to the keyring, which may fail.
    fn close_offline(&self, account: u64, mark: impl FnOnce(&mut State)) {
        {
            let mut st = self.state();
            if st.account != account {
                return;
            }
            self.close(&mut st);
        }
        let store = self.disk();
        // When this fails the keyring is the second way to remember it. A disk that cannot be written
        // does not give the permission at the next start either.
        let _ = store.forbid_offline();
        let mut st = self.state();
        if st.account == account {
            self.close(&mut st);
            mark(&mut st);
        }
    }

    async fn start_demo(&self, p: &Value) -> Result<Value> {
        let (epoch, _hold) = {
            let st = self.state();
            (st.in_time(p)?, self.hold(&st))
        };
        let (data, client) = demo::create().await?;
        let open = self.decrypt(epoch, client, &data).await?;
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
        let (epoch, _hold) = {
            let st = self.state();
            if st.data.is_some() && !st.ended {
                return Err(Error::Superseded);
            }
            (st.in_time(p)?, self.hold(&st))
        };
        self.until_locked(epoch, Box::pin(self.sign_in_at(epoch, p)))
            .await?;
        Ok(self.status())
    }

    async fn sign_in_at(&self, epoch: u64, p: &Value) -> Result<()> {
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
        let revision = http.api(&mut session, Method::GET, REVISION, None).await?;
        let revision = data::parse_revision(&revision)?;
        let raw = http.api(&mut session, Method::GET, SYNC, None).await?;
        let data = data::parse_sync(raw, revision)?;
        // Two answers about the same password must agree. The first decided what was sent, and the second
        // comes only after it.
        if data.unlock.kdf != kdf {
            return Err(Error::KdfContradiction);
        }
        session.user_id = data.user_id.clone();
        let client = unlock_client(&data, password).await?;
        let open = self.decrypt(epoch, client, &data).await?;
        let mut slot = self.session.lock().await;
        let mut st = self.state();
        if st.epoch != epoch || (st.data.is_some() && !st.ended) {
            return Err(Error::Superseded);
        }
        // The copy on the disk stays, with its key, until the new one is in its place. It is the last
        // session's, or still that of the one before.
        let old = match slot.take() {
            Some((a, s)) if a == st.account && st.data.is_some() => match st.old.take() {
                None if st.persist => Some(Box::new(st.entry(&s))),
                old => old,
            },
            _ => None,
        };
        // A new account number, so that nothing still running for the old session counts.
        *st = State {
            epoch,
            page: st.page,
            account: st.account + 1,
            server,
            cache_key: Some(session.cache_key.clone()),
            key_id: session.key_id.clone(),
            old,
            data: Some(data),
            open: Some(open),
            ..State::default()
        };
        *slot = Some((st.account, session));
        Ok(())
    }

    async fn send_email_code(&self, p: &Value) -> Result<Value> {
        let (epoch, _hold) = {
            let st = self.state();
            (st.in_time(p)?, self.hold(&st))
        };
        self.until_locked(epoch, Box::pin(self.send_email_code_at(p)))
            .await
    }

    async fn send_email_code_at(&self, p: &Value) -> Result<Value> {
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
        let (epoch, account, unconfirmed, mut data, _hold) = {
            let st = self.state();
            let data = st.data.clone().ok_or(Error::NotFound)?;
            let epoch = st.in_time(p)?;
            // Like the official apps, no offline unlock after this. The password may have been
            // changed for a reason.
            if st.ended {
                return Err(Error::SessionEnded);
            }
            (epoch, st.account, st.unconfirmed, data, self.hold(&st))
        };
        if unconfirmed {
            // A new stamp ends the session here, and new keys are in place before anything is opened.
            let asked = self
                .until_locked(epoch, Box::pin(self.sync_now(account, true)))
                .await;
            let st = self.state();
            if st.account == account && st.ended {
                return Err(Error::SessionEnded);
            }
            if st.epoch != epoch || st.unconfirmed {
                return Err(asked.err().unwrap_or(Error::Superseded));
            }
            data = st.data.clone().ok_or(Error::Superseded)?;
        }
        loop {
            let client = unlock_client(&data, s(p, "password")).await?;
            let open = self.decrypt(epoch, client, &data).await?;
            let mut st = self.state();
            if st.epoch != epoch {
                return Err(Error::Superseded);
            }
            let now = st.data.as_ref().ok_or(Error::Superseded)?;
            if same(now, &data) {
                st.open = Some(open);
                break;
            }
            // A sync brought a newer vault meanwhile, perhaps with other keys: open that one.
            data = now.clone();
        }
        Ok(self.status())
    }

    /// The server ended the session of this account. Locks and keeps the offline copy, which is not
    /// opened again before a new sign-in. An ended session never erases (owner decision).
    fn end_session(&self, account: u64) {
        self.close_offline(account, |st| st.ended = true);
    }

    /// The server says in so many words that this account is gone or switched off. Locks and says so;
    /// the copy stays until the user signs out, and opens only after `sync_now` was served again. This is
    /// the one place where a confirmed answer, together with a second route that says the same, may later
    /// erase it (owner decision). Nothing does so yet.
    fn account_refused(&self, account: u64, why: Refused) {
        self.close_offline(account, |st| {
            st.refused = Some(why);
            st.unconfirmed = true;
        });
    }

    /// The user leaves: forgets the account at once and deletes its copy. Never waits for the network:
    /// a request still running finds the account number changed and drops its answer and its session.
    fn sign_out(&self) {
        {
            let mut st = self.state();
            self.close(&mut st);
            *st = State {
                epoch: st.epoch,
                page: st.page,
                account: st.account + 1,
                ..State::default()
            };
        }
        // The account is gone from here either way; `status` says when its file is not.
        self.remove_cache();
        if let Ok(mut slot) = self.session.try_lock() {
            let account = self.state().account;
            slot.take_if(|(a, _)| *a != account);
        }
    }

    /// Runs an authenticated call for the account the command started in, never for a later one.
    /// A refused session or account locks the vault.
    async fn api(
        &self,
        account: u64,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value> {
        let result = {
            let mut slot = self.session.lock().await;
            {
                let st = self.state();
                if st.account != account {
                    return Err(Error::Superseded);
                }
                if st.ended {
                    return Err(Error::SessionEnded);
                }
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
        match result {
            Err(Error::SessionEnded) => {
                self.end_session(account);
                self.idle().await;
            }
            Err(Error::AccountDisabled) => self.account_refused(account, Refused::Disabled),
            _ => {}
        }
        result
    }

    /// The server's time of the account's last change. A negative one means that the account
    /// no longer exists.
    async fn revision(&self, account: u64) -> Result<i64> {
        let answer = self.api(account, Method::GET, REVISION, None).await?;
        let revision = data::parse_revision(&answer);
        if revision == Err(Error::AccountRemoved) {
            self.account_refused(account, Refused::Removed);
        }
        revision
    }

    async fn sync(&self, p: &Value) -> Result<Value> {
        let force = p.get("force").and_then(Value::as_bool).unwrap_or(false);
        let (account, demo) = {
            let st = self.state();
            st.in_time(p)?;
            st.data.as_ref().ok_or(Error::NotFound)?;
            (st.account, st.demo)
        };
        if demo {
            return Ok(self.status());
        }
        self.sync_now(account, force).await?;
        Ok(self.status())
    }

    /// Fetches the vault and puts it in the place of the copy, if it continues the same session. This
    /// alone lifts `unconfirmed`. Without `force` an unchanged revision is enough for a confirmed copy.
    async fn sync_now(&self, account: u64, force: bool) -> Result<()> {
        let _turn = self.changes.lock().await;
        self.sync_in_turn(account, force).await
    }

    /// The same for somebody who has the turn already.
    async fn sync_in_turn(&self, account: u64, force: bool) -> Result<()> {
        let revision = self.revision(account).await?;
        let current = {
            let st = self.state();
            !st.unconfirmed
                && !st.must_sync
                && st.data.as_ref().is_some_and(|d| d.revision == revision)
        };
        if !force && current {
            return Ok(());
        }
        let raw = self.api(account, Method::GET, SYNC, None).await?;
        let data = data::parse_sync(raw, revision)?;
        let (found, closed, epoch, keys) = {
            let mut st = self.state();
            let old = st
                .data
                .as_ref()
                .filter(|_| st.account == account)
                .ok_or(Error::Superseded)?;
            if old.user_id != data.user_id {
                return Err(Error::Superseded);
            }
            let found = Found::compare(old, &data);
            // A locked vault has none open. An unlock that is running goes on with the new ones.
            let closed = matches!(found, Found::OtherKeys) && st.open.is_some();
            if closed {
                self.close(&mut st);
            }
            // In place at once: an unlock that is running sees that it opened an older one.
            if !matches!(found, Found::OtherSession) {
                st.data = Some(data.clone());
                st.refused = None;
                st.unconfirmed = false;
                st.must_sync = false;
            }
            (found, closed, st.epoch, self.keys(&st))
        };
        if let Found::OtherSession = found {
            drop(keys);
            self.end_session(account);
            self.idle().await;
            return Err(Error::SessionEnded);
        }
        if let Some(k) = keys {
            // A lock ends this; the next unlock opens what is in place now.
            let open = self.decrypt(epoch, k.client.clone(), &data).await.ok();
            let mut st = self.state();
            if st.account != account {
                return Err(Error::Superseded);
            }
            if st.epoch == epoch
                && let Some(mut new) = open
                && let Some(old) = st.open.take()
            {
                new.granted = old.granted;
                st.open = Some(new);
            }
        }
        // Before the wait, which a caller that a lock stops does not come back from.
        self.write_cache();
        // Only now: the caller may be an unlock with a `Hold` of its own.
        if closed {
            self.idle().await;
        }
        Ok(())
    }

    fn list(&self, p: &Value) -> Result<Value> {
        let st = self.state();
        let o = st.opened(p)?;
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
                    let granted = v.id.is_some_and(|i| o.granted.contains(&i.to_string()));
                    let t = item::search_text(v, granted);
                    query.split_whitespace().all(|w| t.contains(w))
                }
            })
            .map(|v| (v.name.to_lowercase(), item::summary(v)))
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(Value::Array(rows.into_iter().map(|r| r.1).collect()))
    }

    fn sections(&self, p: &Value) -> Result<Value> {
        let st = self.state();
        let o = st.opened(p)?;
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
        let o = st.opened(p)?;
        let id = s(p, "id");
        let v = o
            .views
            .iter()
            .find(|v| v.id.is_some_and(|i| i.to_string() == id))
            .ok_or(Error::NotFound)?;
        f(o, v)
    }

    /// Like `with_item`, but refuses items that ask for the master password until it was given.
    fn with_granted<T>(&self, p: &Value, f: impl FnOnce(&Granted) -> Result<T>) -> Result<T> {
        self.with_item(p, |o, v| {
            f(&Granted::new(v, o.granted.contains(s(p, "id")))?)
        })
    }

    async fn verify(&self, p: &Value) -> Result<Value> {
        let (epoch, page, unlock, _hold) = {
            let st = self.state();
            (
                st.in_time(p)?,
                st.on_page(p)?,
                st.data.as_ref().ok_or(Error::Locked)?.unlock.clone(),
                self.hold(&st),
            )
        };
        MasterKey::derive(s(p, "password"), &unlock.salt, &unlock.kdf)
            .and_then(|k| k.decrypt_user_key(unlock.master_key_wrapped_user_key))
            .map_err(|_| Error::WrongPassword)?;
        let mut st = self.state();
        // The key took its time: the vault may be locked by now, or the page closed.
        if (st.epoch, st.page) != (epoch, page) {
            return Err(Error::Superseded);
        }
        st.open
            .as_mut()
            .ok_or(Error::Locked)?
            .granted
            .insert(s(p, "id").to_owned());
        Ok(Value::Null)
    }

    /// Checks that a command came in time, while the vault is open.
    fn begin(&self, p: &Value) -> Result<(At, bool)> {
        let st = self.state();
        st.opened(p)?;
        let at = At {
            epoch: st.epoch,
            account: st.account,
        };
        Ok((at, st.demo))
    }

    /// Drop them before waiting for the network, or a lock has to wait too.
    fn keys(&self, st: &State) -> Option<Keys<'_>> {
        st.open.as_ref().map(|o| Keys {
            client: o.client.clone(),
            _hold: self.hold(st),
        })
    }

    /// The same account as when the command started, with its keys if the vault stayed open since.
    fn still(&self, at: At) -> Result<Option<Keys<'_>>> {
        let st = self.state();
        if st.account != at.account || st.data.is_none() {
            return Err(Error::Superseded);
        }
        Ok(self.keys(&st).filter(|_| st.epoch == at.epoch))
    }

    /// Puts one written item into the open vault and the cache.
    async fn store(&self, at: At, cipher: Cipher) -> Result<String> {
        let keys = self.still(at)?;
        let view = match &keys {
            Some(k) => Some(
                k.client
                    .vault()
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
            if st.epoch == at.epoch
                && let (Some(o), Some(view)) = (st.open.as_mut(), view)
            {
                o.views.retain(|v| v.id != Some(id));
                o.views.push(view);
            }
        }
        drop(keys);
        self.write_cache();
        Ok(id.to_string())
    }

    fn body(ctx: EncryptionContext) -> Result<Value> {
        Ok(serde_json::to_value(
            bitwarden_api_api::models::CipherRequestModel::from(ctx),
        )?)
    }

    /// Refuses a folder or collection the server would turn down, before anything is sent. A shared item
    /// that also moves takes two requests, and a late refusal would leave it half done.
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

    /// `given` has the whole form in plain text, so it goes as soon as the item is encrypted.
    async fn save(&self, given: Value) -> Result<Value> {
        let (at, demo) = self.begin(&given)?;
        let account = at.account;
        // Declared in this order, the form is gone before a lock is told so.
        let hold = self.still(at)?;
        let mut p = given;
        let _turn = self.turn(at).await?;
        let draft = p.pointer("/form/draft").and_then(Value::as_str);
        let draft = draft.unwrap_or_default().to_owned();
        let sent = self.sent_before(at, &draft).await?;
        if !sent.is_empty() {
            let arrived = {
                let st = self.state();
                let o = st.open.as_ref().ok_or(Error::Superseded)?;
                let all = st.data.iter().flat_map(|d| &d.ciphers);
                let id = all
                    .filter(|c| sent.iter().any(|n| has_name(c, n)))
                    .find_map(|c| c.id);
                (o.views.iter().find(|v| id.is_some() && v.id == id)).map(|v| {
                    let owner = v.organization_id.map(|i| i.to_string()).unwrap_or_default();
                    let kind = item::summary(v)["type"].clone();
                    (id.map(|i| i.to_string()), item::base(v), owner, kind)
                })
            };
            // One of them did arrive, so this is a change to that item.
            if let Some((id, base, owner, kind)) = arrived {
                // An item keeps its owner and its kind. With another one in the form, a text meant for
                // this person alone would go to an organisation, or be left out.
                let form = p.get("form").ok_or(Error::Invalid("form"))?;
                if s(form, "organizationId") != owner || s(form, "type") != kind {
                    return Err(Error::Conflict);
                }
                p["form"]["id"] = json!(id);
                p["form"]["base"] = json!(base);
            }
        }
        let keys = self.still(at)?.ok_or(Error::Superseded)?;
        let client = &keys.client;
        let form = p.get("form").ok_or(Error::Invalid("form"))?;
        let id = s(form, "id").to_owned();
        let mut view = if id.is_empty() {
            item::blank(s(form, "type"), Utc::now())?
        } else {
            let current = json!({ "id": id, "at": at.epoch });
            let found = self.with_granted(&current, |v| {
                // The form shows the item as it was. Writing it over a newer one would undo a change
                // nobody saw, and the server cannot tell: it only gets the date sent with it.
                if s(form, "base") != item::base(v) {
                    return Err(Error::Conflict);
                }
                if v.edit && v.view_password && v.deleted_date.is_none() {
                    Ok(CipherView::clone(v))
                } else {
                    Err(Error::ReadOnly)
                }
            });
            match found {
                // It was there when the form was opened.
                Err(Error::NotFound) => return Err(Error::Conflict),
                found => found?,
            }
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
        let org = s(form, "organizationId").to_owned();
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
            drop(keys);
            return Ok(json!({ "id": self.store(at, c).await? }));
        }

        let ctx = client
            .vault()
            .ciphers()
            .encrypt(view)
            .await
            .map_err(|_| Error::Internal("encryption"))?;
        drop(p);
        drop((keys, hold));
        let body = Self::body(ctx)?;
        let name = s(&body, "name").to_owned();
        let mine = |d: &VaultData| d.ciphers.iter().find(|c| has_name(c, &name)).cloned();
        if !id.is_empty() {
            let call = (Method::PUT, &*format!("ciphers/{id}"));
            let saved = self
                .send(account, call, Some(&body), data::parse_cipher, mine)
                .await;
            self.note_draft(account, &draft, &name, &saved);
            let saved = saved?;
            let done = if moved {
                self.move_item(at, saved, old_collections, collections)
                    .await?
            } else {
                json!({ "id": self.store(at, saved).await? })
            };
            self.forget_draft(account, &draft);
            return Ok(done);
        }
        // One request, with the collections in it.
        let (path, body) = if shared {
            let body = json!({ "cipher": body, "collectionIds": collections });
            ("ciphers/create", body)
        } else {
            ("ciphers", body)
        };
        let made = self
            .send(
                account,
                (Method::POST, path),
                Some(&body),
                data::parse_cipher,
                mine,
            )
            .await;
        self.note_draft(account, &draft, &name, &made);
        let id = self.store(at, made?).await?;
        self.forget_draft(account, &draft);
        Ok(json!({ "id": id }))
    }

    /// The second request for a shared item, after `saved` came back from the first. No server does both
    /// in one. From here on every error says that the item was saved.
    async fn move_item(
        &self,
        at: At,
        saved: Cipher,
        old: HashSet<String>,
        collections: Vec<String>,
    ) -> Result<Value> {
        let id = saved.id.ok_or(Error::NotAVault)?.to_string();
        let set = |c: &Cipher| -> HashSet<String> {
            c.collection_ids.iter().map(ToString::to_string).collect()
        };
        // What was saved so far counts, whatever happens next.
        self.store(at, saved).await?;
        let body = json!({ "collectionIds": collections });
        let wanted: HashSet<String> = collections.into_iter().collect();
        let answer = self
            .api(
                at.account,
                Method::PUT,
                &format!("ciphers/{id}/collections_v2"),
                Some(&body),
            )
            .await;
        let refused = match answer {
            Err(Error::Superseded) => return Err(Error::Superseded),
            Ok(v) => {
                let item = v.get("cipher").filter(|c| c.is_object()).cloned();
                match item.map(data::parse_cipher) {
                    Some(Ok(c)) if set(&c) == wanted => {
                        return Ok(json!({ "id": self.store(at, c).await? }));
                    }
                    _ => None,
                }
            }
            Err(e) => Some(e),
        };
        // Some servers change one collection after the other and can stop on the way. So look.
        let looked = self
            .look(at.account, |d| {
                Some(d.ciphers.iter().find(|c| has_id(c, &id)).map(set))
            })
            .await;
        match looked {
            Err(Error::Superseded) => Err(Error::Superseded),
            // It went where this account cannot see it.
            Ok(None) => Ok(json!({ "id": null, "gone": true })),
            Ok(Some(now)) if now == wanted => Ok(json!({ "id": id })),
            // Without an answer the server may still be at it.
            Ok(Some(now)) if now == old && refused != Some(Error::Unsure) => {
                Err(Error::CollectionsNotChanged)
            }
            // Neither of the two reached the server, or it did not know the session.
            Err(_) if matches!(refused, Some(Error::Offline | Error::SessionEnded)) => {
                Err(Error::CollectionsNotChanged)
            }
            _ => Err(Error::CollectionsUnsure),
        }
    }

    /// Favourite and folder are personal, so read-only shared items can change them too.
    async fn set_favorite(&self, p: &Value) -> Result<Value> {
        let (at, demo) = self.begin(p)?;
        let _turn = self.turn(at).await?;
        let id = s(p, "id").to_owned();
        let on = p.get("on").and_then(Value::as_bool).unwrap_or(false);
        let mut cipher = self.unchanged(p)?;
        if !demo {
            let body =
                json!({ "folderId": cipher.folder_id.map(|f| f.to_string()), "favorite": on });
            let path = format!("ciphers/{id}/partial");
            let mine = |c: &&Cipher| has_id(c, &id) && c.favorite == on;
            cipher = self
                .send(
                    at.account,
                    (Method::PUT, &path),
                    Some(&body),
                    data::parse_cipher,
                    |d| d.ciphers.iter().find(mine).cloned(),
                )
                .await?;
        }
        cipher.favorite = on;
        Ok(json!({ "id": self.store(at, cipher).await? }))
    }

    /// The item, if it is still the one the user acted on. `base` says which that was.
    fn unchanged(&self, p: &Value) -> Result<Cipher> {
        self.with_item(p, |_, v| {
            if s(p, "base") == item::base(v) {
                Ok(())
            } else {
                Err(Error::Conflict)
            }
        })?;
        let st = self.state();
        let id = s(p, "id");
        st.data
            .iter()
            .flat_map(|d| &d.ciphers)
            .find(|c| c.id.is_some_and(|i| i.to_string() == id))
            .cloned()
            .ok_or(Error::NotFound)
    }

    async fn remove(&self, p: &Value, action: &str) -> Result<Value> {
        let (at, demo) = self.begin(p)?;
        let account = at.account;
        let _turn = self.turn(at).await?;
        let id = s(p, "id").to_owned();
        let mut cipher = self.unchanged(p)?;
        if !cipher.edit {
            return Err(Error::ReadOnly);
        }
        if !demo {
            let path = format!("ciphers/{id}");
            let (method, path) = match action {
                "trash" => (Method::PUT, format!("{path}/delete")),
                "restore" => (Method::PUT, format!("{path}/restore")),
                _ => (Method::DELETE, path),
            };
            let answer = self
                .send(
                    account,
                    (method, &path),
                    None,
                    |v| Ok(data::parse_cipher(v).ok()),
                    |d| {
                        let now = d.ciphers.iter().find(|c| has_id(c, &id));
                        let done = match action {
                            "trash" => now.is_some_and(|c| c.deleted_date.is_some()),
                            "restore" => now.is_some_and(|c| c.deleted_date.is_none()),
                            _ => now.is_none(),
                        };
                        done.then(|| now.cloned())
                    },
                )
                .await?;
            // With the item in it the date is the server's, so that the next save matches it.
            cipher = answer.unwrap_or(cipher);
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
                }
                if let Some(o) = st.open.as_mut() {
                    o.views.retain(|v| !gone(v.id));
                }
            }
            self.write_cache();
            return Ok(Value::Null);
        }
        cipher.deleted_date =
            (action == "trash").then(|| cipher.deleted_date.unwrap_or_else(Utc::now));
        self.store(at, cipher).await?;
        Ok(Value::Null)
    }

    async fn save_folder(&self, p: &Value) -> Result<Value> {
        let (at, demo) = self.begin(p)?;
        let account = at.account;
        let _turn = self.turn(at).await?;
        let (mut id, name) = (s(p, "id").to_owned(), s(p, "name").trim());
        let draft = s(p, "draft");
        let sent = self.sent_before(at, draft).await?;
        if !sent.is_empty() {
            let st = self.state();
            let all = st.data.iter().flat_map(|d| &d.folders);
            let arrived = all.filter(|f| sent.contains(&f.name.to_string()));
            id = arrived
                .filter_map(|f| f.id)
                .map(|i| i.to_string())
                .next()
                .unwrap_or(id);
        }
        let keys = self.still(at)?.ok_or(Error::Superseded)?;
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
        let mut folder = keys
            .client
            .vault()
            .folders()
            .encrypt(view)
            .map_err(|_| Error::Internal("encryption"))?;
        drop(keys);
        if !demo {
            let sent = folder.name.to_string();
            let body = json!({ "name": sent });
            let path = format!("folders/{id}");
            let call = if id.is_empty() {
                (Method::POST, "folders")
            } else {
                (Method::PUT, &*path)
            };
            let mine = |d: &VaultData| {
                let mut all = d.folders.iter();
                all.find(|f| f.name.to_string() == sent).cloned()
            };
            let made = self
                .send(account, call, Some(&body), data::parse_folder, mine)
                .await;
            self.note_draft(account, draft, &sent, &made);
            folder = made?;
        }
        let keys = self.still(at)?;
        let view = match &keys {
            Some(k) => Some(
                k.client
                    .vault()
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
            if st.epoch == at.epoch
                && let (Some(o), Some(view)) = (st.open.as_mut(), view)
            {
                o.folders.retain(|f| f.id != fid);
                o.folders.push(view);
            }
        }
        drop(keys);
        self.forget_draft(account, draft);
        self.write_cache();
        Ok(json!({ "id": fid.map(|i| i.to_string()) }))
    }

    /// The folder's items stay and become "No folder", as on the server.
    async fn delete_folder(&self, p: &Value) -> Result<Value> {
        let id = s(p, "id");
        let (at, demo) = self.begin(p)?;
        let account = at.account;
        let _turn = self.turn(at).await?;
        let hit = |f: Option<bitwarden_vault::FolderId>| f.is_some_and(|f| f.to_string() == id);
        if !demo {
            let gone = |d: &VaultData| (!d.folders.iter().any(|f| hit(f.id))).then_some(());
            let path = format!("folders/{id}");
            self.send(account, (Method::DELETE, &path), None, |_| Ok(()), gone)
                .await?;
        }
        {
            let mut st = self.state();
            if st.account != account {
                return Err(Error::Superseded);
            }
            if let Some(d) = st.data.as_mut() {
                d.folders.retain(|f| !hit(f.id));
                d.ciphers
                    .iter_mut()
                    .filter(|c| hit(c.folder_id))
                    .for_each(|c| c.folder_id = None);
            }
            if let Some(o) = st.open.as_mut() {
                o.folders.retain(|f| !hit(f.id));
                o.views
                    .iter_mut()
                    .filter(|v| hit(v.folder_id))
                    .for_each(|v| v.folder_id = None);
            }
        }
        self.write_cache();
        Ok(Value::Null)
    }
}

fn totp(v: &Granted) -> Result<Value> {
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
