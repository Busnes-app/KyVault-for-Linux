//! The server protocol: password sign-in, token refresh, sync and item writes.

use std::time::Duration;

use reqwest::{Client, Method, StatusCode, redirect::Policy};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::error::{Error, Result};

/// Sent as the protocol's client version; servers hide newer item types from older versions.
const PROTOCOL_VERSION: &str = "2026.11.0";
/// This app's own name and version. No server decides anything by it.
const USER_AGENT: &str = if cfg!(feature = "krotri") {
    concat!("Krotri-Vault-Linux/", env!("CARGO_PKG_VERSION"))
} else {
    concat!("KyVault-Linux/", env!("CARGO_PKG_VERSION"))
};
/// "Linux desktop" in the protocol's device list.
const DEVICE_TYPE: &str = "8";

/// The largest answers this app reads. A whole vault comes in one piece; everything else is small.
/// The text of a login is a few hundred bytes to a few kilobytes, so this is room for far more than
/// ten thousand of them.
pub const SYNC_LIMIT: usize = 64 * 1024 * 1024;
pub const ANSWER_LIMIT: usize = 4 * 1024 * 1024;

/// What a server said about an account that it does not serve any more. KyVault's own server says
/// neither while a session goes on: it ends the session and gives no reason.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Refused {
    /// It no longer exists.
    Removed,
    /// Somebody switched it off.
    Disabled,
}

/// Everything needed to continue a session. Lives in the desktop keyring or in memory, never in a file.
#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct Session {
    pub server: String,
    pub email: String,
    pub device_id: String,
    pub refresh_token: String,
    pub cache_key: String,
    /// Names the key in the copy that it opens.
    #[serde(default)]
    pub key_id: String,
    /// Whose offline copy the key opens, and the version written last: an older file is refused.
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub cache_version: u64,
    /// The server ended it: the copy stays, and opens only after a new sign-in.
    #[serde(default)]
    pub ended: bool,
    /// The server refused the account: the copy stays, and opens only after the server said otherwise.
    #[serde(default)]
    pub refused: Option<Refused>,
    #[serde(default)]
    pub two_factor_remember: Option<String>,
    /// The session before this one. It is kept until this one's copy is on the disk: until then the copy
    /// there is still that one's.
    #[serde(default)]
    pub old: Option<Box<Session>>,
    #[serde(skip)]
    pub access_token: Option<String>,
}

pub struct TwoFactor {
    pub provider: i64,
    pub token: String,
    pub remember: bool,
}

/// True for the hosted service's own name and everything under it. `Url` has already lowered the case,
/// split off userinfo and port, and turned international and full-width spellings into plain ASCII.
fn is_krotri(url: &Url) -> bool {
    let host = url
        .host_str()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    host == "krotri.app" || host.ends_with(".krotri.app")
}

/// Accepts an https origin (with optional path). http is accepted for loopback in test builds only.
/// The Krotri build refuses Krotri's own addresses: that password belongs in the hosted sign-in only.
/// Every request resolves its address here, so a stored session cannot get around this either.
pub fn parse_server(input: &str) -> Result<Url> {
    let input = input.trim();
    let with_scheme = if input.contains("://") {
        input.to_string()
    } else {
        format!("https://{input}")
    };
    let mut url = Url::parse(&with_scheme).map_err(|_| Error::BadAddress)?;
    if cfg!(feature = "krotri") && is_krotri(&url) {
        return Err(Error::KrotriAddress);
    }
    let loopback_http = cfg!(feature = "loopback-test")
        && url.scheme() == "http"
        && matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"));
    let host_ok = url.host_str().is_some_and(|h| !h.is_empty());
    if !(url.scheme() == "https" || loopback_http)
        || !host_ok
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(Error::BadAddress);
    }
    url.set_query(None);
    url.set_fragment(None);
    let path = format!("{}/", url.path().trim_end_matches('/'));
    url.set_path(&path);
    Ok(url)
}

pub struct Http(Client);

impl Http {
    pub fn new() -> Result<Self> {
        Self::with_tls(crate::tls::system_config()?)
    }

    /// For tests that bring their own authority. The app only uses `new`.
    pub fn with_tls(config: rustls::ClientConfig) -> Result<Self> {
        let client = Client::builder()
            .tls_backend_preconfigured(config)
            .redirect(Policy::none())
            .https_only(!cfg!(feature = "loopback-test"))
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(60))
            .user_agent(USER_AGENT)
            .build()
            .map_err(|_| Error::Tls)?;
        Ok(Self(client))
    }

    async fn send(
        &self,
        req: reqwest::RequestBuilder,
        limit: usize,
    ) -> Result<(StatusCode, Value)> {
        self.exchange(req, limit).await.map_err(|(e, _)| e)
    }

    /// An error comes with whether the server may have received the request.
    async fn exchange(
        &self,
        req: reqwest::RequestBuilder,
        limit: usize,
    ) -> std::result::Result<(StatusCode, Value), (Error, bool)> {
        let mut resp = req
            .header("Device-Type", DEVICE_TYPE)
            .header("Bitwarden-Client-Name", "desktop")
            .header("Bitwarden-Client-Version", PROTOCOL_VERSION)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| (map_transport(&e), !e.is_connect()))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err((Error::NotAVault, false));
        }
        // Counted while it arrives: the length a server announces is only a claim.
        let mut bytes = Vec::new();
        if resp.content_length().is_some_and(|n| n > limit as u64) {
            return Err((Error::TooLarge, true));
        }
        while let Some(part) = resp.chunk().await.map_err(|_| (Error::Offline, true))? {
            if bytes.len() + part.len() > limit {
                return Err((Error::TooLarge, true));
            }
            bytes.extend_from_slice(&part);
        }
        Ok((
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        ))
    }

    fn url(server: &str, path: &str) -> Result<Url> {
        parse_server(server)?
            .join(path)
            .map_err(|_| Error::BadAddress)
    }

    pub async fn prelogin(&self, server: &str, email: &str) -> Result<bitwarden_crypto::Kdf> {
        let url = Self::url(server, "identity/accounts/prelogin/password")?;
        let (status, body) = self
            .send(
                self.0.post(url).json(&json!({ "email": email })),
                ANSWER_LIMIT,
            )
            .await?;
        if status.is_success() {
            // Newer servers nest the values, older ones do not.
            let nested = body.get("kdfSettings").filter(|k| k.is_object());
            crate::data::parse_kdf(nested.unwrap_or(&body))
        } else {
            Err(plain_error(status, &body))
        }
    }

    /// Signs in and returns the new session. `hash` is the server authentication hash.
    pub async fn password_login(
        &self,
        server: &str,
        email: &str,
        hash: &str,
        device_id: &str,
        two_factor: Option<&TwoFactor>,
    ) -> Result<Session> {
        let mut form = vec![
            ("grant_type", "password".to_string()),
            ("client_id", "desktop".into()),
            ("scope", "api offline_access".into()),
            ("username", email.into()),
            ("password", hash.into()),
            ("device_identifier", device_id.into()),
            ("device_name", "linux".into()),
            ("device_type", DEVICE_TYPE.into()),
        ];
        if let Some(t) = two_factor {
            form.push(("two_factor_provider", t.provider.to_string()));
            form.push(("two_factor_token", t.token.clone()));
            form.push(("two_factor_remember", u8::from(t.remember).to_string()));
        }
        let url = Self::url(server, "identity/connect/token")?;
        let (status, body) = self
            .send(self.0.post(url).form(&form), ANSWER_LIMIT)
            .await?;
        if !status.is_success() {
            if let Some(p) = body.get("TwoFactorProviders2").and_then(Value::as_object) {
                let mut p: Vec<i64> = p.keys().filter_map(|k| k.parse().ok()).collect();
                p.sort_unstable();
                return Err(Error::TwoFactorRequired(p));
            }
            let refused_code = two_factor.is_some()
                && status == StatusCode::BAD_REQUEST
                && server_text(&body).is_some();
            if refused_code && known_error(status, &body).is_none() {
                return Err(Error::WrongTwoFactor);
            }
            return Err(plain_error(status, &body));
        }
        let text = |n: &str| body.get(n).and_then(Value::as_str).map(str::to_owned);
        Ok(Session {
            server: server.into(),
            email: email.into(),
            device_id: device_id.into(),
            refresh_token: text("refresh_token").ok_or(Error::NotAVault)?,
            access_token: Some(text("access_token").ok_or(Error::NotAVault)?),
            cache_key: crate::cache::new_key(),
            key_id: uuid::Uuid::new_v4().to_string(),
            user_id: String::new(),
            cache_version: 0,
            ended: false,
            refused: None,
            two_factor_remember: text("TwoFactorToken"),
            old: None,
        })
    }

    pub async fn send_email_code(
        &self,
        server: &str,
        email: &str,
        hash: &str,
        device_id: &str,
    ) -> Result<()> {
        let url = Self::url(server, "api/two-factor/send-email-login")?;
        let body =
            json!({ "email": email, "masterPasswordHash": hash, "deviceIdentifier": device_id });
        let (status, body) = self
            .send(self.0.post(url).json(&body), ANSWER_LIMIT)
            .await?;
        if status.is_success() {
            Ok(())
        } else {
            Err(plain_error(status, &body))
        }
    }

    /// Replaces the access token. Only a definite refusal ends the session. The usual one is
    /// `invalid_grant` and nothing else. It is the same for a session that expired, a new password, and an
    /// account that was switched off or removed, so nothing is concluded from it.
    pub async fn refresh(&self, s: &mut Session) -> Result<()> {
        let url = Self::url(&s.server, "identity/connect/token")?;
        let form = [
            ("grant_type", "refresh_token"),
            ("client_id", "desktop"),
            ("refresh_token", s.refresh_token.as_str()),
        ];
        let (status, body) = self
            .send(self.0.post(url).form(&form), ANSWER_LIMIT)
            .await?;
        if let Some(e @ (Error::AccountDisabled | Error::AppTooOld)) = known_error(status, &body) {
            return Err(e);
        }
        if status == StatusCode::UNAUTHORIZED
            || (status == StatusCode::BAD_REQUEST
                && body.get("error").and_then(Value::as_str) == Some("invalid_grant"))
        {
            return Err(Error::SessionEnded);
        }
        let token = body.get("access_token").and_then(Value::as_str);
        match token {
            Some(t) if status.is_success() => s.access_token = Some(t.into()),
            _ => return Err(plain_error(status, &body)),
        }
        if let Some(r) = body.get("refresh_token").and_then(Value::as_str) {
            s.refresh_token = r.into();
        }
        Ok(())
    }

    /// Authenticated call; refreshes once on 401. KyVault's server checks the token before it looks at the
    /// rest of a request, so after a 401 nothing was done and it can be sent again. A change that was sent
    /// and neither confirmed nor refused is `Unsure`.
    pub async fn api(
        &self,
        s: &mut Session,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value> {
        let url = Self::url(&s.server, &format!("api/{path}"))?;
        if s.access_token.is_none() {
            self.refresh(s).await?;
        }
        for attempt in 0..2 {
            let mut req = self.0.request(method.clone(), url.clone());
            req = req.bearer_auth(s.access_token.as_deref().unwrap_or_default());
            if let Some(b) = body {
                req = req.json(b);
            }
            let limit = if path.starts_with("sync") {
                SYNC_LIMIT
            } else {
                ANSWER_LIMIT
            };
            let changes = method != Method::GET;
            let (status, value) = match self.exchange(req, limit).await {
                Err((_, true)) if changes => return Err(Error::Unsure),
                answer => answer.map_err(|(e, _)| e)?,
            };
            match status {
                StatusCode::UNAUTHORIZED if attempt == 0 => self.refresh(s).await?,
                StatusCode::UNAUTHORIZED => return Err(Error::SessionEnded),
                _ if status.is_success() => return Ok(value),
                // An error in the server or on the way to it can come after the change was made.
                s if changes && (s.is_server_error() || s == StatusCode::REQUEST_TIMEOUT) => {
                    return Err(Error::Unsure);
                }
                _ => return Err(plain_error(status, &value)),
            }
        }
        Err(Error::SessionEnded)
    }
}

fn map_transport(e: &reqwest::Error) -> Error {
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(c) = cause {
        if c.is::<rustls::Error>() {
            return Error::Tls;
        }
        // An I/O error's `source()` skips the error it wraps, and TLS errors arrive wrapped twice.
        let wrapped = c
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref);
        cause = wrapped.map_or_else(|| c.source(), |w| Some(w));
    }
    Error::Offline
}

/// The refusals this app has its own words for. The server's text is compared here and goes no
/// further: it is not ours, so it is neither shown nor logged.
fn known_error(status: StatusCode, body: &Value) -> Option<Error> {
    if status == StatusCode::TOO_MANY_REQUESTS {
        return Some(Error::TooManyRequests);
    }
    let id = body.get("error").and_then(Value::as_str);
    if let Some("invalid_client_version" | "version_header_missing") = id {
        return Some(Error::AppTooOld);
    }
    let text = server_text(body)?.to_lowercase();
    [
        ("password is incorrect", Error::WrongPassword),
        // Not an organisation, which may be suspended while the account goes on.
        ("user has been disabled", Error::AccountDisabled),
        ("account has been disabled", Error::AccountDisabled),
        ("verify your email", Error::EmailNotVerified),
        ("sso sign-in is required", Error::SsoRequired),
        ("copy of this cipher is out of date", Error::Conflict),
    ]
    .into_iter()
    .find_map(|(part, e)| text.contains(part).then_some(e))
}

fn server_text(body: &Value) -> Option<&str> {
    [
        "/errorModel/message",
        "/ErrorModel/Message",
        "/message",
        "/error_description",
    ]
    .iter()
    .find_map(|p| body.pointer(p).and_then(Value::as_str))
    .filter(|m| !m.is_empty())
}

fn plain_error(status: StatusCode, body: &Value) -> Error {
    if let Some(e) = known_error(status, body) {
        return e;
    }
    // A server's own error page for programs has a code and no message.
    let refusal = body.pointer("/error/code").is_some_and(Value::is_number);
    match server_text(body) {
        _ if refusal && status.is_client_error() => Error::Server(status.as_u16()),
        Some(_) => Error::Server(status.as_u16()),
        None if status.is_server_error() => Error::Offline,
        None => Error::NotAVault,
    }
}
