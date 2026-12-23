//! The server protocol: password sign-in, token refresh, sync and item writes.

use std::time::Duration;

use reqwest::{Client, Method, StatusCode, redirect::Policy};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::error::{Error, Result};

/// Sent as the protocol's client version; servers hide newer item types from older versions.
const PROTOCOL_VERSION: &str = "2026.11.0";
/// "Linux desktop" in the protocol's device list.
const DEVICE_TYPE: &str = "8";

/// Everything needed to continue a session. Lives in the desktop keyring or in memory, never in a file.
#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct Session {
    pub server: String,
    pub email: String,
    pub device_id: String,
    pub refresh_token: String,
    pub cache_key: String,
    #[serde(default)]
    pub two_factor_remember: Option<String>,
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
        let client = Client::builder()
            .tls_backend_preconfigured(crate::tls::system_config()?)
            .redirect(Policy::none())
            .https_only(!cfg!(feature = "loopback-test"))
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(60))
            .user_agent(concat!("KyVault-Linux/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| Error::Tls)?;
        Ok(Self(client))
    }

    async fn send(&self, req: reqwest::RequestBuilder) -> Result<(StatusCode, Value)> {
        let resp = req
            .header("Device-Type", DEVICE_TYPE)
            .header("Bitwarden-Client-Name", "desktop")
            .header("Bitwarden-Client-Version", PROTOCOL_VERSION)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| map_transport(&e))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(Error::NotAVault);
        }
        let bytes = resp.bytes().await.map_err(|_| Error::Offline)?;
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
            .send(self.0.post(url).json(&json!({ "email": email })))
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
        let (status, body) = self.send(self.0.post(url).form(&form)).await?;
        if !status.is_success() {
            if let Some(p) = body.get("TwoFactorProviders2").and_then(Value::as_object) {
                let mut p: Vec<i64> = p.keys().filter_map(|k| k.parse().ok()).collect();
                p.sort_unstable();
                return Err(Error::TwoFactorRequired(p));
            }
            if status == StatusCode::BAD_REQUEST && server_message(&body).is_some() {
                return Err(match two_factor {
                    Some(_) => Error::WrongTwoFactor,
                    None if is_credentials_error(&body) => Error::WrongPassword,
                    None => plain_error(status, &body),
                });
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
            two_factor_remember: text("TwoFactorToken"),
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
        let (status, body) = self.send(self.0.post(url).json(&body)).await?;
        if status.is_success() {
            Ok(())
        } else {
            Err(plain_error(status, &body))
        }
    }

    /// Replaces the access token. Only a definite refusal ends the session.
    pub async fn refresh(&self, s: &mut Session) -> Result<()> {
        let url = Self::url(&s.server, "identity/connect/token")?;
        let form = [
            ("grant_type", "refresh_token"),
            ("client_id", "desktop"),
            ("refresh_token", s.refresh_token.as_str()),
        ];
        let (status, body) = self.send(self.0.post(url).form(&form)).await?;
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

    /// Authenticated call; refreshes once on 401.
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
            let (status, value) = self.send(req).await?;
            match status {
                StatusCode::UNAUTHORIZED if attempt == 0 => self.refresh(s).await?,
                StatusCode::UNAUTHORIZED => return Err(Error::SessionEnded),
                _ if status.is_success() => return Ok(value),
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

fn server_message(body: &Value) -> Option<String> {
    [
        "/errorModel/message",
        "/ErrorModel/Message",
        "/message",
        "/error_description",
    ]
    .iter()
    .find_map(|p| body.pointer(p).and_then(Value::as_str))
    .filter(|m| !m.is_empty())
    .map(|m| m.chars().take(300).collect())
}

fn is_credentials_error(body: &Value) -> bool {
    server_message(body).is_some_and(|m| m.to_lowercase().contains("password is incorrect"))
}

fn plain_error(status: StatusCode, body: &Value) -> Error {
    match server_message(body) {
        Some(m) => Error::Server(m),
        None if status.is_server_error() => Error::Offline,
        None => Error::NotAVault,
    }
}
