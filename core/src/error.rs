use serde_json::{Value, json};

/// Stable codes the UI translates. Nothing a server wrote is ever part of one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// No usable connection; the cached vault keeps working. A change was not sent.
    Offline,
    /// A change was sent and not confirmed. It may have been made, now or later.
    Unsure,
    /// The item was saved. Its collections are as they were.
    CollectionsNotChanged,
    /// The item was saved. Which collections it is in now is not known, or only some of them changed.
    CollectionsUnsure,
    /// The server's certificate or TLS version was refused.
    Tls,
    /// The address is not an allowed server address.
    BadAddress,
    /// The server answered, but not like a vault server.
    NotAVault,
    WrongPassword,
    WrongTwoFactor,
    /// The server wants a second step. Lists the provider numbers it offered.
    TwoFactorRequired(Vec<i64>),
    /// The server refused the saved session; sign-in is needed again.
    SessionEnded,
    Locked,
    NotFound,
    ReadOnly,
    /// The item asks for the master password before showing its secrets.
    Reprompt,
    /// A Krotri address in the self-hosted form. Krotri accounts never sign in with a typed password.
    KrotriAddress,
    /// The operation was overtaken by a lock or sign-out.
    Superseded,
    /// The item changed or left since the form was opened. Nothing was sent.
    Conflict,
    /// The server's Argon2id settings for the master password are missing or outside `data`'s limits.
    KdfArgon2id,
    /// The same for PBKDF2.
    KdfPbkdf2,
    /// The settings that came with the vault are not those the sign-in was made with.
    KdfContradiction,
    /// The server serves this account to newer apps only.
    AppTooOld,
    /// The answer was larger than any this app needs.
    TooLarge,
    /// The server says in so many words that this account no longer exists.
    AccountRemoved,
    /// The server says that this account was switched off.
    AccountDisabled,
    EmailNotVerified,
    /// The server wants single sign-on instead of a password.
    SsoRequired,
    TooManyRequests,
    Invalid(&'static str),
    /// Any other refusal, by its HTTP status.
    Server(u16),
    /// The offline copy could not be reached just now. It stays.
    Unavailable(&'static str),
    /// Another process of this app has the data folder.
    InUse,
    /// The data folder cannot be used safely: why, and which folder on the way to it.
    Folder {
        why: &'static str,
        path: String,
    },
    Internal(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn folder(why: &'static str, path: &std::path::Path) -> Self {
        let path = path.to_string_lossy().into_owned();
        Error::Folder { why, path }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Error::Offline => "offline",
            Error::Unsure => "unsure",
            Error::CollectionsNotChanged => "collections_not_changed",
            Error::CollectionsUnsure => "collections_unsure",
            Error::Tls => "tls",
            Error::BadAddress => "bad_address",
            Error::NotAVault => "not_a_vault",
            Error::WrongPassword => "wrong_password",
            Error::WrongTwoFactor => "wrong_two_factor",
            Error::TwoFactorRequired(_) => "two_factor_required",
            Error::SessionEnded => "session_ended",
            Error::Locked => "locked",
            Error::NotFound => "not_found",
            Error::ReadOnly => "read_only",
            Error::Reprompt => "reprompt",
            Error::KrotriAddress => "krotri_address",
            Error::Superseded => "superseded",
            Error::Conflict => "conflict",
            Error::KdfArgon2id => "kdf_argon2id",
            Error::KdfPbkdf2 => "kdf_pbkdf2",
            Error::KdfContradiction => "kdf_contradiction",
            Error::AppTooOld => "app_too_old",
            Error::TooLarge => "too_large",
            Error::AccountRemoved => "account_removed",
            Error::AccountDisabled => "account_disabled",
            Error::EmailNotVerified => "email_not_verified",
            Error::SsoRequired => "sso_required",
            Error::TooManyRequests => "too_many_requests",
            Error::Invalid(_) => "invalid",
            Error::Server(_) => "server",
            Error::Unavailable(_) => "unavailable",
            Error::InUse => "in_use",
            Error::Folder { .. } => "folder",
            Error::Internal(_) => "internal",
        }
    }

    pub fn to_json(&self) -> Value {
        let mut v = json!({ "code": self.code() });
        match self {
            Error::TwoFactorRequired(p) => v["providers"] = json!(p),
            Error::Folder { why, path } => {
                v["message"] = json!(why);
                v["path"] = json!(path);
            }
            Error::Server(status) => v["message"] = json!(status.to_string()),
            Error::Invalid(m) | Error::Unavailable(m) | Error::Internal(m) => {
                v["message"] = json!(m)
            }
            _ => {}
        }
        v
    }
}

impl From<serde_json::Error> for Error {
    // The serde message can quote input, so it is dropped.
    fn from(_: serde_json::Error) -> Self {
        Error::Internal("unexpected data")
    }
}
