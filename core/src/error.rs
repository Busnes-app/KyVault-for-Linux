use serde_json::{Value, json};

/// Stable codes the UI translates. Nothing a server wrote is ever part of one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// No usable connection; the cached vault keeps working.
    Offline,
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
    /// The server's settings for the master password are outside the limits, or contradict themselves.
    Kdf,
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
    Internal(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Error::Offline => "offline",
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
            Error::Kdf => "kdf",
            Error::TooLarge => "too_large",
            Error::AccountRemoved => "account_removed",
            Error::AccountDisabled => "account_disabled",
            Error::EmailNotVerified => "email_not_verified",
            Error::SsoRequired => "sso_required",
            Error::TooManyRequests => "too_many_requests",
            Error::Invalid(_) => "invalid",
            Error::Server(_) => "server",
            Error::Unavailable(_) => "unavailable",
            Error::Internal(_) => "internal",
        }
    }

    pub fn to_json(&self) -> Value {
        let mut v = json!({ "code": self.code() });
        match self {
            Error::TwoFactorRequired(p) => v["providers"] = json!(p),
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
