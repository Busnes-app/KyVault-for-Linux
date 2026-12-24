//! Maps decrypted items to the shapes the UI uses. Secrets are never part of `summary` or
//! `detail`; the UI asks for each one by name through `secret`.

use bitwarden_vault::{
    CardView, CipherRepromptType, CipherType, CipherView, FieldType, FieldView, IdentityView,
    LoginUriView, LoginView, PasswordHistoryView, SecureNoteType, SecureNoteView,
};
use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};

use crate::error::{Error, Result};

const HISTORY_LIMIT: usize = 5;

pub const IDENTITY_FIELDS: [&str; 18] = [
    "title",
    "firstName",
    "middleName",
    "lastName",
    "username",
    "company",
    "ssn",
    "passportNumber",
    "licenseNumber",
    "email",
    "phone",
    "address1",
    "address2",
    "address3",
    "city",
    "state",
    "postalCode",
    "country",
];
const IDENTITY_SECRETS: [&str; 3] = ["ssn", "passportNumber", "licenseNumber"];

fn kind(t: CipherType) -> &'static str {
    match t {
        CipherType::Login => "login",
        CipherType::SecureNote => "note",
        CipherType::Card => "card",
        CipherType::Identity => "identity",
        CipherType::SshKey => "sshkey",
        _ => "other",
    }
}

fn identity_slot<'a>(i: &'a mut IdentityView, name: &str) -> Option<&'a mut Option<String>> {
    Some(match name {
        "title" => &mut i.title,
        "firstName" => &mut i.first_name,
        "middleName" => &mut i.middle_name,
        "lastName" => &mut i.last_name,
        "username" => &mut i.username,
        "company" => &mut i.company,
        "ssn" => &mut i.ssn,
        "passportNumber" => &mut i.passport_number,
        "licenseNumber" => &mut i.license_number,
        "email" => &mut i.email,
        "phone" => &mut i.phone,
        "address1" => &mut i.address1,
        "address2" => &mut i.address2,
        "address3" => &mut i.address3,
        "city" => &mut i.city,
        "state" => &mut i.state,
        "postalCode" => &mut i.postal_code,
        "country" => &mut i.country,
        _ => return None,
    })
}

fn card_slot<'a>(c: &'a mut CardView, name: &str) -> Option<&'a mut Option<String>> {
    Some(match name {
        "cardholderName" => &mut c.cardholder_name,
        "brand" => &mut c.brand,
        "number" => &mut c.number,
        "expMonth" => &mut c.exp_month,
        "expYear" => &mut c.exp_year,
        "code" => &mut c.code,
        _ => return None,
    })
}

fn filled(s: &Option<String>) -> Option<&str> {
    s.as_deref().filter(|s| !s.is_empty())
}

/// Host of the first web address, used as a subtitle and search term. No icon is ever fetched.
fn host(uri: &str) -> String {
    let full = if uri.contains("://") {
        uri.to_string()
    } else {
        format!("https://{uri}")
    };
    url::Url::parse(&full)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default()
}

pub fn summary(v: &CipherView) -> Value {
    let uris = || {
        v.login
            .iter()
            .flat_map(|l| l.uris.iter().flatten())
            .filter_map(|u| u.uri.as_deref())
    };
    let subtitle = match v.r#type {
        CipherType::Login => v
            .login
            .as_ref()
            .and_then(|l| filled(&l.username).map(str::to_owned))
            .or_else(|| uris().next().map(host))
            .unwrap_or_default(),
        CipherType::Card => v.card.as_ref().map(card_subtitle).unwrap_or_default(),
        CipherType::Identity => v
            .identity
            .as_ref()
            .map(|i| {
                [filled(&i.first_name), filled(&i.last_name)]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default(),
        _ => String::new(),
    };
    json!({
        "id": v.id.map(|i| i.to_string()),
        "type": kind(v.r#type),
        "name": v.name,
        "subtitle": subtitle,
        "favorite": v.favorite,
        "organizationId": v.organization_id.map(|i| i.to_string()),
        "folderId": v.folder_id.map(|i| i.to_string()),
        "collectionIds": v.collection_ids.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "trashed": v.deleted_date.is_some(),
        "archived": v.archived_date.is_some(),
        "hasTotp": v.login.as_ref().is_some_and(|l| filled(&l.totp).is_some()),
        "hasPassword": v.view_password && v.login.as_ref().is_some_and(|l| filled(&l.password).is_some()),
        "reprompt": v.reprompt == CipherRepromptType::Password,
    })
}

fn card_subtitle(c: &CardView) -> String {
    let last4 = filled(&c.number).map(|n| {
        let d: Vec<char> = n.chars().filter(char::is_ascii_digit).collect();
        d[d.len().saturating_sub(4)..].iter().collect::<String>()
    });
    match (filled(&c.brand), last4) {
        (Some(b), Some(l)) => format!("{b}, *{l}"),
        (Some(b), None) => b.into(),
        (None, Some(l)) => format!("*{l}"),
        _ => String::new(),
    }
}

/// Text searched by the list: name, subtitle, web addresses and notes. A search that finds an item says
/// something about its text, so a protected one is found only by what its row shows, until `granted`.
pub fn search_text(v: &CipherView, granted: bool) -> String {
    let mut t = format!(
        "{}\n{}",
        v.name,
        summary(v)["subtitle"].as_str().unwrap_or_default()
    );
    if asks_first(v) && !granted {
        return t.to_lowercase();
    }
    for u in v
        .login
        .iter()
        .flat_map(|l| l.uris.iter().flatten())
        .filter_map(|u| u.uri.as_deref())
    {
        t.push('\n');
        t.push_str(u);
    }
    if let Some(n) = &v.notes {
        t.push('\n');
        t.push_str(n);
    }
    t.to_lowercase()
}

/// Which version of an item a page or form shows. A command about the item brings it back, and is
/// refused when the item changed since. The date alone is not enough: folder, favourite and
/// collections change without it.
pub fn base(v: &CipherView) -> String {
    let mut collections: Vec<_> = v.collection_ids.iter().map(ToString::to_string).collect();
    collections.sort();
    json!([
        v.revision_date,
        v.deleted_date,
        v.archived_date,
        v.favorite,
        v.folder_id.map(|i| i.to_string()),
        collections
    ])
    .to_string()
}

/// Everything the detail page shows. Secret values are replaced by `has…` flags.
///
/// An item with master password reprompt shows only its list row until the password was given. The
/// official web vault and browser extension ask before they open such an item at all.
pub fn detail(v: &CipherView, granted: bool) -> Value {
    let mut d = summary(v);
    let m = d.as_object_mut().expect("summary is an object");
    // May be changed or deleted. The form needs `viewPassword` as well.
    m.insert("editable".into(), json!(v.edit && v.deleted_date.is_none()));
    m.insert("viewPassword".into(), json!(v.view_password));
    m.insert("base".into(), json!(base(v)));
    let closed = asks_first(v) && !granted;
    m.insert("needsReprompt".into(), json!(closed));
    if closed {
        return d;
    }
    m.insert("created".into(), json!(v.creation_date));
    m.insert("updated".into(), json!(v.revision_date));
    m.insert(
        "attachments".into(),
        json!(v.attachments.as_ref().map_or(0, Vec::len)),
    );
    m.insert(
        "notes".into(),
        json!(v.notes.as_deref().unwrap_or_default()),
    );
    if let Some(l) = &v.login {
        m.insert("username".into(), json!(l.username));
        m.insert(
            "uris".into(),
            json!(
                l.uris
                    .iter()
                    .flatten()
                    .filter_map(|u| u.uri.clone())
                    .collect::<Vec<_>>()
            ),
        );
        m.insert(
            "passkeys".into(),
            json!(l.fido2_credentials.as_ref().map_or(0, Vec::len)),
        );
        m.insert("passwordUpdated".into(), json!(l.password_revision_date));
        m.insert(
            "historyCount".into(),
            json!(v.password_history.as_ref().map_or(0, Vec::len)),
        );
    }
    if let Some(c) = &v.card {
        m.insert(
            "card".into(),
            json!({ "cardholderName": c.cardholder_name, "brand": c.brand, "expMonth": c.exp_month,
                    "expYear": c.exp_year, "hasNumber": filled(&c.number).is_some(), "hasCode": filled(&c.code).is_some() }),
        );
    }
    if let Some(i) = &v.identity {
        let mut i = i.clone();
        let rows: Vec<Value> = IDENTITY_FIELDS
            .iter()
            .filter_map(|f| {
                let value = identity_slot(&mut i, f)?.clone().filter(|s| !s.is_empty())?;
                let secret = IDENTITY_SECRETS.contains(f);
                Some(json!({ "field": f, "secret": secret, "value": if secret { String::new() } else { value } }))
            })
            .collect();
        m.insert("identity".into(), json!(rows));
    }
    if let Some(k) = &v.ssh_key {
        m.insert(
            "sshKey".into(),
            json!({ "publicKey": k.public_key, "fingerprint": k.fingerprint }),
        );
    }
    let fields: Vec<Value> = v
        .fields
        .iter()
        .flatten()
        .map(|f| {
            let hidden = f.r#type == FieldType::Hidden;
            json!({ "name": f.name, "type": f.r#type as u8, "secret": hidden,
                    "value": if hidden { "" } else { f.value.as_deref().unwrap_or_default() } })
        })
        .collect();
    m.insert("fields".into(), json!(fields));
    d
}

/// The item asks for the master password before it shows more than its list row.
fn asks_first(v: &CipherView) -> bool {
    v.reprompt == CipherRepromptType::Password
}

/// An item whose secrets may be handed out: it does not ask for the master password, or that was given.
/// `secret` and `form` take nothing else, so no caller can forget to ask.
pub struct Granted<'a>(&'a CipherView);

impl<'a> Granted<'a> {
    pub fn new(v: &'a CipherView, given: bool) -> Result<Self> {
        if asks_first(v) && !given {
            return Err(Error::Reprompt);
        }
        Ok(Self(v))
    }
}

impl std::ops::Deref for Granted<'_> {
    type Target = CipherView;

    fn deref(&self) -> &CipherView {
        self.0
    }
}

/// One secret by name: `password`, `number`, `code`, an identity field, `privateKey`,
/// `field:<index>` or `history:<index>`.
pub fn secret(v: &Granted, name: &str) -> Result<String> {
    if matches!(name, "password" | "totp")
        || name.starts_with("history:")
        || name.starts_with("field:")
    {
        // Organisation members may be allowed to use but not see a password.
        if !v.view_password {
            return Err(Error::ReadOnly);
        }
    }
    let index = |prefix: &str| {
        name.strip_prefix(prefix)
            .and_then(|i| i.parse::<usize>().ok())
    };
    let value = if let Some(i) = index("field:") {
        v.fields
            .as_ref()
            .and_then(|f| f.get(i))
            .and_then(|f| f.value.clone())
    } else if let Some(i) = index("history:") {
        v.password_history
            .as_ref()
            .and_then(|h| h.get(i))
            .map(|h| h.password.clone())
    } else {
        match name {
            "username" => v.login.as_ref().and_then(|l| l.username.clone()),
            "password" => v.login.as_ref().and_then(|l| l.password.clone()),
            "notes" => v.notes.clone(),
            "privateKey" => v.ssh_key.as_ref().map(|k| k.private_key.clone()),
            _ => v
                .card
                .clone()
                .and_then(|mut c| card_slot(&mut c, name).and_then(|s| s.take()))
                .or_else(|| {
                    v.identity
                        .clone()
                        .and_then(|mut i| identity_slot(&mut i, name).and_then(|s| s.take()))
                }),
        }
    };
    value.filter(|s| !s.is_empty()).ok_or(Error::NotFound)
}

/// The full editable form, secrets included. Only handed out for an editor the user opened, and never for
/// an item whose password this member may use but not see: the form would show it.
///
/// What the form cannot change goes with the entry it belongs to: the match rule of an address and the
/// target of a linked field. So nothing has to be found again by its text.
pub fn form(v: &Granted) -> Result<Value> {
    if !v.view_password {
        return Err(Error::ReadOnly);
    }
    let mut f = json!({
        "id": v.id.map(|i| i.to_string()),
        "base": base(v),
        "type": kind(v.r#type),
        "name": v.name,
        "notes": v.notes.as_deref().unwrap_or_default(),
        "favorite": v.favorite,
        "reprompt": v.reprompt == CipherRepromptType::Password,
        "folderId": v.folder_id.map(|i| i.to_string()).unwrap_or_default(),
        "organizationId": v.organization_id.map(|i| i.to_string()).unwrap_or_default(),
        "collectionIds": v.collection_ids.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "fields": v.fields.iter().flatten().map(|f| json!({
            "name": f.name.as_deref().unwrap_or_default(), "value": f.value.as_deref().unwrap_or_default(),
            "type": f.r#type as u8, "linkedId": f.linked_id })).collect::<Vec<_>>(),
    });
    let m = f.as_object_mut().expect("form is an object");
    if let Some(l) = &v.login {
        m.insert("login".into(), json!({
            "username": l.username.as_deref().unwrap_or_default(),
            "password": l.password.as_deref().unwrap_or_default(),
            "totp": l.totp.as_deref().unwrap_or_default(),
            "uris": l.uris.iter().flatten().map(|u| json!({
                "uri": u.uri.as_deref().unwrap_or_default(), "match": u.r#match })).collect::<Vec<_>>(),
        }));
    }
    if let Some(mut c) = v.card.clone() {
        let mut o = Map::new();
        for n in [
            "cardholderName",
            "brand",
            "number",
            "expMonth",
            "expYear",
            "code",
        ] {
            o.insert(
                n.into(),
                json!(
                    card_slot(&mut c, n)
                        .and_then(|s| s.take())
                        .unwrap_or_default()
                ),
            );
        }
        m.insert("card".into(), Value::Object(o));
    }
    if let Some(mut i) = v.identity.clone() {
        let mut o = Map::new();
        for n in IDENTITY_FIELDS {
            o.insert(
                n.into(),
                json!(
                    identity_slot(&mut i, n)
                        .and_then(|s| s.take())
                        .unwrap_or_default()
                ),
            );
        }
        m.insert("identity".into(), Value::Object(o));
    }
    Ok(f)
}

pub fn blank(kind: &str, now: DateTime<Utc>) -> Result<CipherView> {
    let r#type = match kind {
        "login" => CipherType::Login,
        "note" => CipherType::SecureNote,
        "card" => CipherType::Card,
        "identity" => CipherType::Identity,
        _ => return Err(Error::Invalid("type")),
    };
    Ok(CipherView {
        id: None,
        organization_id: None,
        folder_id: None,
        collection_ids: vec![],
        key: None,
        name: String::new(),
        notes: None,
        r#type,
        login: (r#type == CipherType::Login).then(|| LoginView {
            username: None,
            password: None,
            password_revision_date: None,
            uris: None,
            totp: None,
            autofill_on_page_load: None,
            http_authentication_enabled: None,
            fido2_credentials: None,
        }),
        identity: (r#type == CipherType::Identity).then(|| IdentityView {
            title: None,
            first_name: None,
            middle_name: None,
            last_name: None,
            address1: None,
            address2: None,
            address3: None,
            city: None,
            state: None,
            postal_code: None,
            country: None,
            company: None,
            email: None,
            phone: None,
            ssn: None,
            username: None,
            passport_number: None,
            license_number: None,
        }),
        card: (r#type == CipherType::Card).then(|| CardView {
            cardholder_name: None,
            exp_month: None,
            exp_year: None,
            code: None,
            brand: None,
            number: None,
        }),
        secure_note: (r#type == CipherType::SecureNote).then_some(SecureNoteView {
            r#type: SecureNoteType::Generic,
        }),
        ssh_key: None,
        bank_account: None,
        drivers_license: None,
        passport: None,
        favorite: false,
        reprompt: CipherRepromptType::None,
        organization_use_totp: false,
        edit: true,
        permissions: None,
        view_password: true,
        local_data: None,
        attachments: None,
        attachment_decryption_failures: None,
        fields: None,
        password_history: None,
        creation_date: now,
        deleted_date: None,
        revision_date: now,
        archived_date: None,
        partial: false,
    })
}

/// Applies an edited form to an item. Anything the form does not mention (passkeys, attachments) is kept.
/// Addresses and fields are taken as the form has them, with their match rules and targets. One that cannot
/// be read is an error: leaving it or its rule out would change the item in silence.
pub fn apply(v: &mut CipherView, f: &Value, now: DateTime<Utc>) -> Result<()> {
    if !v.view_password {
        return Err(Error::ReadOnly);
    }
    let text = |v: &Value, n: &str| v.get(n).and_then(Value::as_str).map(str::to_owned);
    let some = |s: String| Some(s).filter(|s| !s.is_empty());
    if let Some(name) = text(f, "name") {
        v.name = name.trim().to_owned();
    }
    if v.name.is_empty() {
        return Err(Error::Invalid("name"));
    }
    if let Some(n) = text(f, "notes") {
        v.notes = some(n);
    }
    if let Some(b) = f.get("favorite").and_then(Value::as_bool) {
        v.favorite = b;
    }
    if let Some(b) = f.get("reprompt").and_then(Value::as_bool) {
        v.reprompt = if b {
            CipherRepromptType::Password
        } else {
            CipherRepromptType::None
        };
    }
    if let Some(id) = text(f, "folderId") {
        v.folder_id = if id.is_empty() {
            None
        } else {
            Some(id.parse().map_err(|_| Error::Invalid("folder"))?)
        };
    }
    if let (Some(l), Some(n)) = (v.login.as_mut(), f.get("login")) {
        if let Some(u) = text(n, "username") {
            l.username = some(u);
        }
        if let Some(t) = text(n, "totp") {
            let t = t.trim().to_owned();
            if !t.is_empty() {
                // The SDK drops characters it does not know, which would turn a typo into a wrong code.
                let uri = t.contains("://");
                if !uri
                    && !t.chars().all(|c| {
                        c.is_ascii_alphabetic() || ('2'..='7').contains(&c) || " -=".contains(c)
                    })
                {
                    return Err(Error::Invalid("totp"));
                }
                bitwarden_vault::generate_totp(t.clone(), None)
                    .map_err(|_| Error::Invalid("totp"))?;
            }
            l.totp = some(t);
        }
        if let Some(p) = text(n, "password") {
            let new = some(p);
            if new != l.password {
                if let Some(old) = l.password.take().filter(|_| v.id.is_some()) {
                    let h = v.password_history.get_or_insert_default();
                    h.insert(
                        0,
                        PasswordHistoryView {
                            password: old,
                            last_used_date: now,
                        },
                    );
                    h.truncate(HISTORY_LIMIT);
                    l.password_revision_date = Some(now);
                }
                l.password = new;
            }
        }
        if let Some(uris) = n.get("uris").and_then(Value::as_array) {
            let bad = || Error::Invalid("uri");
            let mut new = vec![];
            for u in uris {
                let uri = text(u, "uri").ok_or_else(bad)?.trim().to_owned();
                // `null` is the account's default rule.
                let rule = u.get("match").cloned().ok_or_else(bad)?;
                let r#match = serde_json::from_value(rule).map_err(|_| bad())?;
                if !uri.is_empty() {
                    new.push(LoginUriView {
                        uri: Some(uri),
                        r#match,
                        uri_checksum: None,
                    });
                }
            }
            l.uris = Some(new).filter(|n| !n.is_empty());
        }
    }
    if let (Some(c), Some(n)) = (v.card.as_mut(), f.get("card").and_then(Value::as_object)) {
        for (k, val) in n {
            if let (Some(slot), Some(s)) = (card_slot(c, k), val.as_str()) {
                *slot = some(s.trim().to_owned());
            }
        }
    }
    if let (Some(i), Some(n)) = (
        v.identity.as_mut(),
        f.get("identity").and_then(Value::as_object),
    ) {
        for (k, val) in n {
            if let (Some(slot), Some(s)) = (identity_slot(i, k), val.as_str()) {
                *slot = some(s.trim().to_owned());
            }
        }
    }
    if let Some(fields) = f.get("fields").and_then(Value::as_array) {
        let bad = || Error::Invalid("field");
        let mut new = vec![];
        for n in fields {
            let name = text(n, "name").unwrap_or_default();
            let value = text(n, "value").unwrap_or_default();
            let kind = (n.get("type").and_then(Value::as_u64)).and_then(|t| u8::try_from(t).ok());
            let r#type = FieldType::try_from(kind.ok_or_else(bad)?).map_err(|_| bad())?;
            let linked = n.get("linkedId").cloned().unwrap_or_default();
            let linked_id = serde_json::from_value(linked).map_err(|_| bad())?;
            // A linked field without its target would point nowhere.
            if (r#type == FieldType::Linked) != Option::is_some(&linked_id) {
                return Err(bad());
            }
            if !name.is_empty() || !value.is_empty() || r#type == FieldType::Linked {
                new.push(FieldView {
                    name: some(name),
                    value: some(value),
                    r#type,
                    linked_id,
                });
            }
        }
        v.fields = Some(new).filter(|n| !n.is_empty());
    }
    Ok(())
}
