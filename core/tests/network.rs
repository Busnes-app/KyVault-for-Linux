//! Which servers the app talks to, which certificates it accepts, and what it writes to disk.

use std::path::PathBuf;

use bitwarden_crypto::{EncString, KeyEncryptable, SymmetricCryptoKey, SymmetricKeyAlgorithm};
use kyvault_core::{cache, data, error::Error, net, tls};
use serde_json::{Value, json};

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("kyvault-net-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// The least a server sends for an account. The keys open nothing; storing them needs no more.
fn sync_answer() -> Value {
    let key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
    let sealed: EncString = "x".encrypt_with_key(&key).expect("encrypts");
    json!({
        "profile": { "id": "0b9b2ba0-7a0f-4b0f-9a55-000000000001", "email": "sam@example.org", "name": "Example Club", "privateKey": sealed.to_string() },
        "userDecryption": { "masterPasswordUnlock": { "salt": "sam@example.org", "masterKeyEncryptedUserKey": sealed.to_string(),
            "kdf": { "kdfType": 0, "iterations": 600_000 } } },
    })
}

#[test]
fn only_https_servers_are_accepted() {
    for (input, want) in [
        ("vault.example.org", "https://vault.example.org/"),
        ("https://example.org/vault/", "https://example.org/vault/"),
        (
            " https://example.org:8443?x=1#y ",
            "https://example.org:8443/",
        ),
    ] {
        assert_eq!(
            net::parse_server(input).map(|u| u.to_string()),
            Ok(want.to_string())
        );
    }
    for bad in [
        "",
        "http://vault.example.org",
        "ftp://example.org",
        "https://user:pw@example.org",
        "https://",
    ] {
        assert_eq!(net::parse_server(bad), Err(Error::BadAddress), "{bad}");
    }
    #[cfg(not(feature = "loopback-test"))]
    for loopback in [
        "http://127.0.0.1:8000",
        "http://localhost",
        "http://[::1]:8000",
    ] {
        assert_eq!(
            net::parse_server(loopback),
            Err(Error::BadAddress),
            "{loopback}"
        );
    }
}

/// Every spelling of the hosted service's address, and names that only look like it.
const KROTRI: [&str; 19] = [
    "krotri.app",
    "KROTRI.App",
    "https://krotri.app/",
    "http://krotri.app",
    " krotri.app. ",
    "krotri.app:8443",
    "vault.krotri.app",
    "a.b.Krotri.APP.:443/path?x#y",
    "me@krotri.app",
    "https://me:pw@vault.krotri.app",
    "https://example.org@krotri.app",
    "https://krotri.app\\@example.org",
    "ｋｒｏｔｒｉ.app",
    "krotri。app",
    "krotri%2Eapp",
    "kro\u{ad}tri.app",
    "kro\ttri.app",
    "xn--bcher-kva.krotri.app",
    "bücher.krotri.app",
];

#[test]
fn krotri_addresses_are_refused_in_the_krotri_build_only() {
    for own in KROTRI {
        let refused = net::parse_server(own) == Err(Error::KrotriAddress);
        assert_eq!(refused, cfg!(feature = "krotri"), "{own}");
    }
    // Other people's names stay usable, and a look-alike letter shows up as what it is.
    for (other, want) in [
        ("notkrotri.app", "https://notkrotri.app/"),
        ("krotri.app.example.org", "https://krotri.app.example.org/"),
        ("krotri.apple", "https://krotri.apple/"),
        ("krotri-app.example", "https://krotri-app.example/"),
        ("example.org/krotri.app", "https://example.org/krotri.app/"),
        ("example.org?krotri.app", "https://example.org/"),
        ("krotr\u{456}.app", "https://xn--krotr-r2e.app/"),
    ] {
        assert_eq!(
            net::parse_server(other).map(|u| u.to_string()),
            Ok(want.to_string()),
            "{other}"
        );
    }
    assert_eq!(
        net::parse_server("https://krotri.app@example.org"),
        Err(Error::BadAddress)
    );
}

#[test]
fn certificate_keys_below_the_floor_are_refused() {
    for (der, ok) in [
        (&include_bytes!("certs/rsa2048.der")[..], true),
        (include_bytes!("certs/prime256v1.der"), true),
        (include_bytes!("certs/ed25519.der"), true),
        (include_bytes!("certs/rsa2047.der"), false),
        (include_bytes!("certs/rsa1024.der"), false),
        (include_bytes!("certs/secp224r1.der"), false),
        (b"not a certificate", false),
    ] {
        assert_eq!(tls::key_meets_floor(der), ok);
    }
}

#[test]
fn cache_is_sealed_private_and_bound_to_its_key() {
    use std::os::unix::fs::PermissionsExt;
    let d = dir("cache");
    let data = data::parse_sync(sync_answer()).expect("parses");
    let key = cache::new_key();
    cache::save(&d, &key, &data).expect("saves");
    let raw = std::fs::read_to_string(cache::path(&d)).expect("reads");
    assert!(!raw.contains("sam@example.org") && !raw.contains("Example Club"));
    let mode = std::fs::metadata(cache::path(&d))
        .expect("stat")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(cache::load(&d, &key).expect("loads").email, data.email);
    assert!(cache::load(&d, &cache::new_key()).is_err());
    // In the middle of the ciphertext: near a base64 end a changed letter can decode to the same bytes.
    let (head, tail) = raw.split_at(raw.len() / 2);
    let swap = if tail.starts_with('A') { "B" } else { "A" };
    std::fs::write(cache::path(&d), format!("{head}{swap}{}", &tail[1..])).expect("tampers");
    assert!(cache::load(&d, &key).is_err());
    cache::remove(&d);
    assert!(!cache::path(&d).exists());
    let _ = std::fs::remove_dir_all(&d);
}
