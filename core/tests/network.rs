//! Which servers the app talks to, which certificates it accepts, and what it writes to disk.

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use bitwarden_crypto::{EncString, Kdf, KeyEncryptable, SymmetricCryptoKey, SymmetricKeyAlgorithm};
use kyvault_core::{cache, data, error::Error, net, tls};
use rustls::pki_types::CertificateDer;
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
        "ciphers": [], "folders": [], "collections": [],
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

fn label(version: u64) -> cache::Label<'static> {
    cache::Label {
        server: "https://vault.example.org/",
        user_id: "0b9b2ba0-7a0f-4b0f-9a55-000000000001",
        version,
    }
}

#[test]
fn cache_is_sealed_private_and_bound_to_its_key() {
    use std::os::unix::fs::PermissionsExt;
    let d = dir("cache");
    let data = data::parse_sync(sync_answer(), 1).expect("parses");
    let key = cache::new_key();
    cache::save(&d, &key, label(3), &data).expect("saves");
    let raw = std::fs::read_to_string(cache::path(&d)).expect("reads");
    assert!(!raw.contains("sam@example.org") && !raw.contains("Example Club"));
    let mode = |p: &Path| std::fs::metadata(p).expect("stat").permissions().mode() & 0o777;
    assert_eq!((mode(&cache::path(&d)), mode(&d)), (0o600, 0o700));
    let (read, version) = cache::load(&d, &key, label(3)).expect("loads");
    assert_eq!((read.email, version), (data.email, 3));
    assert!(cache::load(&d, &cache::new_key(), label(3)).is_err());
    // In the middle of the ciphertext: near a base64 end a changed letter can decode to the same bytes.
    let (head, tail) = raw.split_at(raw.len() / 2);
    let swap = if tail.starts_with('A') { "B" } else { "A" };
    std::fs::write(cache::path(&d), format!("{head}{swap}{}", &tail[1..])).expect("tampers");
    assert!(cache::load(&d, &key, label(3)).is_err());
    cache::remove(&d).expect("removes");
    assert!(!cache::path(&d).exists());
    cache::remove(&d).expect("nothing left to remove");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn cache_is_bound_to_its_account_and_version() {
    let d = dir("label");
    let data = data::parse_sync(sync_answer(), 1).expect("parses");
    let key = cache::new_key();
    cache::save(&d, &key, label(3), &data).expect("saves");
    // One ahead of the keyring is what a stop between the two writes leaves behind.
    assert_eq!(cache::load(&d, &key, label(2)).expect("loads").1, 3);
    assert!(cache::load(&d, &key, label(4)).is_err(), "an older copy");
    let mut other = label(3);
    other.server = "https://other.example.org/";
    assert!(cache::load(&d, &key, other).is_err(), "another server");
    let mut other = label(3);
    other.user_id = "0b9b2ba0-7a0f-4b0f-9a55-000000000002";
    assert!(cache::load(&d, &key, other).is_err(), "another account");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn cache_follows_no_link_and_trusts_no_open_file() {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };
    let base = dir("links");
    let d = base.join("data");
    fs::create_dir_all(&d).expect("folder");
    fs::set_permissions(&d, fs::Permissions::from_mode(0o777)).expect("open to all");
    let data = data::parse_sync(sync_answer(), 1).expect("parses");
    let key = cache::new_key();
    let victim = base.join("victim");
    fs::write(&victim, "mine").expect("writes");
    symlink(&victim, d.join("vault.cache.new")).expect("links");
    symlink(&victim, cache::path(&d)).expect("links");
    cache::save(&d, &key, label(1), &data).expect("saves");
    assert_eq!(fs::read_to_string(&victim).expect("reads"), "mine");
    assert!(
        fs::symlink_metadata(cache::path(&d))
            .expect("stat")
            .is_file()
    );
    assert_eq!(
        fs::metadata(&d).expect("stat").permissions().mode() & 0o777,
        0o700
    );
    cache::load(&d, &key, label(1)).expect("loads");

    fs::set_permissions(cache::path(&d), fs::Permissions::from_mode(0o644)).expect("opens it");
    assert!(
        cache::load(&d, &key, label(1)).is_err(),
        "others could read it"
    );
    fs::set_permissions(cache::path(&d), fs::Permissions::from_mode(0o600)).expect("closes it");
    let real = base.join("elsewhere");
    fs::rename(cache::path(&d), &real).expect("moves");
    symlink(&real, cache::path(&d)).expect("links");
    assert!(
        cache::load(&d, &key, label(1)).is_err(),
        "a link was followed"
    );
    let linked = base.join("linked");
    symlink(&d, &linked).expect("links");
    assert!(
        cache::save(&linked, &key, label(1), &data).is_err(),
        "a linked folder was used"
    );

    // A folder in the file's place cannot be unlinked: said, not swallowed.
    fs::remove_file(cache::path(&d)).expect("removes");
    fs::create_dir(cache::path(&d)).expect("folder");
    assert!(cache::remove(&d).is_err());
    let _ = fs::remove_dir_all(&base);
}

fn mode(p: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).expect("mode");
}

const AWAY: Error = Error::Unavailable("cache folder");

#[test]
fn a_linked_folder_is_neither_read_nor_emptied() {
    use std::{fs, os::unix::fs::symlink};
    let base = dir("linked-folder");
    let (real, linked) = (base.join("disk/data"), base.join("linked"));
    let data = data::parse_sync(sync_answer(), 1).expect("parses");
    let key = cache::new_key();
    cache::save(&real, &key, label(1), &data).expect("saves");
    cache::allow_offline(&real).expect("allows");
    fs::write(real.join("vault.cache.new"), "left over").expect("writes");
    symlink(&real, &linked).expect("links");
    assert_eq!(cache::remove(&linked), Err(AWAY));
    assert_eq!(cache::forbid_offline(&linked), Err(AWAY));
    assert_eq!(cache::allow_offline(&linked), Err(AWAY));
    assert!(!cache::offline_allowed(&linked));
    assert_eq!(cache::load(&linked, &key, label(1)).err(), Some(AWAY));
    assert_eq!(cache::save(&linked, &key, label(2), &data), Err(AWAY));
    for name in ["vault.cache", "vault.cache.new", "vault.offline"] {
        assert!(real.join(name).exists(), "{name} went through the link");
    }
    assert!(cache::offline_allowed(&real));
    assert_eq!(cache::load(&real, &key, label(1)).expect("loads").1, 1);
    // A link to nowhere is not "nothing there".
    fs::remove_file(&linked).expect("removes");
    symlink(base.join("nowhere"), &linked).expect("links");
    assert_eq!(cache::remove(&linked), Err(AWAY));

    // Above the folder a link is the desktop's business: a home on another disk.
    symlink(base.join("disk"), base.join("home")).expect("links");
    let home = base.join("home/data");
    assert!(cache::offline_allowed(&home));
    cache::remove(&home).expect("removes");
    assert_eq!(fs::read_dir(&real).expect("lists").count(), 0);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn a_folder_that_others_can_replace_is_not_used() {
    let base = dir("parents");
    let open = base.join("open");
    let d = open.join("deeper/data");
    let data = data::parse_sync(sync_answer(), 1).expect("parses");
    let key = cache::new_key();
    cache::save(&d, &key, label(1), &data).expect("saves");
    cache::allow_offline(&d).expect("allows");
    mode(&open, 0o777);
    assert_eq!(cache::load(&d, &key, label(1)).err(), Some(AWAY));
    assert_eq!(cache::save(&d, &key, label(2), &data), Err(AWAY));
    assert_eq!(cache::remove(&d), Err(AWAY));
    assert!(!cache::offline_allowed(&d));
    // As on /tmp: everybody may add something, nobody may replace what is not theirs.
    mode(&open, 0o1777);
    assert_eq!(cache::load(&d, &key, label(1)).expect("loads").1, 1);
    cache::remove(&d).expect("removes");
    assert!(!cache::path(&d).exists());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn the_permission_to_open_offline_counts_only_when_it_is_whole() {
    use std::{fs, os::unix::fs::symlink};
    let d = dir("permission");
    let file = d.join("vault.offline");
    assert!(!cache::offline_allowed(&d));
    assert_eq!(cache::allow_offline(&d), Err(Error::NotFound));
    cache::forbid_offline(&d).expect("nothing to take back");
    let data = data::parse_sync(sync_answer(), 1).expect("parses");
    cache::save(&d, &cache::new_key(), label(1), &data).expect("saves");
    assert!(!cache::offline_allowed(&d), "a copy alone gives none");
    let allow = || {
        cache::allow_offline(&d).expect("allows");
        assert!(cache::offline_allowed(&d));
    };
    allow();
    for damaged in ["", "allowed", "allowed\n\n", "no\n"] {
        fs::write(&file, damaged).expect("writes");
        assert!(!cache::offline_allowed(&d), "{damaged:?}");
        allow();
    }
    // What others can write, and what could not be taken back later.
    for m in [0o644, 0o400] {
        mode(&file, m);
        assert!(!cache::offline_allowed(&d), "{m:o}");
        allow();
    }
    let real = d.join("elsewhere");
    fs::rename(&file, &real).expect("moves");
    symlink(&real, &file).expect("links");
    assert!(!cache::offline_allowed(&d), "a link was followed");
    allow();

    // Taking it back needs only one of the two: to write the file, or to change the folder.
    mode(&d, 0o500);
    cache::forbid_offline(&d).expect("empties it");
    mode(&d, 0o700);
    assert_eq!(fs::read(&file).expect("still there"), b"");
    allow();
    mode(&file, 0o400);
    cache::forbid_offline(&d).expect("removes it");
    assert!(!file.exists());
    fs::create_dir(&file).expect("something else in its place");
    assert!(cache::forbid_offline(&d).is_err() && !cache::offline_allowed(&d));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn key_derivation_settings_have_limits() {
    let pbkdf2 = |i: u64| data::parse_kdf(&json!({ "kdfType": 0, "iterations": i }));
    let argon2 = |i: u64, m: u64, p: u64| {
        data::parse_kdf(&json!({ "kdfType": 1, "iterations": i, "memory": m, "parallelism": p }))
    };
    for ok in [
        pbkdf2(5_000),
        pbkdf2(2_000_000),
        argon2(2, 16, 1),
        argon2(10, 1024, 16),
    ] {
        assert!(ok.is_ok(), "{ok:?}");
    }
    assert!(
        matches!(pbkdf2(600_000), Ok(Kdf::PBKDF2 { iterations }) if iterations.get() == 600_000)
    );
    for bad in [
        pbkdf2(0),
        pbkdf2(4_999),
        pbkdf2(2_000_001),
        pbkdf2(u64::MAX),
        argon2(1, 64, 4),
        argon2(11, 64, 4),
        argon2(3, 15, 4),
        argon2(3, 1025, 4),
        argon2(3, 64, 0),
        argon2(3, 64, 17),
    ] {
        assert_eq!(bad.err(), Some(Error::Kdf));
    }
    // The same rule for the settings that come with the vault.
    let mut sync = sync_answer();
    sync["userDecryption"]["masterPasswordUnlock"]["kdf"]["iterations"] = json!(4_999);
    assert_eq!(data::parse_sync(sync, 1).err(), Some(Error::Kdf));
}

/// A certificate authority and a certificate it signed, made for this run only.
struct Made {
    ca: CertificateDer<'static>,
    cert: CertificateDer<'static>,
    key: Vec<u8>,
    /// One more certificate that the server sends along.
    extra: Option<CertificateDer<'static>>,
}

fn openssl(d: &Path, args: &str) {
    let out = Command::new("openssl")
        .args(args.split(' '))
        .current_dir(d)
        .output();
    let out = out.expect("openssl is part of the SDK");
    assert!(
        out.status.success(),
        "{args}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn certificate(name: &str, algorithm: &str, host: &str) -> Made {
    let d = dir(name);
    std::fs::create_dir_all(&d).expect("folder");
    std::fs::write(
        d.join("ext"),
        format!("subjectAltName={host}\nbasicConstraints=CA:FALSE\n"),
    )
    .expect("writes");
    let ec = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes";
    openssl(
        &d,
        &format!("req -x509 {ec} -keyout ca.key -out ca.pem -days 2 -subj /CN=Test-CA"),
    );
    openssl(
        &d,
        &format!("req -new {algorithm} -nodes -keyout key.pem -out csr.pem -subj /CN=server"),
    );
    openssl(
        &d,
        "x509 -req -in csr.pem -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile ext -outform DER -out cert.der",
    );
    openssl(&d, "x509 -in ca.pem -outform DER -out ca.der");
    openssl(
        &d,
        "pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der",
    );
    let read = |n: &str| std::fs::read(d.join(n)).expect("reads");
    let made = Made {
        ca: read("ca.der").into(),
        cert: read("cert.der").into(),
        key: read("key.der"),
        extra: None,
    };
    let _ = std::fs::remove_dir_all(&d);
    made
}

const EC: &str = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1";
const HERE: &str = "IP:127.0.0.1";

/// Serves `answer` over TLS and counts the requests that got through.
fn serve(
    made: &Made,
    answer: impl Fn(&mut dyn Write) + Send + 'static,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(made.key.clone());
    let chain = std::iter::once(&made.cert).chain(&made.extra).cloned();
    let chain = chain.collect();
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(chain, key.into())
        .expect("certificate");
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
    let at = listener.local_addr().expect("address");
    let seen = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&seen);
    std::thread::spawn(move || {
        for c in listener.incoming().flatten() {
            let tls = rustls::ServerConnection::new(Arc::clone(&config)).expect("connection");
            let mut tls = rustls::StreamOwned::new(tls, c);
            if tls.read(&mut [0; 4096]).is_ok_and(|n| n > 0) {
                count.fetch_add(1, Ordering::SeqCst);
                answer(&mut tls);
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        }
    });
    (at, seen)
}

/// The same with OpenSSL's server: the library behind `serve` does not load a key this weak.
fn serve_with_openssl(made: &Made) -> (Child, SocketAddr, Arc<AtomicUsize>) {
    let d = dir("openssl");
    std::fs::create_dir_all(&d).expect("folder");
    std::fs::write(d.join("cert"), &made.cert).expect("writes");
    std::fs::write(d.join("key"), &made.key).expect("writes");
    let args = "s_server -accept 127.0.0.1:0 -cert cert -certform DER -key key -keyform DER -cipher ALL:@SECLEVEL=0";
    let mut server = Command::new("openssl")
        .args(args.split(' '))
        .current_dir(&d)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("openssl is part of the SDK");
    let mut stdin = server.stdin.take().expect("input");
    let mut lines = BufReader::new(server.stdout.take().expect("output")).split(b'\n');
    let mut next = move || lines.next().map(|l| l.expect("reads"));
    let at = loop {
        let line = next().expect("it says where it listens");
        if let Some(at) = line.strip_prefix(b"ACCEPT ") {
            break String::from_utf8_lossy(at).trim().parse().expect("address");
        }
    };
    let _ = std::fs::remove_dir_all(&d);
    let seen = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&seen);
    std::thread::spawn(move || {
        while let Some(line) = next() {
            if String::from_utf8_lossy(&line).contains("POST /") {
                count.fetch_add(1, Ordering::SeqCst);
                json_answer(&mut stdin);
                let _ = stdin.flush();
            }
        }
    });
    (server, at, seen)
}

fn json_answer(w: &mut dyn Write) {
    let body = r#"{"kdf":0,"kdfIterations":600000}"#;
    let _ = write!(
        w,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

/// What the app gets when it asks a server for its settings, trusting this one authority.
async fn ask(at: SocketAddr, trusted: &Made) -> Result<Kdf, Error> {
    let config = tls::config_with_roots([trusted.ca.clone()]).expect("config");
    let http = net::Http::with_tls(config).expect("client");
    http.prelogin(&format!("https://{at}"), "a@example.org")
        .await
}

#[tokio::test]
async fn only_a_trusted_certificate_for_the_right_name_and_with_a_strong_key_gets_a_request() {
    let good = certificate("good", EC, HERE);
    let other = certificate("other", EC, HERE);
    let (at, seen) = serve(&good, json_answer);
    assert!(ask(at, &good).await.is_ok());
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    assert_eq!(ask(at, &other).await, Err(Error::Tls), "another authority");
    assert_eq!(seen.load(Ordering::SeqCst), 1, "something was sent to it");
    let named = certificate("name", EC, "DNS:vault.example.org");
    let (at, seen) = serve(&named, json_answer);
    assert_eq!(ask(at, &named).await, Err(Error::Tls), "another name");
    assert_eq!(seen.load(Ordering::SeqCst), 0, "something was sent to it");
    // A good certificate next to a weak one that the chain does not need.
    for (extra, count) in [
        (&include_bytes!("certs/rsa2048.der")[..], 1),
        (include_bytes!("certs/rsa1024.der"), 0),
    ] {
        let mut made = certificate("extra", EC, HERE);
        made.extra = Some(extra.to_vec().into());
        let (at, seen) = serve(&made, json_answer);
        let got = ask(at, &made).await;
        assert_eq!(got.err(), (count == 0).then_some(Error::Tls));
        assert_eq!(seen.load(Ordering::SeqCst), count);
    }
    // One bit under the floor, and signed by the trusted authority.
    for (bits, count) in [(2048, 1), (2047, 0)] {
        let made = certificate("rsa", &format!("-newkey rsa:{bits}"), HERE);
        let (mut server, at, seen) = serve_with_openssl(&made);
        let got = ask(at, &made).await;
        let _ = server.kill();
        let _ = server.wait();
        assert_eq!(got.err(), (count == 0).then_some(Error::Tls), "{bits}");
        assert_eq!(seen.load(Ordering::SeqCst), count, "{bits}");
    }
}

#[tokio::test]
async fn a_redirect_is_refused_and_not_followed() {
    let made = certificate("redirect", EC, HERE);
    let (other, reached) = serve(&made, json_answer);
    for status in [301, 302, 303, 307, 308] {
        let (at, _) = serve(&made, move |w| {
            let _ = write!(
                w,
                "HTTP/1.1 {status} X\r\nLocation: https://{other}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
        });
        assert_eq!(ask(at, &made).await, Err(Error::NotAVault), "{status}");
    }
    assert_eq!(reached.load(Ordering::SeqCst), 0, "a redirect was followed");
    assert!(ask(other, &made).await.is_ok(), "the other server works");
}

#[tokio::test]
async fn an_answer_without_end_is_given_up() {
    let made = certificate("large", EC, HERE);
    let (at, _) = serve(&made, |w| {
        let _ = write!(w, "HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n");
    });
    assert_eq!(ask(at, &made).await, Err(Error::TooLarge), "announced");
    let sent = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&sent);
    let (at, _) = serve(&made, move |w| {
        let _ = write!(w, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        // Ten times the limit, so that a client without one still comes to an end.
        while count.load(Ordering::SeqCst) < 10 * net::ANSWER_LIMIT
            && w.write_all(&[b"10000\r\n".as_slice(), &[b' '; 0x10000], b"\r\n"].concat())
                .is_ok()
        {
            count.fetch_add(0x10000, Ordering::SeqCst);
        }
        let _ = w.write_all(b"0\r\n\r\n");
    });
    assert_eq!(ask(at, &made).await, Err(Error::TooLarge), "unannounced");
    assert!(sent.load(Ordering::SeqCst) < 3 * net::ANSWER_LIMIT);
}
