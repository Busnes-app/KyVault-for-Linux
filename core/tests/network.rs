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
use kyvault_core::{
    cache::{self, Store},
    data,
    error::Error,
    folder, net, tls,
};
use reqwest::Method;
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
        key_id: "one",
        server: "https://vault.example.org/",
        user_id: "0b9b2ba0-7a0f-4b0f-9a55-000000000001",
        version,
    }
}

#[test]
fn cache_is_sealed_private_and_bound_to_its_key() {
    use std::os::unix::fs::PermissionsExt;
    let d = dir("cache");
    let store = Store::open(&d).expect("opens");
    let data = data::parse_sync(sync_answer(), 1).expect("parses");
    let key = cache::new_key();
    store.save(&key, label(3), &data).expect("saves");
    let raw = std::fs::read_to_string(cache::path(&d)).expect("reads");
    assert!(!raw.contains("sam@example.org") && !raw.contains("Example Club"));
    let mode = |p: &Path| std::fs::metadata(p).expect("stat").permissions().mode() & 0o777;
    assert_eq!((mode(&cache::path(&d)), mode(&d)), (0o600, 0o700));
    let (read, version) = store.load(&key, label(3)).expect("loads");
    assert_eq!((read.email, version), (data.email, 3));
    assert!(store.load(&cache::new_key(), label(3)).is_err());
    // In the middle of the ciphertext: near a base64 end a changed letter can decode to the same bytes.
    let (head, tail) = raw.split_at(raw.len() / 2);
    let swap = if tail.starts_with('A') { "B" } else { "A" };
    std::fs::write(cache::path(&d), format!("{head}{swap}{}", &tail[1..])).expect("tampers");
    assert!(store.load(&key, label(3)).is_err());
    store.remove().expect("removes");
    assert!(!cache::path(&d).exists());
    store.remove().expect("nothing left to remove");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn cache_is_bound_to_its_account_and_version() {
    let d = dir("label");
    let store = Store::open(&d).expect("opens");
    let data = data::parse_sync(sync_answer(), 1).expect("parses");
    let key = cache::new_key();
    store.save(&key, label(3), &data).expect("saves");
    // One ahead of the keyring is what a stop between the two writes leaves behind.
    assert_eq!(store.load(&key, label(2)).expect("loads").1, 3);
    assert!(store.load(&key, label(4)).is_err(), "an older copy");
    let mut other = label(3);
    other.server = "https://other.example.org/";
    assert!(store.load(&key, other).is_err(), "another server");
    let mut other = label(3);
    other.user_id = "0b9b2ba0-7a0f-4b0f-9a55-000000000002";
    assert!(store.load(&key, other).is_err(), "another account");
    let mut other = label(3);
    other.key_id = "two";
    assert!(store.load(&key, other).is_err(), "another key's name");
    // The name on the outside is only there to choose by. The sealed one counts.
    assert_eq!(store.key_id(), Ok("one".to_owned()));
    let text = std::fs::read_to_string(cache::path(&d)).expect("reads");
    std::fs::write(cache::path(&d), text.replacen("one", "two", 1)).expect("writes");
    assert_eq!(store.key_id(), Ok("two".to_owned()));
    assert!(store.load(&key, other).is_err() && store.load(&key, label(3)).is_err());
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
    let store = Store::open(&d).expect("opens");
    let data = data::parse_sync(sync_answer(), 1).expect("parses");
    let key = cache::new_key();
    let victim = base.join("victim");
    fs::write(&victim, "mine").expect("writes");
    symlink(&victim, d.join("vault.cache.new")).expect("links");
    symlink(&victim, cache::path(&d)).expect("links");
    store.save(&key, label(1), &data).expect("saves");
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
    store.load(&key, label(1)).expect("loads");

    fs::set_permissions(cache::path(&d), fs::Permissions::from_mode(0o644)).expect("opens it");
    assert!(store.load(&key, label(1)).is_err(), "others could read it");
    fs::set_permissions(cache::path(&d), fs::Permissions::from_mode(0o600)).expect("closes it");
    let real = base.join("elsewhere");
    fs::rename(cache::path(&d), &real).expect("moves");
    symlink(&real, cache::path(&d)).expect("links");
    assert!(store.load(&key, label(1)).is_err(), "a link was followed");
    let linked = base.join("linked");
    symlink(&d, &linked).expect("links");
    assert_eq!(why(&linked), "link", "a linked folder was used");

    // A folder in the file's place cannot be unlinked: said, not swallowed.
    fs::remove_file(cache::path(&d)).expect("removes");
    fs::create_dir(cache::path(&d)).expect("folder");
    assert!(store.remove().is_err());
    let _ = fs::remove_dir_all(&base);
}

fn mode(p: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).expect("mode");
}

/// Why a folder is not used.
fn why(d: &Path) -> String {
    match Store::open(d).err() {
        Some(Error::Folder { why, .. }) => why.to_owned(),
        other => format!("{other:?}"),
    }
}

/// What is in a folder, apart from the lock.
fn content(d: &Path) -> Vec<String> {
    let entries = std::fs::read_dir(d).expect("lists").flatten();
    let mut names: Vec<_> = entries
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n != "vault.lock")
        .collect();
    names.sort();
    names
}

#[test]
fn a_linked_folder_is_not_used_but_a_linked_home_is() {
    use std::{fs, os::unix::fs::symlink};
    let base = dir("linked-folder");
    let (real, linked) = (base.join("disk/data"), base.join("linked"));
    let data = data::parse_sync(sync_answer(), 1).expect("parses");
    let key = cache::new_key();
    let store = Store::open(&real).expect("opens");
    store.save(&key, label(1), &data).expect("saves");
    drop(store);
    symlink(&real, &linked).expect("links");
    assert_eq!(why(&linked), "link");
    // A link to nowhere is not "nothing there", and nothing is made at its other end.
    fs::remove_file(&linked).expect("removes");
    symlink(base.join("nowhere"), &linked).expect("links");
    assert_eq!(why(&linked), "link");
    assert_eq!(why(&linked.join("data")), "unusable");
    assert!(!base.join("nowhere").exists());

    // Above the folder a link is the desktop's business: a home on another disk.
    for (name, to) in [
        ("home", base.join("disk")),
        ("relative", "disk".into()),
        ("again", "home/../disk".into()),
    ] {
        symlink(to, base.join(name)).expect("links");
        let store = again(&base.join(name).join("data"));
        assert_eq!(store.load(&key, label(1)).expect("loads").1, 1, "{name}");
        // What is missing after the link is made.
        Store::open(&base.join(name).join("new").join(name)).expect("makes it");
    }
    symlink("loop", base.join("loop")).expect("links");
    assert_eq!(why(&base.join("loop/data")), "link");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn a_folder_that_others_can_replace_is_not_used() {
    let base = dir("parents");
    let open = base.join("open");
    let d = open.join("deeper/data");
    let data = data::parse_sync(sync_answer(), 1).expect("parses");
    let key = cache::new_key();
    let store = Store::open(&d).expect("opens");
    store.save(&key, label(1), &data).expect("saves");
    for (m, no) in [(0o777, "open_to_all"), (0o707, "open_to_all")] {
        mode(&open, m);
        // Also when it changes while the app runs.
        assert!(store.save(&key, label(2), &data).is_err());
        assert_eq!(why(&d), no);
    }
    // As on /tmp: everybody may add something, nobody may replace what is not theirs.
    mode(&open, 0o1777);
    store.save(&key, label(2), &data).expect("saves");
    drop(store);
    let store = again(&d);
    assert_eq!(store.load(&key, label(1)).expect("loads").1, 2);
    drop(store);

    // A link that leads through such a folder is no better than the folder.
    mode(&open, 0o777);
    std::os::unix::fs::symlink(&open, base.join("link")).expect("links");
    assert_eq!(why(&base.join("link/deeper/data")), "open_to_all");

    // Open to a group: only when the system's own lists show that nobody else is in it.
    mode(&open, 0o775);
    let m = std::os::unix::fs::MetadataExt::gid(&std::fs::metadata(&open).expect("stat"));
    let ids = std::fs::read_to_string("/proc/self/uid_map").expect("reads");
    let sandbox = !ids
        .lines()
        .any(|l| l.split_whitespace().next() == Some("0"));
    let alone = !sandbox && folder::only_mine(m, folder::me(), Path::new("/"));
    let want = if alone { "None" } else { "open_to_group" };
    assert_eq!(why(&d), want);
    mode(&open, 0o755);
    assert_eq!(why(&d), "None");
    let _ = std::fs::remove_dir_all(&base);
}

/// An access list can give rights to people that no group names, and it looks like group write. So a
/// private group is no help then.
#[test]
fn an_access_list_is_noticed() {
    use kyvault_core::folder::{has_acl, me, replaceable};
    use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
    let d = dir("acl");
    std::fs::create_dir_all(&d).expect("folder");
    let f = std::fs::File::open(&d).expect("opens");
    assert!(!has_acl(&f));
    // A system where nobody else is in the folder's group.
    mode(&d, 0o775);
    let gid = f.metadata().expect("stat").gid();
    let lists = dir("acl-lists");
    std::fs::create_dir_all(lists.join("etc")).expect("folder");
    for (file, text) in [
        (
            "passwd",
            format!("tom:x:{}:{gid}::/home/tom:/bin/sh\n", me()),
        ),
        ("group", format!("tom:x:{gid}:\n")),
        ("nsswitch.conf", "passwd: files\ngroup: files\n".to_owned()),
    ] {
        std::fs::write(lists.join("etc").join(file), text).expect("writes");
    }
    let why = |lists| replaceable(&f, &f.metadata().expect("stat"), lists);
    assert_eq!(why(Some(&*lists)), None);
    assert_eq!(why(None), Some("open_to_group"));
    // The kernel's own layout: a version, then kind, rights and ID of each entry.
    let mut list = 2_u32.to_le_bytes().to_vec();
    let none = u32::MAX;
    for (kind, rights, id) in [
        (1_u16, 7_u16, none),
        (2, 7, me()),
        (4, 0, none),
        (16, 7, none),
        (32, 0, none),
    ] {
        list.extend(kind.to_le_bytes());
        list.extend(rights.to_le_bytes());
        list.extend(id.to_le_bytes());
    }
    // SAFETY: the descriptor is open, the name ends with NUL, and the list is that long.
    let done = unsafe {
        libc::fsetxattr(
            f.as_raw_fd(),
            c"system.posix_acl_access".as_ptr(),
            list.as_ptr().cast(),
            list.len(),
            0,
        )
    };
    let e = std::io::Error::last_os_error();
    if done != 0 && e.raw_os_error() == Some(libc::EOPNOTSUPP) {
        eprintln!("this disk has no access lists");
    } else {
        assert_eq!(done, 0, "{e}");
        assert!(has_acl(&f));
        assert_eq!(why(Some(&*lists)), Some("open_to_group"));
    }
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&lists);
}

#[test]
fn a_folder_taken_away_while_the_app_runs_gets_nothing_more() {
    let base = dir("moved");
    let d = base.join("data");
    let data = data::parse_sync(sync_answer(), 1).expect("parses");
    let key = cache::new_key();
    let store = Store::open(&d).expect("opens");
    store.save(&key, label(1), &data).expect("saves");
    std::fs::rename(&d, base.join("elsewhere")).expect("moves");
    let away = Err(Error::Unavailable("cache folder"));
    assert_eq!(store.save(&key, label(2), &data), away);
    let second = Store::open(&d).expect("another folder has another lock");
    assert_eq!(store.save(&key, label(2), &data), away);
    assert_eq!(content(&d), Vec::<String>::new());
    drop(second);
    std::fs::remove_dir_all(&d).expect("removes");
    std::fs::rename(base.join("elsewhere"), &d).expect("moves back");
    store.save(&key, label(2), &data).expect("saves");
    // The same with the lock's own file.
    std::fs::remove_file(d.join("vault.lock")).expect("removes");
    assert_eq!(store.save(&key, label(3), &data), away);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_group_is_private_only_when_the_lists_can_say_so() {
    let root = dir("group");
    let put = |name: &str, text: &str| {
        let p = root.join(name);
        std::fs::create_dir_all(p.parent().expect("folder")).expect("folder");
        std::fs::write(p, text).expect("writes");
    };
    let users = "root:x:0:0::/root:/bin/sh\ntom:x:1000:1000::/home/tom:/bin/sh\n";
    let groups = "root:x:0:\ntom:x:1000:\nusers:x:100:tom,eve\n";
    let ask = |gid| folder::only_mine(gid, 1000, &root);
    assert!(!ask(1000), "no lists");
    let reset = || {
        put("etc/passwd", users);
        put("etc/group", groups);
        put(
            "etc/nsswitch.conf",
            "passwd: files systemd # as shipped\ngroup: files [SUCCESS=merge] systemd\nhosts: files dns\n",
        );
    };
    reset();
    assert!(ask(1000));
    assert!(!ask(100) && !ask(0) && !ask(7), "another group");
    for (what, file, text) in [
        (
            "a member",
            "etc/group",
            groups.replace("tom:x:1000:", "tom:x:1000:tom,eve"),
        ),
        (
            "another name",
            "etc/group",
            groups.replace("tom:x:1000:", "staff:x:1000:"),
        ),
        (
            "a second group",
            "etc/group",
            format!("{groups}more:x:1000:eve\n"),
        ),
        ("no such group", "etc/group", "root:x:0:\n".to_owned()),
        (
            "a second user",
            "etc/passwd",
            format!("{users}eve:x:1001:1000::/:/bin/sh\n"),
        ),
        (
            "in the image",
            "usr/lib/passwd",
            "eve:x:1001:1000::/:/bin/sh\n".to_owned(),
        ),
        (
            "a directory server",
            "etc/nsswitch.conf",
            "passwd: files\ngroup: files sss\n".to_owned(),
        ),
        (
            "for groups only",
            "etc/nsswitch.conf",
            "initgroups: files ldap\n".to_owned(),
        ),
        (
            "the home service",
            "run/systemd/userdb/io.systemd.Home",
            String::new(),
        ),
    ] {
        put(file, &text);
        assert!(!ask(1000), "{what}");
        std::fs::remove_file(root.join(file)).expect("removes");
        reset();
        assert!(ask(1000), "after {what}");
    }
    // No such file: the C library then asks the files alone.
    std::fs::remove_file(root.join("etc/nsswitch.conf")).expect("removes");
    assert!(ask(1000));
    put(
        "etc/group",
        &groups.replace("tom:x:1000:", "tom:x:1000:tom"),
    );
    assert!(ask(1000), "the user's own name in it");
    let _ = std::fs::remove_dir_all(&root);
}

/// The same folder once more. A program that another test starts has a copy of every open file for the
/// moment before it is itself, so the lock may live that much longer.
fn again(d: &Path) -> Store {
    for _ in 0..500 {
        match Store::open(d) {
            Err(Error::InUse) => std::thread::sleep(std::time::Duration::from_millis(10)),
            store => return store.expect("opens"),
        }
    }
    panic!("still in use");
}

#[test]
fn a_second_store_waits_for_nobody_and_reads_nothing() {
    let d = dir("lock");
    let one = Store::open(&d).expect("opens");
    assert_eq!(Store::open(&d).err(), Some(Error::InUse));
    one.remove().expect("removes");
    assert!(d.join("vault.lock").exists(), "the lock's file stays");
    drop(one);
    drop(again(&d));

    // A home that is read-only for now still has the file; without it nothing can be locked.
    mode(&d, 0o500);
    drop(again(&d));
    mode(&d, 0o700);
    std::fs::remove_file(d.join("vault.lock")).expect("removes");
    mode(&d, 0o500);
    assert_eq!(why(&d), "not_writable");
    mode(&d, 0o700);
    std::fs::write(d.join("elsewhere"), "").expect("writes");
    std::os::unix::fs::symlink("elsewhere", d.join("vault.lock")).expect("links");
    assert_eq!(why(&d), "not_writable", "a link was followed");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_permission_to_open_offline_counts_only_when_it_is_whole() {
    use std::{fs, os::unix::fs::symlink};
    let d = dir("permission");
    let store = Store::open(&d).expect("opens");
    let file = d.join("vault.offline");
    assert!(!store.offline_allowed());
    store.forbid_offline().expect("nothing to take back");
    let data = data::parse_sync(sync_answer(), 1).expect("parses");
    store
        .save(&cache::new_key(), label(1), &data)
        .expect("saves");
    assert!(!store.offline_allowed(), "a copy alone gives none");
    let allow = || {
        store.allow_offline().expect("allows");
        assert!(store.offline_allowed());
    };
    allow();
    for damaged in ["", "allowed", "allowed\n\n", "no\n"] {
        fs::write(&file, damaged).expect("writes");
        assert!(!store.offline_allowed(), "{damaged:?}");
        allow();
    }
    // What others can write, and what could not be taken back later.
    for m in [0o644, 0o400] {
        mode(&file, m);
        assert!(!store.offline_allowed(), "{m:o}");
        allow();
    }
    let real = d.join("elsewhere");
    fs::rename(&file, &real).expect("moves");
    symlink(&real, &file).expect("links");
    assert!(!store.offline_allowed(), "a link was followed");
    allow();

    // Taking it back needs only one of the two: to write the file, or to change the folder.
    mode(&d, 0o500);
    store.forbid_offline().expect("empties it");
    mode(&d, 0o700);
    assert_eq!(fs::read(&file).expect("still there"), b"");
    allow();
    mode(&file, 0o400);
    store.forbid_offline().expect("removes it");
    assert!(!file.exists());
    fs::create_dir(&file).expect("something else in its place");
    assert!(store.forbid_offline().is_err() && !store.offline_allowed());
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
        // What is left of it in 32 bits would be allowed.
        pbkdf2((1 << 32) + 600_000),
        pbkdf2(u64::MAX),
        data::parse_kdf(&json!({ "kdfType": 0 })),
        data::parse_kdf(&json!({ "kdf": 0, "kdfIterations": null })),
        data::parse_kdf(&json!({ "kdfType": 0, "iterations": -600_000 })),
    ] {
        assert_eq!(bad.err(), Some(Error::KdfPbkdf2));
    }
    // KyVault's server accepts the first two. The SDK derives nothing with them.
    for bad in [
        argon2(1, 64, 4),
        argon2(3, 15, 4),
        argon2(0, 64, 4),
        argon2(3, 0, 4),
        argon2(3, 64, 0),
        argon2(11, 64, 4),
        argon2(3, 1025, 4),
        argon2(3, 64, 17),
        argon2((1 << 32) + 3, 64, 4),
        argon2(3, (1 << 32) + 64, 4),
        argon2(3, 64, (1 << 32) + 4),
        data::parse_kdf(&json!({ "kdfType": 1, "memory": 64, "parallelism": 4 })),
        data::parse_kdf(&json!({ "kdfType": 1, "iterations": 3, "parallelism": 4 })),
        data::parse_kdf(&json!({ "kdf": 1, "kdfIterations": 3, "kdfMemory": 64 })),
    ] {
        assert_eq!(bad.err(), Some(Error::KdfArgon2id));
    }
    // Without a kind that this app knows there is nothing to advise.
    for bad in [json!({}), json!({ "kdfType": 2, "iterations": 600_000 })] {
        assert_eq!(data::parse_kdf(&bad).err(), Some(Error::NotAVault));
    }
    // The same rule for the settings that come with the vault.
    let mut sync = sync_answer();
    sync["userDecryption"]["masterPasswordUnlock"]["kdf"]["iterations"] = json!(4_999);
    assert_eq!(data::parse_sync(sync, 1).err(), Some(Error::KdfPbkdf2));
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

/// The head in lower case, as header names have none, and the body.
fn whole_request(from: &mut dyn Read) -> String {
    let (mut got, mut part) = (String::new(), [0; 4096]);
    loop {
        let n = from.read(&mut part).unwrap_or(0);
        got += &String::from_utf8_lossy(&part[..n]).to_lowercase();
        let length = got.split("content-length: ").nth(1);
        let length = length.and_then(|l| l.split("\r\n").next()?.parse().ok());
        let body = got.split_once("\r\n\r\n").map(|(_, b)| b.len());
        if n == 0 || body.is_some_and(|b| b >= length.unwrap_or(0)) {
            return got;
        }
    }
}

/// Serves `answer` over TLS and counts the requests that got through.
fn serve(
    made: &Made,
    answer: impl Fn(&str, &mut dyn Write) + Send + 'static,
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
            let request = whole_request(&mut tls);
            if !request.is_empty() {
                count.fetch_add(1, Ordering::SeqCst);
                answer(&request, &mut tls);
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
                json_answer("", &mut stdin);
                let _ = stdin.flush();
            }
        }
    });
    (server, at, seen)
}

fn json_answer(_: &str, w: &mut dyn Write) {
    let body = r#"{"kdf":0,"kdfIterations":600000}"#;
    let _ = write!(
        w,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

fn trusting(made: &Made) -> net::Http {
    let config = tls::config_with_roots([made.ca.clone()]).expect("config");
    net::Http::with_tls(config).expect("client")
}

/// What the app gets when it asks a server for its settings, trusting this one authority.
async fn ask(at: SocketAddr, trusted: &Made) -> Result<Kdf, Error> {
    trusting(trusted)
        .prelogin(&format!("https://{at}"), "a@example.org")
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
        let (at, _) = serve(&made, move |_, w| {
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
    let (at, _) = serve(&made, |_, w| {
        let _ = write!(w, "HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n");
    });
    assert_eq!(ask(at, &made).await, Err(Error::TooLarge), "announced");
    let sent = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&sent);
    let (at, _) = serve(&made, move |_, w| {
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

fn reply(w: &mut dyn Write, status: u16, body: &str) {
    let _ = write!(
        w,
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

const TOKENS: &str = r#"{"access_token":"new","refresh_token":"r"}"#;

/// What newer servers do: no sign-in and no renewed session without the header, and none for an account
/// that needs a newer app.
#[tokio::test]
async fn sign_in_and_renewal_say_which_version_this_is() {
    let made = certificate("version", EC, HERE);
    let (at, _) = serve(&made, |request, w| {
        let version = "bitwarden-client-version: 2026.11.0\r\n";
        let app = if cfg!(feature = "krotri") {
            "user-agent: krotri-vault-linux/"
        } else {
            "user-agent: kyvault-linux/"
        };
        if !request.contains(version) || !request.contains(app) {
            reply(w, 400, r#"{"error":"version_header_missing"}"#);
        } else if request.contains("old") {
            reply(
                w,
                400,
                r#"{"error":"invalid_client_version","error_description":"words","ErrorModel":{"Message":"words"}}"#,
            );
        } else {
            reply(w, 200, TOKENS);
        }
    });
    let (http, server) = (trusting(&made), format!("https://{at}/"));
    let sign_in = async |email: &str| {
        http.password_login(&server, email, "hash", "device", None)
            .await
    };
    let Ok(mut session) = sign_in("a@example.org").await else {
        panic!("does not sign in");
    };
    http.refresh(&mut session).await.expect("renews");
    assert_eq!(
        sign_in("old@example.org").await.err(),
        Some(Error::AppTooOld)
    );
    session.refresh_token = "old".into();
    assert_eq!(http.refresh(&mut session).await, Err(Error::AppTooOld));
}

/// Only a change that never left this computer, or that the server refused, was surely not made.
#[tokio::test]
async fn a_change_that_nobody_confirmed_is_unsure() {
    let made = certificate("unsure", EC, HERE);
    let http = trusting(&made);
    let session = |at: SocketAddr| net::Session {
        server: format!("https://{at}/"),
        email: "a@example.org".into(),
        device_id: "device".into(),
        refresh_token: "r".into(),
        cache_key: String::new(),
        key_id: String::new(),
        user_id: String::new(),
        cache_version: 0,
        ended: false,
        refused: None,
        two_factor_remember: None,
        old: None,
        access_token: Some("old".into()),
    };
    let call = async |at, method| {
        let body = json!({ "name": "x" });
        let mut s = session(at);
        http.api(&mut s, method, "ciphers", Some(&body)).await
    };
    type Answer = fn(&str, &mut dyn Write);
    let cases: [(&str, Answer, Error); 7] = [
        ("closed", |_, _| (), Error::Offline),
        (
            "cut off",
            |_, w| {
                let _ = write!(w, "HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{{");
            },
            Error::Offline,
        ),
        (
            "too large",
            |_, w| {
                let _ = write!(w, "HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n");
            },
            Error::TooLarge,
        ),
        (
            "500",
            |_, w| reply(w, 500, r#"{"message":"x"}"#),
            Error::Server(500),
        ),
        ("502", |_, w| reply(w, 502, "<html>"), Error::Offline),
        ("504", |_, w| reply(w, 504, ""), Error::Offline),
        ("408", |_, w| reply(w, 408, ""), Error::NotAVault),
    ];
    for (name, answer, read) in cases {
        let (at, seen) = serve(&made, answer);
        for method in [Method::POST, Method::PUT, Method::DELETE] {
            seen.store(0, Ordering::SeqCst);
            assert_eq!(call(at, method).await, Err(Error::Unsure), "{name}");
            assert_eq!(seen.load(Ordering::SeqCst), 1, "{name}: sent again");
        }
        assert_eq!(call(at, Method::GET).await, Err(read), "{name}");
    }
    let (at, _) = serve(&made, |_, w| reply(w, 400, r#"{"message":"x"}"#));
    assert_eq!(call(at, Method::POST).await, Err(Error::Server(400)));
    let nobody = TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr());
    let nobody = nobody.expect("address");
    assert_eq!(call(nobody, Method::POST).await, Err(Error::Offline));

    // A token that ran out: refused before anything is done, renewed, and sent once more.
    let (at, seen) = serve(&made, |request, w| {
        if request.contains("/connect/token") {
            reply(w, 200, TOKENS);
        } else if request.contains("bearer new") && request.contains(r#""name":"x""#) {
            reply(w, 200, r#"{"id":1}"#);
        } else {
            reply(w, 401, "");
        }
    });
    assert_eq!(call(at, Method::POST).await, Ok(json!({ "id": 1 })));
    assert_eq!(seen.load(Ordering::SeqCst), 3);
    // Not renewed: then nothing was done at all.
    let (at, _) = serve(&made, |request, w| {
        let token = request.contains("/connect/token");
        reply(w, if token { 503 } else { 401 }, "");
    });
    assert_eq!(call(at, Method::POST).await, Err(Error::Offline));
}
