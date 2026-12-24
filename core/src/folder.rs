//! The way to the data folder. It is walked once, from the root, and every folder on it is opened and then
//! checked through its own descriptor, so nothing can be exchanged between the check and the use.

use std::{
    collections::VecDeque,
    ffi::{CStr, CString, OsString},
    fs::{self, File},
    io::{self, ErrorKind},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::{MetadataExt, PermissionsExt},
        },
    },
    path::{Component, Path, PathBuf},
};

use crate::error::{Error, Result};

/// As many as the kernel follows.
const LINKS: usize = 40;
/// How the system's own files look from inside a sandbox that does not map them.
const NOBODY: u32 = 65534;

pub fn me() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

fn open_at(at: &File, name: &CStr, flags: i32) -> io::Result<File> {
    // SAFETY: the descriptor is open and the name ends with NUL.
    let fd = unsafe { libc::openat(at.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened, and nobody else has it.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

fn make_at(at: &File, name: &CStr) -> io::Result<()> {
    // SAFETY: the descriptor is open and the name ends with NUL.
    if unsafe { libc::mkdirat(at.as_raw_fd(), name.as_ptr(), 0o700) } == 0 {
        // So that it is still there after a power cut, with what is written into it.
        let _ = open_at(at, c".", libc::O_RDONLY | libc::O_DIRECTORY).and_then(|f| f.sync_all());
        return Ok(());
    }
    match io::Error::last_os_error() {
        e if e.kind() == ErrorKind::AlreadyExists => Ok(()),
        e => Err(e),
    }
}

/// Where a link that was opened itself points to.
fn target(link: &File) -> io::Result<PathBuf> {
    let mut to = vec![0_u8; libc::PATH_MAX as usize];
    // SAFETY: the descriptor is open, the empty name means the link itself, and `to` is that long.
    let n = unsafe {
        libc::readlinkat(
            link.as_raw_fd(),
            c"".as_ptr(),
            to.as_mut_ptr().cast(),
            to.len(),
        )
    };
    let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
    if n == to.len() {
        return Err(ErrorKind::InvalidData.into());
    }
    to.truncate(n);
    Ok(OsString::from_vec(to).into())
}

/// True in a sandbox such as Flatpak's: the system's files belong to "nobody" there, like those of every
/// other user, and its lists of users and groups are not the computer's.
fn system_is_hidden() -> bool {
    let map = fs::read_to_string("/proc/self/uid_map").unwrap_or_default();
    !map.lines()
        .any(|l| l.split_whitespace().next() == Some("0"))
}

fn belongs(uid: u32) -> bool {
    uid == me() || uid == 0 || (uid == NOBODY && system_is_hidden())
}

/// Many systems give every user a group of their own and let it write to new folders. This says whether
/// `gid` is that group and nobody else is in it. `false` also when the answer is not in these files.
/// `root` is `/`, except in tests.
pub fn only_mine(gid: u32, uid: u32, root: &Path) -> bool {
    let read = |p: &str| fs::read_to_string(root.join(p));
    // Other sources (a directory server, for example) can add members that no file names. `systemd` adds
    // the system's own, and people only with the home service.
    match read("etc/nsswitch.conf") {
        Ok(text) => {
            let known = ["files", "altfiles", "systemd"];
            let asked = ["passwd:", "group:", "initgroups:"];
            for line in text.lines() {
                let mut words = line
                    .split('#')
                    .next()
                    .unwrap_or_default()
                    .split_whitespace();
                if words.next().is_some_and(|w| asked.contains(&w))
                    && !words.all(|w| known.contains(&w) || w == "[SUCCESS=merge]")
                {
                    return false;
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => return false,
    }
    if root.join("run/systemd/userdb/io.systemd.Home").exists() {
        return false;
    }
    // The second file is the image's part on systems that come as one.
    let lines = |name: &str| -> Option<Vec<Vec<String>>> {
        let mut all = read(&format!("etc/{name}")).ok()?;
        if let Ok(more) = read(&format!("usr/lib/{name}")) {
            all = format!("{all}\n{more}");
        }
        let split = |l: &str| l.split(':').map(str::to_owned).collect();
        Some(all.lines().map(split).collect())
    };
    let (Some(users), Some(groups)) = (lines("passwd"), lines("group")) else {
        return false;
    };
    let (gid, uid) = (gid.to_string(), uid.to_string());
    let field = |l: &[String], n: usize| l.get(n).cloned().unwrap_or_default();
    let in_it: Vec<_> = users.iter().filter(|u| field(u, 3) == gid).collect();
    let [user] = in_it[..] else {
        return false;
    };
    let name = field(user, 0);
    let mut same = groups.iter().filter(|g| field(g, 2) == gid).peekable();
    field(user, 2) == uid
        && same.peek().is_some()
        && same.all(|g| {
            let members = field(g, 3);
            field(g, 0) == name && members.split(',').all(|m| m.is_empty() || m == name)
        })
}

/// More people than the mode shows can have rights through one of these.
pub fn has_acl(folder: &File) -> bool {
    let Ok(f) = open_at(folder, c".", libc::O_RDONLY | libc::O_DIRECTORY) else {
        return true;
    };
    [c"system.posix_acl_access", c"system.nfs4_acl"]
        .iter()
        .any(|name| {
            // SAFETY: the descriptor is open, the name ends with NUL, and nothing is written.
            let n =
                unsafe { libc::fgetxattr(f.as_raw_fd(), name.as_ptr(), std::ptr::null_mut(), 0) };
            n >= 0
                || !matches!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(libc::ENODATA | libc::EOPNOTSUPP)
                )
        })
}

/// Whether somebody else could put another folder in the place of what is in this one. With the sticky
/// bit (as on `/tmp`) only the owner of an entry can, and the next one is checked as well.
///
/// `lists` is where the system's lists of users and groups are: `/`, except in tests, and `None` where
/// they are not this computer's.
pub fn replaceable(folder: &File, m: &fs::Metadata, lists: Option<&Path>) -> Option<&'static str> {
    if !belongs(m.uid()) {
        return Some("not_yours");
    }
    if m.mode() & 0o1000 != 0 {
        return None;
    }
    if m.mode() & 0o002 != 0 {
        return Some("open_to_all");
    }
    let private = || lists.is_some_and(|root| !has_acl(folder) && only_mine(m.gid(), me(), root));
    (m.mode() & 0o020 != 0 && !private()).then_some("open_to_group")
}

/// Opens the data folder, and makes what is missing of the way to it. The folder itself must be this
/// user's and no link; it is closed to others. The folders above belong to the desktop and may be reached
/// through a link, for example a home on another disk, when link and target belong to this user or the
/// system.
pub fn open(dir: &Path) -> Result<File> {
    walk(dir, true)
}

/// The same, without making anything.
pub fn find(dir: &Path) -> Result<File> {
    walk(dir, false)
}

fn walk(dir: &Path, make: bool) -> Result<File> {
    let refuse = |why, at: &Path| Error::folder(why, at);
    let failed = |e: &io::Error, at: &Path| match e.kind() {
        ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem => refuse("not_writable", at),
        _ => refuse("unusable", at),
    };
    let names = |p: &Path| -> VecDeque<OsString> {
        p.components()
            .filter_map(|c| match c {
                Component::Normal(n) => Some(n.to_owned()),
                Component::ParentDir => Some("..".into()),
                _ => None,
            })
            .collect()
    };
    if !dir.is_absolute() {
        return Err(refuse("unusable", dir));
    }
    let lists = (!system_is_hidden()).then_some(Path::new("/"));
    let root = || {
        let top = Path::new("/");
        let f = File::open(top).map_err(|e| failed(&e, top))?;
        let m = f.metadata().map_err(|e| failed(&e, top))?;
        replaceable(&f, &m, lists).map_or(Ok(f), |why| Err(refuse(why, top)))
    };
    let mut at = root()?;
    let mut shown = PathBuf::from("/");
    let mut left = names(dir);
    let mut links = 0;
    // While more names than this are left, they come from a link.
    let mut own = left.len();
    while let Some(name) = left.pop_front() {
        let linked = left.len() >= own;
        own = own.min(left.len());
        let c = CString::new(name.as_bytes()).map_err(|_| refuse("unusable", dir))?;
        let here = shown.join(&name);
        let flags = libc::O_PATH | libc::O_NOFOLLOW;
        let next = match open_at(&at, &c, flags) {
            // Not behind a link: that disk is not there now, and must not be made up.
            Err(e) if e.kind() == ErrorKind::NotFound && make && !linked => {
                make_at(&at, &c).and_then(|()| open_at(&at, &c, flags))
            }
            next => next,
        };
        let next = next.map_err(|e| failed(&e, &here))?;
        let m = next.metadata().map_err(|e| failed(&e, &here))?;
        if m.is_symlink() {
            links += 1;
            if left.is_empty() || links > LINKS {
                return Err(refuse("link", &here));
            }
            if !belongs(m.uid()) {
                return Err(refuse("not_yours", &here));
            }
            let to = target(&next).map_err(|e| failed(&e, &here))?;
            if to.is_absolute() {
                at = root()?;
                shown = PathBuf::from("/");
            }
            for n in names(&to).into_iter().rev() {
                left.push_front(n);
            }
            continue;
        }
        if !m.is_dir() {
            return Err(refuse("unusable", &here));
        }
        shown = if name == ".." {
            shown.parent().unwrap_or(Path::new("/")).to_owned()
        } else {
            here
        };
        if left.is_empty() {
            if m.uid() != me() {
                return Err(refuse("not_yours", &shown));
            }
            // The same folder by its own descriptor, this time to work with.
            let f = open_at(&next, c".", libc::O_RDONLY | libc::O_DIRECTORY)
                .map_err(|e| failed(&e, &shown))?;
            if m.mode() & 0o077 != 0 {
                f.set_permissions(fs::Permissions::from_mode(0o700))
                    .map_err(|_| refuse("not_writable", &shown))?;
            }
            return Ok(f);
        }
        if let Some(why) = replaceable(&next, &m, lists) {
            return Err(refuse(why, &shown));
        }
        at = next;
    }
    Err(refuse("unusable", dir))
}
