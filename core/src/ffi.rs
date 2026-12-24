//! C ABI for the Qt app. JSON in, JSON out: `{"ok":…}` or `{"error":{"code":…}}`.
//! Calls are thread-safe and block; the app makes slow ones from a worker thread.

use std::{
    ffi::{CStr, CString, OsStr, c_char},
    os::unix::ffi::OsStrExt,
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    ptr,
};

use serde_json::{Value, json};
use zeroize::Zeroize;

use crate::{engine::Engine, error::Error};

/// What this core was built as, for scripts/check-bundle.py to read out of a finished package.
static BUILD: &str = if cfg!(feature = "krotri") {
    "KY-CORE-BUILD{krotri}"
} else if cfg!(feature = "loopback-test") {
    "KY-CORE-BUILD{ky,loopback-test}"
} else {
    "KY-CORE-BUILD{ky}"
};

pub struct KvCore {
    runtime: tokio::runtime::Runtime,
    engine: Engine,
}

fn out(v: &Value) -> *mut c_char {
    // serde_json escapes NUL, so this cannot fail.
    CString::new(v.to_string()).map_or(ptr::null_mut(), CString::into_raw)
}

/// Makes the core, which then has the data folder for itself until `kv_destroy` or the end of the
/// process. NULL when it cannot, with `{"error":{…}}` in `why`: `in_use` when another process has the
/// folder, `folder` with the folder and the reason when it cannot be used safely. Nothing in it was read then.
///
/// # Safety
/// `data_dir` must be a valid NUL-terminated string, and `why` a valid place for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kv_new(data_dir: *const c_char, why: *mut *mut c_char) -> *mut KvCore {
    let dir = Path::new(OsStr::from_bytes(
        unsafe { CStr::from_ptr(data_dir) }.to_bytes(),
    ));
    std::hint::black_box(BUILD); // so that it is in the program
    let made = catch_unwind(|| {
        // First, so that a process that may not go on has done nothing else.
        let engine = Engine::open(dir)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| Error::Internal("runtime"))?;
        Ok(KvCore { runtime, engine })
    });
    let error = match made {
        Ok(Ok(core)) => return Box::into_raw(Box::new(core)),
        Ok(Err(e)) => e,
        Err(_) => Error::Internal("panic"),
    };
    unsafe { *why = out(&json!({ "error": error.to_json() })) };
    ptr::null_mut()
}

/// # Safety
/// `core` must come from `kv_new`; `method` and `params` must be valid NUL-terminated strings, and
/// nobody else may use `params` meanwhile: it is wiped as soon as it was read.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kv_call(
    core: *const KvCore,
    method: *const c_char,
    params: *mut c_char,
) -> *mut c_char {
    let core = unsafe { &*core };
    let method = unsafe { CStr::from_ptr(method) }.to_string_lossy();
    // It can hold the master password or a whole form, and the command may wait for the network.
    let params = unsafe {
        std::slice::from_raw_parts_mut(params.cast::<u8>(), CStr::from_ptr(params).count_bytes())
    };
    let result = catch_unwind(AssertUnwindSafe(|| {
        let p = serde_json::from_slice(params).unwrap_or(Value::Null);
        params.zeroize();
        core.runtime.block_on(core.engine.call(&method, p))
    }));
    out(&match result {
        Ok(Ok(v)) => json!({ "ok": v }),
        Ok(Err(e)) => json!({ "error": e.to_json() }),
        Err(_) => json!({ "error": { "code": "internal", "message": "panic" } }),
    })
}

/// The session for the keyring if it changed: `{"session":{…},"account":1}`, `{"session":null,…}` to
/// delete the stored one, or NULL when nothing changed.
///
/// # Safety
/// `core` must come from `kv_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kv_take_session(core: *const KvCore) -> *mut c_char {
    let core = unsafe { &*core };
    let taken = catch_unwind(AssertUnwindSafe(|| core.engine.take_session_of()));
    match taken {
        Ok(Some((account, s))) => out(&json!({ "session": s, "account": account })),
        _ => ptr::null_mut(),
    }
}

/// Wipes and frees a string returned by this library.
///
/// # Safety
/// `s` must come from this library and not be used afterwards. NULL is allowed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kv_free_string(s: *mut c_char) {
    if !s.is_null() {
        unsafe { CString::from_raw(s) }.into_bytes().zeroize();
    }
}

/// # Safety
/// `core` must come from `kv_new`, with no call still running.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kv_destroy(core: *mut KvCore) {
    if !core.is_null() {
        drop(unsafe { Box::from_raw(core) });
    }
}
