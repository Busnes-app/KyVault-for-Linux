//! UI-free core of Krotri Vault (hosted) and Ky Vault (self-hosted) for Linux.
//!
//! All cryptography comes from the GPL-licensed Bitwarden SDK, compiled from source with
//! `--cfg bitwarden_ensure_non_commercial`. This crate adds the account state machine, the
//! server protocol, the encrypted offline cache, the demo vault and a small C ABI.

#[cfg(not(bitwarden_ensure_non_commercial))]
compile_error!(
    "build with RUSTFLAGS=\"--cfg bitwarden_ensure_non_commercial\" (see .cargo/config.toml)"
);

#[cfg(all(feature = "krotri", feature = "loopback-test"))]
compile_error!("the Krotri build must not contain the loopback test path");

pub mod cache;
pub mod data;
pub mod demo;
pub mod engine;
pub mod error;
pub mod ffi;
pub mod folder;
pub mod item;
pub mod keys;
pub mod net;
pub mod tls;

// Decrypted vault contents pass through ordinary `String`s. `bitwarden_crypto` installs a global
// allocator that zeroes every allocation in this process's Rust code when it is freed.
