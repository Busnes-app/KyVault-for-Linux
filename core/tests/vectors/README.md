# SDK test vectors

Byte-for-byte copies from `bitwarden/sdk-internal` `test-vectors/` at commit
`569e77563934bc7ad4a2d685c5bce2ed0e95c398` (the pinned SDK; GPL-3.0). `tests/vectors.rs` pins
their SHA-256. When the SDK pin in `Cargo.toml` moves, copy them again from the new commit and
update the hashes in the same change. Never edit them by hand.
