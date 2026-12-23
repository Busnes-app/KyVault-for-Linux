// C ABI of the Rust core (core/src/ffi.rs). JSON in, JSON out. `kv_call` wipes `params` as soon as it
// has read them.
#pragma once
extern "C" {
struct KvCore;
KvCore* kv_new(const char* dataDir);
char* kv_call(const KvCore* core, const char* method, char* params);
char* kv_take_session(const KvCore* core);
void kv_free_string(char* s);
void kv_destroy(KvCore* core);
}
