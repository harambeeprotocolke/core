//! The Harambee vault process: chain-fact escrow over the single HB ledger.
//!
//! This crate compiles to the wasm32 artifact the node's module loader
//! resolves by content hash (SDD §19 I-PKG-2). Zero vault code lives in
//! core — the vault is code-as-data, spawned at deploy time like any other
//! process. The contract (`hb_abi`/`alloc`/`reset`/`exec`/`hb_validate`/
//! `hb_getbuf`) comes from harambee-abi so AssemblyScript and TinyGo
//! templates implement the exact same runtime surface.

// Native builds don't reach the target-gated export surface (the whole op
// layer is only reachable from wasm exports and unit tests), and `exec`
// legitimately returns the ABI's (ptr, len) multi-value pair.
#![allow(dead_code)]
#![allow(improper_ctypes_definitions)]

mod vault;

#[cfg(target_arch = "wasm32")]
use harambee_abi::{host, Envelope, ExecOut};

/// Dispatch: the envelope carries identity and chain facts; all state
/// access goes through the host snapshot (env.hb_get).
#[cfg(target_arch = "wasm32")]
fn handle(env: &Envelope) -> ExecOut {
    vault::execute(env, &host::HostState)
}

/// Admission check: state-free (parse + static gates, shared with
/// execute), so the validator can refuse junk before it costs a slot.
#[cfg(target_arch = "wasm32")]
fn check(env: &Envelope) -> Result<(), String> {
    vault::validate(env)
}

/// ABI version this artifact implements.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn hb_abi() -> u32 {
    harambee_abi::ABI
}

/// Declared hb_get value buffer: index pages fit one read (see MAX_PAGE).
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn hb_getbuf() -> u32 {
    harambee_abi::GETBUF
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn alloc(size: usize) -> *mut u8 {
    host::alloc(size)
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn reset() {
    host::reset()
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn exec(ptr: *mut u8, len: usize) -> usize {
    host::exec(ptr, len, handle)
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn hb_validate(ptr: *mut u8, len: usize) -> i32 {
    host::validate(ptr, len, check)
}
