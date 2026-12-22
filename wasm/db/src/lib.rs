//! The Harambee db process: a deterministic key-value database over the
//! process's own state — published as the `harambee-db` wasm32 artifact and
//! loaded at runtime by modhost processes (SDD §20 packages; I-PKG-2).
//!
//! Zero db code lives in core: the artifact is content-addressed, published
//! to the Package Registry by name@version, and executed by the node's wasm
//! loader. The contract (`hb_abi`/`alloc`/`reset`/`exec`/`hb_validate`/
//! `hb_getbuf`) comes from harambee-abi so AssemblyScript and TinyGo
//! templates implement the exact same runtime surface.

// Native builds don't reach the target-gated export surface (the whole op
// layer is only reachable from wasm exports and unit tests), and `exec`
// legitimately returns the ABI's (ptr, len) multi-value pair.
#![allow(dead_code)]
#![allow(improper_ctypes_definitions)]

mod db;

#[cfg(target_arch = "wasm32")]
use harambee_abi::{host, Envelope, ExecOut};

/// Dispatch: the envelope carries identity and chain facts; all state
/// access goes through the host snapshot (env.hb_get).
#[cfg(target_arch = "wasm32")]
fn handle(env: &Envelope) -> ExecOut {
    db::execute(env, &host::HostState)
}

/// Admission check: state-free (parse + static gates, shared with the
/// execute path), so the validator can refuse junk before it costs a slot.
#[cfg(target_arch = "wasm32")]
fn check(env: &Envelope) -> Result<(), String> {
    db::validate(env)
}

/// ABI version this artifact implements.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn hb_abi() -> u32 {
    harambee_abi::ABI
}

/// Declared hb_get value buffer: one max-size value reads in a single call.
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
