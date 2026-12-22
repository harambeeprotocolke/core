//! The Harambee Name System (HNS) as a wasm module (SDD §21 / #29).
//!
//! This crate is the name registry — `n:<name>` records with a mutable alias,
//! owner-guarded mutation (I-NAME-2), parent-controlled subdomains (§21.3) and
//! rental expiry (§21.5). Zero HNS code lives in core: the registry is
//! code-as-data, spawned at deploy time like any other process.
//!
//! The contract (`hb_abi`/`alloc`/`reset`/`exec`/`hb_validate`/`hb_getbuf`)
//! comes from harambee-abi, so AssemblyScript and TinyGo templates implement
//! the exact same runtime surface.
//!
//! Two properties are load-bearing and deliberately NOT implemented here:
//!
//!   - **Pricing.** What a name costs, and for how long, is a node-level
//!     quote paid to the node owner. The module is a pure registry so that
//!     identical messages yield identical diffs on every mother — a
//!     node-dependent price inside `exec` would fork the log.
//!   - **Clock.** The rental clock is the message's OWN signed timestamp, not
//!     a wall clock, so every node derives the same expiry from the same log.
//!
//! Stored records are JSON byte-identical to the native `json.Marshal` of
//! `types.NameRecord` — Go reads `st["n:"+name]` directly at six sites
//! (`access/hns.go`, `access/gateway.go`, `cli/autoheal.go`,
//! `cli/deploy_hub.go`, `cli/hns.go`, `cli/appstore.go`), so `owner` is a
//! 32-number array and `AppRoute` carries capitalized keys.

// Native builds don't reach the target-gated export surface (the whole op
// layer is only reachable from wasm exports and unit tests), and `exec`
// legitimately returns the ABI's (ptr, len) multi-value pair.
#![allow(dead_code)]
#![allow(improper_ctypes_definitions)]

mod hns;

#[cfg(target_arch = "wasm32")]
use harambee_abi::{host, Envelope, ExecOut};

/// Dispatch: the envelope carries identity and chain facts; all state access
/// goes through the host snapshot (env.hb_get).
#[cfg(target_arch = "wasm32")]
fn handle(env: &Envelope) -> ExecOut {
    hns::execute(env, &host::HostState)
}

/// Admission check: state-free (parse + static gates, shared with execute),
/// so the validator can refuse junk before it costs a slot.
#[cfg(target_arch = "wasm32")]
fn check(env: &Envelope) -> Result<(), String> {
    hns::validate(env)
}

/// ABI version this artifact implements.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn hb_abi() -> u32 {
    harambee_abi::ABI
}

/// Declared hb_get value buffer: a NameRecord with routing hints fits one read.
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
