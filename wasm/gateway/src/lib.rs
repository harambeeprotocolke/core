//! The phone read gateway registry (SDD §21.6) as a wasm module.
//!
//! This crate tracks phone read gateways — registration, uptime heartbeats,
//! data served, and pro-rata reward claims — as code-as-data. Zero gateway
//! code lives in core: the registry is spawned at deploy time like any other
//! process, and the running module IS the published artifact.
//!
//! Two properties are load-bearing and deliberately NOT implemented here:
//!
//!   - **Configuration.** The reward epoch length and budget are COMPILED IN,
//!     not read from an environment. They feed `epochOf`, which feeds the
//!     committed settlement diff, so a node-local override would make two
//!     nodes commit different state for the same log. The sandbox has no
//!     environment, no clock and no entropy — only `env.hb_get` is imported.
//!   - **Wall clocks.** Every timestamp is the message's own signed content,
//!     so every node derives the same epoch from the same log.
//!
//! Amounts are mHB (10^-18 HB) and always say so in outputs, so a reward can
//! never be misread as whole HB.
//!
//! Stored records are JSON byte-identical to the native `json.Marshal` —
//! `access/gateway.go` unmarshals `gw:<address>`, `gw:usage:<address>` and
//! `gw:pool` directly.

// Native builds don't reach the target-gated export surface (the whole op
// layer is only reachable from wasm exports and unit tests), and `exec`
// legitimately returns the ABI's (ptr, len) multi-value pair.
#![allow(dead_code)]
#![allow(improper_ctypes_definitions)]

mod gateway;

#[cfg(target_arch = "wasm32")]
use harambee_abi::{host, Envelope, ExecOut};

/// Dispatch: the envelope carries identity and chain facts; all state access
/// goes through the host snapshot (env.hb_get).
#[cfg(target_arch = "wasm32")]
fn handle(env: &Envelope) -> ExecOut {
    gateway::execute(env, &host::HostState)
}

/// Admission check: state-free (parse + static gates, shared with execute),
/// so the validator can refuse junk before it costs a slot.
#[cfg(target_arch = "wasm32")]
fn check(env: &Envelope) -> Result<(), String> {
    gateway::validate(env)
}

/// ABI version this artifact implements.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn hb_abi() -> u32 {
    harambee_abi::ABI
}

/// Declared hb_get value buffer: one gateway record plus its usage record fit.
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
