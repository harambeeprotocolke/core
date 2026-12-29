//! The gateway registry state machine (SDD §21.6).
//!
//! The port of the native `GatewayRegistryProcess`: same actions, same error
//! text, same stored bytes — the Go parity test holds it to that.
//!
//! **No environment configuration.** The sandbox has no environment, no
//! clock and no entropy by construction (only `env.hb_get` is imported).
//!
//! **Parser diagnostics are not part of the contract.** Wherever the native
//! code surfaced a JSON or number parser's own sentence, this module reports
//! the stable reason instead. Two parsers (Go's stdlib, serde) cannot produce
//! byte-identical diagnostics, and a contract that leaks them can never be
//! stable across implementations or library versions.

use harambee_abi::{to_hex, Envelope, ExecOut, StateRead};
use serde::{Deserialize, Serialize};

/// Sanity caps on per-report deltas and per-epoch weights (forked-state and
/// overflow protection).
const MAX_REPORT_BYTES: u64 = 1 << 50;
const MAX_REPORT_REQUESTS: u64 = 1 << 32;

// ── Read transport (mirrors the Go host's readPrefix/readSep) ───────────────

/// Marks a read handler. Fields are unit-separated (0x1F) so an argument
/// survives byte-for-byte — see wasm/hns for the full rationale.
const READ_PREFIX: &str = "read\x1f";
const READ_SEP: char = '\x1f';
/// Host-injected snapshot key list: `env.hb_get` is the sandbox's only import
/// and cannot enumerate, so `list` is handed the keys and fetches through the
/// normal point lookup.
const TAG_STATE_KEYS: &str = "hb-state-keys";

// ── Records ─────────────────────────────────────────────────────────────────

/// A registered phone read gateway. Field names are a public contract:
/// `access/gateway.go` unmarshals `gw:<address>` directly.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GatewayRecord {
    pub address: String,
    pub url: String,
    #[serde(rename = "registeredAt")]
    pub registered_at: i64,
    #[serde(rename = "lastHeartbeat")]
    pub last_heartbeat: i64,
    pub stake: u64,
    pub active: bool,
}

/// Cumulative data served by a gateway.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UsageRecord {
    #[serde(rename = "bytesServed")]
    pub bytes_served: u64,
    #[serde(rename = "requestsServed")]
    pub requests_served: u64,
}

// ── Envelope → outputs ──────────────────────────────────────────────────────

/// A `read`-prefixed payload from the zero wallet is a read handler; anything
/// else is a registry action. A committed message always carries a real
/// sender (I-DR-4), so a user submitting `read list` reaches the action path
/// and is refused as an unknown action.
pub fn execute(env: &Envelope, st: &dyn StateRead) -> ExecOut {
    let data = String::from_utf8_lossy(&env.data);
    if env.from == [0u8; 32] && data.starts_with(READ_PREFIX) {
        let mut parts = data[READ_PREFIX.len()..].split(READ_SEP);
        let fn_name = parts.next().unwrap_or("");
        let args: Vec<&str> = parts.collect();
        return read(fn_name, &args, env, st);
    }
    // The native parser is SplitN on a single space — NOT Fields. Empty
    // fields are preserved and the third field keeps its own spaces.
    let parts: Vec<&str> = data.splitn(3, ' ').collect();
    action(&parts, env, st)
}

fn action(parts: &[&str], env: &Envelope, st: &dyn StateRead) -> ExecOut {
    // No process may send a gateway action: the registry has no inter-process
    // input. Everything is refused so a wallet or process cannot forge state.
    if !env.from_process.is_empty() {
        return ExecOut::err(format!(
            "gateway: {:?} is not accepted from process {:?}",
            parts[0], env.from_process
        ));
    }
    match parts[0] {
        "register" => exec_register(parts, env, st),
        "heartbeat" => exec_heartbeat(parts, env, st),
        "report-usage" => exec_report_usage(parts, env, st),
        other => ExecOut::err(format!("gateway: unknown action {:?}", other)),
    }
}

fn exec_register(parts: &[&str], env: &Envelope, st: &dyn StateRead) -> ExecOut {
    if parts.len() < 3 {
        return ExecOut::err("gateway: register requires <address> <url>".to_string());
    }
    let addr = parts[1];
    let url = parts[2];
    let key = format!("gw:{}", addr);
    if st.get(&key).is_some() {
        return ExecOut::err(format!("gateway: {} already registered", addr));
    }
    let rec = GatewayRecord {
        address: addr.to_string(),
        url: url.to_string(),
        registered_at: env.timestamp,
        last_heartbeat: env.timestamp,
        stake: 0,
        active: true,
    };
    written(
        format!("ok registered {}", addr),
        key,
        must_marshal(&rec),
    )
}

fn exec_heartbeat(parts: &[&str], env: &Envelope, st: &dyn StateRead) -> ExecOut {
    if parts.len() < 2 {
        return ExecOut::err("gateway: heartbeat requires <address>".to_string());
    }
    let addr = parts[1];
    let key = format!("gw:{}", addr);
    let raw = match st.get(&key) {
        Some(r) => r,
        None => return ExecOut::err(format!("gateway: {} not registered", addr)),
    };
    let mut rec: GatewayRecord = match serde_json::from_slice(&raw) {
        Ok(r) => r,
        Err(_) => return ExecOut::err("gateway: invalid record".to_string()),
    };
    rec.last_heartbeat = env.timestamp;
    rec.active = true;
    // The record is both read and written — the engine needs the read
    // dependency declared for conflict detection.
    let value = must_marshal(&rec);
    ExecOut {
        err: None,
        outputs: format!("ok heartbeat {}", addr),
        diff: vec![(key.clone(), value)],
        reads: vec![key.clone()],
        writes: vec![key],
        emissions: Vec::new(),
    }
}

fn exec_report_usage(parts: &[&str], _env: &Envelope, st: &dyn StateRead) -> ExecOut {
    if parts.len() < 3 {
        return ExecOut::err("gateway: report-usage requires <address> <usage-json>".to_string());
    }
    let addr = parts[1];
    let usage_key = format!("gw:usage:{}", addr);

    let wire: UsageRecord = match serde_json::from_slice(parts[2].as_bytes()) {
        Ok(w) => w,
        Err(_) => return ExecOut::err("gateway: invalid usage JSON".to_string()),
    };
    // The wire fields carry the DELTA since the phone's last report. Clamp so
    // a malformed report cannot overflow the counters.
    let delta_bytes = wire.bytes_served.min(MAX_REPORT_BYTES);
    let delta_requests = wire.requests_served.min(MAX_REPORT_REQUESTS);

    let existing_usage = st
        .get(&usage_key)
        .and_then(|raw| serde_json::from_slice::<UsageRecord>(&raw).ok());
    let mut reads: Vec<String> = Vec::new();
    if existing_usage.is_some() {
        reads.push(usage_key.clone());
    }
    let mut usage = existing_usage.unwrap_or_default();
    usage.bytes_served = usage.bytes_served.wrapping_add(delta_bytes);
    usage.requests_served = usage.requests_served.wrapping_add(delta_requests);

    let mut out = ExecOut::ok("ok usage recorded".to_string());
    out.diff.push((usage_key.clone(), must_marshal(&usage)));
    out.writes = vec![usage_key];
    out.reads = reads;
    out
}

// ── Read handlers (SDD §17.4) — served over the URL pipeline, never mutate ───

fn read(fn_name: &str, args: &[&str], env: &Envelope, st: &dyn StateRead) -> ExecOut {
    match fn_name {
        "gateway" => {
            if args.len() != 1 {
                return ExecOut::err("gateway: gateway requires <address>".to_string());
            }
            let key = format!("gw:{}", args[0]);
            match st.get(&key) {
                Some(v) => ok_read(String::from_utf8_lossy(&v).into_owned(), vec![key]),
                None => ExecOut::err(format!("gateway: {} not found", args[0])),
            }
        }
        "usage" => {
            if args.len() != 1 {
                return ExecOut::err("gateway: usage requires <address>".to_string());
            }
            let key = format!("gw:usage:{}", args[0]);
            match st.get(&key) {
                Some(v) => ok_read(String::from_utf8_lossy(&v).into_owned(), vec![key]),
                None => ExecOut::err(format!("gateway: usage not found for {}", args[0])),
            }
        }
        // Every registered gateway address, sorted. Only BARE gw:<address>
        // records: usage sub-keys contain another colon and must not be
        // listed.
        "list" => {
            let mut addresses: Vec<String> = Vec::new();
            let mut keys: Vec<String> = Vec::new();
            for k in state_keys(env) {
                if !k.starts_with("gw:") {
                    continue;
                }
                let rest = &k[3..];
                if k != "gw:" && !rest.contains(':') {
                    addresses.push(rest.to_string());
                    keys.push(k);
                }
            }
            addresses.sort();
            keys.sort();
            ExecOut {
                err: None,
                outputs: serde_json::to_string(&addresses).unwrap_or_else(|_| "[]".into()),
                diff: Vec::new(),
                reads: keys,
                writes: Vec::new(),
                emissions: Vec::new(),
            }
        }
        other => ExecOut::err(format!("gateway: unknown read handler {:?}", other)),
    }
}

// ── Admission (SDD §9.2) ────────────────────────────────────────────────────

pub fn validate(env: &Envelope) -> Result<(), String> {
    let data = String::from_utf8_lossy(&env.data);
    let parts: Vec<&str> = data.splitn(3, ' ').collect();
    if parts.is_empty() || parts[0].is_empty() {
        return Err("gateway: empty message".to_string());
    }
    if !env.from_process.is_empty() {
        return Err(format!(
            "gateway: {:?} is not accepted from process {:?}",
            parts[0], env.from_process
        ));
    }
    match parts[0] {
        "register" => {
            if parts.len() < 3 {
                return Err("gateway: register requires <address> <url>".to_string());
            }
            Ok(())
        }
        "heartbeat" => {
            if parts.len() < 2 {
                return Err("gateway: heartbeat requires <address>".to_string());
            }
            Ok(())
        }
        "report-usage" => {
            if parts.len() < 3 {
                return Err("gateway: report-usage requires <address> <usage-json>".to_string());
            }
            Ok(())
        }
        // Engine-level management commands, intercepted by the engine before
        // VM execution: whitelisted so the genesis renunciation of the core
        // gateway process passes admission.
        "setowner" => {
            if parts.len() < 2 || parts[1].is_empty() {
                return Err("gateway: setowner requires <new-owner|nil>".to_string());
            }
            Ok(())
        }
        "topup" | "setfeepolicy" | "delete" => Ok(()),
        other => Err(format!("gateway: unknown action {:?}", other)),
    }
}

// ── Helpers ─────────────────────────────────────────────────────────────────

fn ok_read(outputs: String, reads: Vec<String>) -> ExecOut {
    ExecOut {
        err: None,
        outputs,
        diff: Vec::new(),
        reads,
        writes: Vec::new(),
        emissions: Vec::new(),
    }
}

fn written(outputs: String, key: String, value: Vec<u8>) -> ExecOut {
    ExecOut {
        err: None,
        outputs,
        diff: vec![(key.clone(), value)],
        reads: Vec::new(),
        writes: vec![key],
        emissions: Vec::new(),
    }
}

/// The snapshot's key list, injected by the host as a read-context TAG.
///
/// This comes from the envelope, not from state: the host adds it to a
/// read-only envelope (reads are node-local and unsigned, so injecting it
/// cannot influence what commits).
fn state_keys(env: &Envelope) -> Vec<String> {
    env.tag(TAG_STATE_KEYS)
        .map(|v| {
            v.split('\n')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// A record is a plain data structure, so this cannot fail — but a swallowed
/// failure here would write empty state, so it traps.
fn must_marshal<T: Serialize>(v: &T) -> Vec<u8> {
    serde_json::to_vec(v).expect("gateway: serialization cannot fail")
}

/// `to_hex` is re-exported for tests that assert on addresses.
#[allow(dead_code)]
pub fn addr_hex(a: &[u8; 32]) -> String {
    to_hex(a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct MapState(HashMap<String, Vec<u8>>);

    impl StateRead for MapState {
        fn get(&self, key: &str) -> Option<Vec<u8>> {
            self.0.get(key).cloned()
        }
    }

    fn env(data: &str, ts: i64) -> Envelope {
        Envelope {
            data: data.as_bytes().to_vec(),
            from: [7u8; 32],
            from_process: String::new(),
            process_id: "gateway".into(),
            parent_tx: [0u8; 32],
            emit_index: 0,
            timestamp: ts,
            nonce: 0,
            tags: Vec::new(),
        }
    }

    fn apply(st: &mut MapState, out: &ExecOut) {
        for (k, v) in &out.diff {
            st.0.insert(k.clone(), v.clone());
        }
    }

    fn run(st: &mut MapState, data: &str, ts: i64) -> Result<String, String> {
        let out = execute(&env(data, ts), st);
        match &out.err {
            Some(e) => Err(e.clone()),
            None => {
                apply(st, &out);
                Ok(out.outputs)
            }
        }
    }

    /// Stored bytes must match Go's `json.Marshal` character for character —
    /// `access/gateway.go` unmarshals these directly.
    #[test]
    fn stored_json_is_go_byte_exact() {
        let rec = GatewayRecord {
            address: "0xabc".into(),
            url: "https://p1.hb".into(),
            registered_at: 1_700_000_000,
            last_heartbeat: 1_700_000_500,
            stake: 0,
            active: true,
        };
        assert_eq!(
            must_marshal(&rec),
            br#"{"address":"0xabc","url":"https://p1.hb","registeredAt":1700000000,"lastHeartbeat":1700000500,"stake":0,"active":true}"#.to_vec()
        );
        assert_eq!(must_marshal(&0u64), b"0".to_vec());
        assert_eq!(must_marshal(&1_000_000u64), b"1000000".to_vec());

        let usage = UsageRecord {
            bytes_served: 4096,
            requests_served: 12,
        };
        assert_eq!(
            must_marshal(&usage),
            br#"{"bytesServed":4096,"requestsServed":12}"#.to_vec()
        );
    }

    #[test]
    fn register_heartbeat_and_double_register() {
        let mut st = MapState(HashMap::new());
        assert_eq!(run(&mut st, "register 0xa1 https://p1.hb", 1000).unwrap(), "ok registered 0xa1");
        assert_eq!(
            st.0["gw:0xa1"],
            must_marshal(&GatewayRecord {
                address: "0xa1".into(),
                url: "https://p1.hb".into(),
                registered_at: 1000,
                last_heartbeat: 1000,
                stake: 0,
                active: true,
            })
        );
        // Registration is one-shot: the record is immutable but for uptime.
        assert_eq!(
            run(&mut st, "register 0xa1 https://p2.hb", 2000).unwrap_err(),
            "gateway: 0xa1 already registered"
        );
        assert_eq!(run(&mut st, "heartbeat 0xa1", 3000).unwrap(), "ok heartbeat 0xa1");
        let rec: GatewayRecord = serde_json::from_slice(&st.0["gw:0xa1"]).unwrap();
        assert_eq!(rec.last_heartbeat, 3000);
        assert!(rec.active);
        // Heartbeating an unknown address is refused.
        assert_eq!(
            run(&mut st, "heartbeat 0xzz", 3000).unwrap_err(),
            "gateway: 0xzz not registered"
        );
    }

    #[test]
    fn report_usage_accumulates_and_clamps() {
        let mut st = MapState(HashMap::new());
        assert_eq!(
            run(&mut st, "report-usage 0xa {\"bytesServed\":30,\"requestsServed\":2}", 10).unwrap(),
            "ok usage recorded"
        );
        assert_eq!(
            run(&mut st, "report-usage 0xa {\"bytesServed\":10,\"requestsServed\":1}", 20).unwrap(),
            "ok usage recorded"
        );
        let usage: UsageRecord = serde_json::from_slice(&st.0["gw:usage:0xa"]).unwrap();
        assert_eq!(usage.bytes_served, 40);
        assert_eq!(usage.requests_served, 3);

        // A malicious report cannot inflate the counters past their caps.
        run(
            &mut st,
            "report-usage 0xb {\"bytesServed\":18446744073709551615,\"requestsServed\":18446744073709551615}",
            30,
        )
        .unwrap();
        let usage: UsageRecord = serde_json::from_slice(&st.0["gw:usage:0xb"]).unwrap();
        assert_eq!(usage.bytes_served, MAX_REPORT_BYTES);
        assert_eq!(usage.requests_served, MAX_REPORT_REQUESTS);

        assert_eq!(
            run(&mut st, "report-usage 0xa not-json", 40).unwrap_err(),
            "gateway: invalid usage JSON"
        );
    }

    #[test]
    fn read_handlers_never_mutate() {
        let mut st = MapState(HashMap::new());
        run(&mut st, "register 0xa https://a.hb", 1).unwrap();
        run(&mut st, "register 0xb https://b.hb", 1).unwrap();
        run(&mut st, "report-usage 0xa {\"bytesServed\":5,\"requestsServed\":1}", 10).unwrap();

        let mut keys: Vec<String> = st.0.keys().cloned().collect();
        keys.sort();
        let before = st.0.len();

        let read = |fn_name: &str, args: &[&str]| -> ExecOut {
            execute(&read_env(fn_name, args, &keys), &st)
        };

        let out = read("gateway", &["0xa"]);
        assert_eq!(out.err, None);
        assert!(out.diff.is_empty(), "a read must never produce a diff");
        assert!(out.outputs.contains("\"address\":\"0xa\""));
        assert_eq!(out.reads, vec!["gw:0xa".to_string()]);

        assert_eq!(read("usage", &["0xa"]).outputs.contains("bytesServed"), true);
        assert_eq!(read("list", &[]).outputs, "[\"0xa\",\"0xb\"]");

        // Only BARE gw:<address> records are listed — no sub-keys.
        let listed: Vec<String> = serde_json::from_str(&read("list", &[]).outputs).unwrap();
        assert!(!listed.contains(&"usage:0xa".to_string()));

        assert_eq!(
            read("gateway", &["0xzz"]).err,
            Some("gateway: 0xzz not found".to_string())
        );
        assert_eq!(
            read("gateway", &[]).err,
            Some("gateway: gateway requires <address>".to_string())
        );
        assert_eq!(
            read("frobnicate", &[]).err,
            Some("gateway: unknown read handler \"frobnicate\"".to_string())
        );

        assert_eq!(st.0.len(), before, "a read mutated state");
    }

    /// A user-submitted `read` is NOT a read handler — it must be refused as
    /// an unknown action rather than burning a slot as a no-op.
    #[test]
    fn submitted_read_is_not_a_read_handler() {
        let mut st = MapState(HashMap::new());
        assert_eq!(
            run(&mut st, "read list", 1).unwrap_err(),
            "gateway: unknown action \"read\""
        );
    }

    #[test]
    fn splitn_grammar_preserves_empty_fields() {
        let mut st = MapState(HashMap::new());
        // Double space makes the URL field empty — SplitN does not collapse,
        // and the registry records it as empty rather than erroring.
        run(&mut st, "register 0xa ", 1).unwrap();
        let rec: GatewayRecord = serde_json::from_slice(&st.0["gw:0xa"]).unwrap();
        assert_eq!(rec.url, "");
        // A URL containing a space survives because SplitN caps at 3 fields.
        run(&mut st, "register 0xb https://b.hb/with space", 1).unwrap();
        let rec: GatewayRecord = serde_json::from_slice(&st.0["gw:0xb"]).unwrap();
        assert_eq!(rec.url, "https://b.hb/with space");
        // A leading space is an unknown action, not a panic.
        assert_eq!(run(&mut st, " register 0xc u", 1).unwrap_err(), "gateway: unknown action \"\"");
    }

    #[test]
    fn validation_mirrors_admission() {
        let ok = [
            "register 0xa https://a.hb",
            "heartbeat 0xa",
            "report-usage 0xa {\"bytesServed\":1}",
            "setowner nil",
            "topup",
            "setfeepolicy 1",
            "delete",
        ];
        for data in ok {
            assert_eq!(validate(&env(data, 1)), Ok(()), "{data}");
        }
        assert_eq!(
            validate(&env("", 1)),
            Err("gateway: empty message".to_string())
        );
        assert_eq!(
            validate(&env("register 0xa", 1)),
            Err("gateway: register requires <address> <url>".to_string())
        );
        assert_eq!(
            validate(&env("heartbeat", 1)),
            Err("gateway: heartbeat requires <address>".to_string())
        );
        assert_eq!(
            validate(&env("report-usage 0xa", 1)),
            Err("gateway: report-usage requires <address> <usage-json>".to_string())
        );
        assert_eq!(
            validate(&env("setowner", 1)),
            Err("gateway: setowner requires <new-owner|nil>".to_string())
        );
        assert_eq!(
            validate(&env("frobnicate", 1)),
            Err("gateway: unknown action \"frobnicate\"".to_string())
        );
        for removed in ["claim 0xa", "topup-pool 5", "bond-notice 0xa 1"] {
            assert!(validate(&env(removed, 1)).is_err(), "{removed}");
            let mut st = MapState(HashMap::new());
            assert!(run(&mut st, removed, 1).is_err(), "{removed}");
        }
    }

    /// A process-originated message is refused for every action.
    #[test]
    fn process_sender_is_refused() {
        let st = MapState(HashMap::new());
        let mut e = env("heartbeat 0xa", 1000);
        e.from_process = "stakevault".into();
        assert!(execute(&e, &st).err.is_some());
        assert!(validate(&e).is_err());
    }

    /// A host-initiated read is UNSIGNED: the sender is the zero wallet,
    /// which is what routes it to the read handler rather than the action
    /// path (a committed message always carries a real address). The host
    /// also injects the snapshot's key list as a read-context tag.
    fn read_env(fn_name: &str, args: &[&str], keys: &[String]) -> Envelope {
        let mut data = format!("read\x1f{fn_name}");
        for a in args {
            data.push(READ_SEP);
            data.push_str(a);
        }
        let mut e = env("", 0);
        e.from = [0u8; 32];
        e.data = data.into_bytes();
        e.tags.push((TAG_STATE_KEYS.to_string(), keys.join("\n")));
        e
    }
}
