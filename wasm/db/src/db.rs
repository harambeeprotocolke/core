//! The DB state machine: a deterministic, verifiable key-value database over
//! the process's own state — the artifact `harambee-db` publishes.
//!
//! State layout: `db:<key>` → value. The state layer REPLACES values but
//! never removes keys (core/state `Apply` writes, it cannot delete), so
//! `del` is an empty-value tombstone and existence means "present AND
//! non-empty". `put` refuses empty values, so the two views can never
//! collide.
//!
//! Exec ops (signed messages; failures are deterministic FAILED logs):
//!
//!   put <key> <value>       1..32768-byte value; overwrites
//!   del <key>               tombstone (idempotent, outputs "ok")
//!   cas <key> <old> <new>   "1" on swap; "0" on mismatch or absent
//!
//! Read handlers (SDD §17.4, unsigned node-local computes; may use the
//! host-injected `hb-state-keys` snapshot list):
//!
//!   get <key>               value bytes ("db: <key> is not set" if absent)
//!   has <key>               "1" / "0"
//!   keys [<prefix>]         newline-joined sorted live keys
//!   count [<prefix>]        decimal count of live keys
//!
//! `keys`/`count` are read handlers BY CONSTRUCTION: enumeration needs the
//! snapshot key list, which only the read path injects (`hb_get` is the
//! sandbox's only import and cannot enumerate) — a signed `keys` message is
//! refused at admission with the handler's URL, never answered wrongly.
//! `get` is refused on the exec path for the same reason a paid read would
//! be silly: reads are served free over the URL pipeline.

use harambee_abi::{Envelope, ExecOut, StateRead};

/// Marks a read handler (mirrors wasmvm.ReadForProcess / hns / gateway).
/// Reads run through the SAME exec path as actions, and the zero `from`
/// gate keeps the two disjoint without a protocol change (I-DR-4: a
/// committed message always carries a real sender; an address is a hash,
/// never zero).
const READ_PREFIX: &str = "read\x1f";
const READ_SEP: char = '\x1f';

/// Host-injected read context: the snapshot's key list.
const TAG_STATE_KEYS: &str = "hb-state-keys";

/// State-key namespace: every db entry lives under `db:<key>`.
const NS: &str = "db:";

/// Key length bound (bytes). Keeps a db key comfortably inside one URL
/// segment and far under any buffer in the pipeline.
const MAX_KEY: usize = 256;
/// Value bound (bytes): the host reads one value per `hb_get` call into the
/// declared 64 KiB buffer; half of it stays reserved for the envelope and
/// the call's scratch.
const MAX_VALUE: usize = 32 * 1024;
/// Listing bound: `keys`/`count` refuse to enumerate a namespace larger
/// than this rather than emit an unbounded proof input set.
const MAX_KEYS: usize = 4096;

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

/// Static admission check (state-free) shared with `execute`: the exact
/// same shapes both refuse. Read-handler names are refused HERE — a signed
/// `get`/`keys` message can never execute correctly on the action path, so
/// it is rejected at the door, before it can hold a slot.
pub fn validate(env: &Envelope) -> Result<(), String> {
    let data = String::from_utf8_lossy(&env.data);
    let fields: Vec<&str> = data.split_whitespace().collect();
    static_gates(&fields)
}

/// Execute one message against the state snapshot. A `read`-prefixed
/// payload from the zero wallet is a read handler; anything else is a db
/// action.
pub fn execute(env: &Envelope, st: &dyn StateRead) -> ExecOut {
    let data = String::from_utf8_lossy(&env.data);
    if env.from == [0u8; 32] && data.starts_with(READ_PREFIX) {
        let mut parts = data[READ_PREFIX.len()..].split(READ_SEP);
        let fn_name = parts.next().unwrap_or("");
        let args: Vec<&str> = parts.collect();
        return read(fn_name, &args, env, st);
    }
    let fields: Vec<&str> = data.split_whitespace().collect();
    if let Err(e) = static_gates(&fields) {
        return ExecOut::err(e);
    }
    action(&fields, st)
}

// ---------------------------------------------------------------------------
// Static gates (shared by validate and execute)
// ---------------------------------------------------------------------------

fn static_gates(fields: &[&str]) -> Result<(), String> {
    if fields.is_empty() {
        return Err("db: empty message".into());
    }
    match fields[0] {
        "put" => {
            if fields.len() != 3 {
                return Err("db: put requires <key> <value>".into());
            }
            check_key(fields[1])?;
            check_value(fields[2])?;
        }
        "del" => {
            if fields.len() != 2 {
                return Err("db: del requires <key>".into());
            }
            check_key(fields[1])?;
        }
        "cas" => {
            if fields.len() != 4 {
                return Err("db: cas requires <key> <old> <new>".into());
            }
            check_key(fields[1])?;
            check_value(fields[2])?;
            check_value(fields[3])?;
        }
        "get" => {
            return Err(
                "db: get is a read handler (GET /<process>/call/db/get/<key>)".into(),
            )
        }
        "has" => {
            return Err(
                "db: has is a read handler (GET /<process>/call/db/has/<key>)".into(),
            )
        }
        "keys" => {
            return Err(
                "db: keys is a read handler (GET /<process>/call/db/keys[/<prefix>])".into(),
            )
        }
        "count" => {
            return Err(
                "db: count is a read handler (GET /<process>/call/db/count[/<prefix>])".into(),
            )
        }
        other => return Err(format!("db: unknown action {other:?}")),
    }
    Ok(())
}

fn check_key(k: &str) -> Result<(), String> {
    if k.is_empty() {
        return Err("db: key must not be empty".into());
    }
    if k.len() > MAX_KEY {
        return Err(format!("db: key too long ({} bytes, max {MAX_KEY})", k.len()));
    }
    if k.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("db: key contains control bytes".into());
    }
    Ok(())
}

fn check_value(v: &str) -> Result<(), String> {
    if v.is_empty() {
        return Err("db: value must not be empty".into());
    }
    if v.len() > MAX_VALUE {
        return Err(format!(
            "db: value too large ({} bytes, max {MAX_VALUE})",
            v.len()
        ));
    }
    Ok(())
}

fn state_key(key: &str) -> String {
    format!("{NS}{key}")
}

/// The live value for a state key: `None` when the key is absent OR holds
/// a tombstone (empty value). The two are the same view by construction.
fn current(st: &dyn StateRead, key: &str) -> Option<Vec<u8>> {
    match st.get(key) {
        Some(v) if !v.is_empty() => Some(v),
        _ => None,
    }
}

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

// ---------------------------------------------------------------------------
// Action path
// ---------------------------------------------------------------------------

fn action(fields: &[&str], st: &dyn StateRead) -> ExecOut {
    match fields[0] {
        "put" => {
            let key = state_key(fields[1]);
            ExecOut {
                err: None,
                outputs: "ok".into(),
                diff: vec![(key.clone(), fields[2].as_bytes().to_vec())],
                reads: Vec::new(),
                writes: vec![key],
                emissions: Vec::new(),
            }
        }

        "del" => {
            let key = state_key(fields[1]);
            // The tombstone: empty value = absent. Idempotent — deleting an
            // absent key is a no-op that still reports "ok".
            ExecOut {
                err: None,
                outputs: "ok".into(),
                diff: vec![(key.clone(), Vec::new())],
                reads: Vec::new(),
                writes: vec![key],
                emissions: Vec::new(),
            }
        }

        "cas" => {
            let key = state_key(fields[1]);
            let matches = current(st, &key)
                .map(|v| v == fields[2].as_bytes())
                .unwrap_or(false);
            if matches {
                ExecOut {
                    err: None,
                    outputs: "1".into(),
                    diff: vec![(key.clone(), fields[3].as_bytes().to_vec())],
                    reads: vec![key.clone()],
                    writes: vec![key],
                    emissions: Vec::new(),
                }
            } else {
                // A mismatch is not an error: the caller learns "0" and no
                // state changes (an empty diff commits nothing).
                ExecOut {
                    err: None,
                    outputs: "0".into(),
                    diff: Vec::new(),
                    reads: vec![key],
                    writes: Vec::new(),
                    emissions: Vec::new(),
                }
            }
        }

        // Unreachable through admission (static_gates refuses the read
        // handlers first); kept as the defence-in-depth arm so execute() is
        // total even if it is ever called without validate().
        other => ExecOut::err(format!("db: {other:?} is not an action")),
    }
}

// ---------------------------------------------------------------------------
// Read handlers (SDD §17.4) — served over the URL pipeline, never mutate.
// ---------------------------------------------------------------------------

fn read(fn_name: &str, args: &[&str], env: &Envelope, st: &dyn StateRead) -> ExecOut {
    match fn_name {
        "get" => {
            if args.len() != 1 || args[0].is_empty() {
                return ExecOut::err("db: get requires <key>");
            }
            if let Err(e) = check_key(args[0]) {
                return ExecOut::err(e);
            }
            let key = state_key(args[0]);
            match current(st, &key) {
                Some(v) => ExecOut {
                    err: None,
                    outputs: String::from_utf8_lossy(&v).into_owned(),
                    diff: Vec::new(),
                    reads: vec![key],
                    writes: Vec::new(),
                    emissions: Vec::new(),
                },
                None => ExecOut::err(format!("db: {:?} is not set", args[0])),
            }
        }

        "has" => {
            if args.len() != 1 || args[0].is_empty() {
                return ExecOut::err("db: has requires <key>");
            }
            if let Err(e) = check_key(args[0]) {
                return ExecOut::err(e);
            }
            let key = state_key(args[0]);
            let exists = current(st, &key).is_some();
            ExecOut {
                err: None,
                outputs: if exists { "1".into() } else { "0".into() },
                diff: Vec::new(),
                reads: vec![key],
                writes: Vec::new(),
                emissions: Vec::new(),
            }
        }

        // Enumeration comes from the snapshot key list (`hb-state-keys`):
        // hb_get cannot enumerate, so this is the only correct source. The
        // list mirrors hns `all`: reads stay empty because the client's
        // proof inputs are the snapshot itself (node-local, unsigned).
        "keys" | "count" => {
            let prefix = args.first().copied().unwrap_or("");
            let mut keys: Vec<String> = Vec::new();
            for k in state_keys(env) {
                if !k.starts_with(NS) {
                    continue;
                }
                let short = &k[NS.len()..];
                if !short.starts_with(prefix) {
                    continue;
                }
                // Tombstones are absent — skip them without a read.
                if current(st, &k).is_some() {
                    keys.push(short.to_string());
                }
            }
            if keys.len() > MAX_KEYS {
                return ExecOut::err(format!("db: too many keys (> {MAX_KEYS})"));
            }
            keys.sort();
            let outputs = if fn_name == "keys" {
                keys.join("\n")
            } else {
                keys.len().to_string()
            };
            ExecOut {
                err: None,
                outputs,
                diff: Vec::new(),
                reads: Vec::new(),
                writes: Vec::new(),
                emissions: Vec::new(),
            }
        }

        other => ExecOut::err(format!("db: unknown read handler {other:?}")),
    }
}

// ---------------------------------------------------------------------------
// Unit tests over a local state map — the same strings the Go golden tests
// pin through the real host (wazero, ABI v1, resolver path).
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct MapState(BTreeMap<String, Vec<u8>>);

    impl StateRead for MapState {
        fn get(&self, key: &str) -> Option<Vec<u8>> {
            self.0.get(key).cloned()
        }
    }

    fn apply(st: &mut MapState, out: &ExecOut) {
        assert!(out.err.is_none(), "apply on failed exec: {:?}", out.err);
        for (k, v) in &out.diff {
            st.0.insert(k.clone(), v.clone());
        }
    }

    /// A signed-dispatch envelope (real sender → action path).
    fn op(data: &str) -> Envelope {
        Envelope {
            data: data.as_bytes().to_vec(),
            from: [7u8; 32],
            from_process: String::new(),
            process_id: "hbdemo".into(),
            parent_tx: [0u8; 32],
            emit_index: 0,
            timestamp: 1_700_000_000,
            nonce: 1,
            tags: Vec::new(),
        }
    }

    /// An unsigned read envelope carrying the snapshot key list.
    fn rd(payload: &str, keys: &[&str]) -> Envelope {
        Envelope {
            data: format!("{READ_PREFIX}{payload}").into_bytes(),
            from: [0u8; 32],
            from_process: String::new(),
            process_id: "hbdemo".into(),
            parent_tx: [0u8; 32],
            emit_index: 0,
            timestamp: 1_700_000_000,
            nonce: 1,
            tags: vec![(TAG_STATE_KEYS.into(), keys.join("\n"))],
        }
    }

    fn run(data: &str, st: &MapState) -> ExecOut {
        execute(&op(data), st)
    }

    fn read_out(payload: &str, keys: &[&str], st: &MapState) -> ExecOut {
        execute(&rd(payload, keys), st)
    }

    #[test]
    fn put_get_roundtrip() {
        let mut st = MapState::default();
        let out = run("put greeting hello", &st);
        assert_eq!(out.outputs, "ok");
        assert_eq!(out.writes, vec!["db:greeting"]);
        assert_eq!(out.diff, vec![("db:greeting".into(), b"hello".to_vec())]);
        apply(&mut st, &out);

        let out = read_out("get\x1fgreeting", &["db:greeting"], &st);
        assert_eq!(out.err, None);
        assert_eq!(out.outputs, "hello");
        assert_eq!(out.reads, vec!["db:greeting"]);
        assert!(out.diff.is_empty());
    }

    #[test]
    fn put_overwrites() {
        let mut st = MapState::default();
        let one = run("put k one", &st);
        apply(&mut st, &one);
        let two = run("put k two", &st);
        apply(&mut st, &two);
        let out = read_out("get\x1fk", &["db:k"], &st);
        assert_eq!(out.outputs, "two");
    }

    #[test]
    fn del_is_a_tombstone() {
        let mut st = MapState::default();
        let put = run("put k v", &st);
        apply(&mut st, &put);
        let out = run("del k", &st);
        assert_eq!(out.outputs, "ok");
        assert_eq!(out.diff, vec![("db:k".into(), Vec::new())]);
        apply(&mut st, &out);

        let got = read_out("get\x1fk", &["db:k"], &st);
        assert_eq!(got.err.as_deref(), Some("db: \"k\" is not set"));
        let has = read_out("has\x1fk", &["db:k"], &st);
        assert_eq!(has.outputs, "0");
        // Idempotent delete.
        let again = run("del k", &st);
        assert_eq!(again.err, None);
    }

    #[test]
    fn missing_key_reads() {
        let st = MapState::default();
        let got = read_out("get\x1fnope", &[], &st);
        assert_eq!(got.err.as_deref(), Some("db: \"nope\" is not set"));
        let has = read_out("has\x1fnope", &[], &st);
        assert_eq!(has.outputs, "0");
        assert_eq!(has.err, None);
    }

    #[test]
    fn cas_swaps_and_mismatches() {
        let mut st = MapState::default();
        let put = run("put k one", &st);
        apply(&mut st, &put);

        let hit = run("cas k one two", &st);
        assert_eq!(hit.outputs, "1");
        assert_eq!(hit.reads, vec!["db:k"]);
        assert_eq!(hit.writes, vec!["db:k"]);
        assert_eq!(hit.diff, vec![("db:k".into(), b"two".to_vec())]);
        apply(&mut st, &hit);

        let miss = run("cas k one three", &st);
        assert_eq!(miss.outputs, "0");
        assert_eq!(miss.reads, vec!["db:k"]);
        assert!(miss.writes.is_empty());
        assert!(miss.diff.is_empty());

        // A tombstone reads as absent: cas against it always misses.
        let del = run("del k", &st);
        apply(&mut st, &del);
        let gone = run("cas k two four", &st);
        assert_eq!(gone.outputs, "0");
    }

    #[test]
    fn keys_and_count_are_sorted_and_skip_tombstones() {
        let mut st = MapState::default();
        for cmd in ["put b 1", "put a 2", "put user:z 3", "put user:a 4", "put dead x"] {
            let out = run(cmd, &st);
            apply(&mut st, &out);
        }
        let del = run("del dead", &st);
        apply(&mut st, &del);

        let all = ["db:a", "db:b", "db:user:a", "db:user:z", "db:dead"];
        let out = read_out("keys", &all, &st);
        assert_eq!(out.err, None);
        assert_eq!(out.outputs, "a\nb\nuser:a\nuser:z");

        let scoped = read_out("keys\x1fuser:", &all, &st);
        assert_eq!(scoped.outputs, "user:a\nuser:z");

        let none = read_out("keys\x1fnope:", &all, &st);
        assert_eq!(none.outputs, "");

        let cnt = read_out("count", &all, &st);
        assert_eq!(cnt.outputs, "4");
        let cnt2 = read_out("count\x1fuser:", &all, &st);
        assert_eq!(cnt2.outputs, "2");
    }

    #[test]
    fn unknown_and_malformed_are_refused_exactly() {
        let st = MapState::default();
        assert_eq!(run("", &st).err.as_deref(), Some("db: empty message"));
        assert_eq!(
            run("frobnicate x", &st).err.as_deref(),
            Some("db: unknown action \"frobnicate\"")
        );
        assert_eq!(
            run("put onlykey", &st).err.as_deref(),
            Some("db: put requires <key> <value>")
        );
        assert_eq!(
            run("del", &st).err.as_deref(),
            Some("db: del requires <key>")
        );
        assert_eq!(
            run("cas k one", &st).err.as_deref(),
            Some("db: cas requires <key> <old> <new>")
        );
        assert_eq!(
            run("put k", &st).err.as_deref(),
            Some("db: put requires <key> <value>")
        );
    }

    #[test]
    fn read_handlers_are_refused_on_the_action_path() {
        let st = MapState::default();
        assert_eq!(
            run("get k", &st).err.as_deref(),
            Some("db: get is a read handler (GET /<process>/call/db/get/<key>)")
        );
        assert_eq!(
            run("keys", &st).err.as_deref(),
            Some("db: keys is a read handler (GET /<process>/call/db/keys[/<prefix>])")
        );
        assert_eq!(
            run("count", &st).err.as_deref(),
            Some("db: count is a read handler (GET /<process>/call/db/count[/<prefix>])")
        );
        // A SIGNED message that fakes the read prefix never reaches a read
        // handler — the zero-wallet gate routes it to the action path.
        let fake = execute(&op(&format!("{READ_PREFIX}get\x1fk")), &st);
        assert!(
            fake.err.as_deref().unwrap_or("").contains("unknown action"),
            "fake read reached a handler: {:?}",
            fake.err
        );
    }

    #[test]
    fn bounds_are_pinned() {
        let long_key = "k".repeat(MAX_KEY + 1);
        let big_val = "v".repeat(MAX_VALUE + 1);

        let st = MapState::default();
        let e = run(&format!("put {long_key} v"), &st).err.unwrap_or_default();
        assert_eq!(
            e,
            format!("db: key too long ({} bytes, max {MAX_KEY})", MAX_KEY + 1)
        );

        let e = run(&format!("put k {big_val}"), &st).err.unwrap_or_default();
        assert_eq!(
            e,
            format!(
                "db: value too large ({} bytes, max {MAX_VALUE})",
                MAX_VALUE + 1
            )
        );

        let e = run("put k\x01bad v", &st).err.unwrap_or_default();
        assert_eq!(e, "db: key contains control bytes");
    }

    #[test]
    fn unknown_read_handler() {
        let st = MapState::default();
        let out = read_out("frobnicate\x1fx", &[], &st);
        assert_eq!(
            out.err.as_deref(),
            Some("db: unknown read handler \"frobnicate\"")
        );
    }

    #[test]
    fn validate_matches_execute_gates() {
        // Everything execute refuses at its door, validate refuses at the
        // door too — admission ∘ execution agree.
        for data in [
            "frobnicate x",
            "put onlykey",
            "put k",
            "del",
            "cas k one",
            "get k",
            "has k",
            "keys",
            "count",
            "",
        ] {
            let env = op(data);
            let v = validate(&env);
            let e = execute(&env, &MapState::default());
            assert_eq!(
                v.err().as_deref(),
                e.err.as_deref(),
                "gate disagreement on {data:?}"
            );
        }
        // And everything valid passes both.
        let st = MapState::default();
        for data in ["put k v", "del k", "cas k a b"] {
            assert_eq!(validate(&op(data)), Ok(()), "valid op refused: {data:?}");
            let _ = execute(&op(data), &st);
        }
    }
}
