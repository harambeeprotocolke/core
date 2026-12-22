//! The HNS state machine: actions, admission, and read handlers.
//!
//! This is a mechanical port of the native `NameRegistryProcess`, and the
//! equivalence is what the Go parity test holds it to: same actions, same
//! error text (exact strings), same outputs, same stored bytes.

use harambee_abi::{to_hex, Envelope, ExecOut, StateRead};
use serde::{Deserialize, Serialize};

/// The rental period a register or renew grants (SDD §21.5 anti-squatting:
/// names are rented, renewable, and re-registrable once expired).
///
/// A purchase may buy a whole number of these via `dur=<years>`; the default
/// is one, which reproduces the original single-year rental byte-for-byte.
const RENTAL_SECONDS: i64 = 365 * 24 * 60 * 60;

/// The longest rental a purchase may buy, in years. Bounds the expiry
/// arithmetic (years × RENTAL_SECONDS stays far inside i64) and keeps a name's
/// price expressible by a node's quote.
const MAX_YEARS: i64 = 100;

/// Marks a read handler. Reads are served through the SAME exec path as
/// actions — one envelope, one artifact instance, one fuel budget — so the
/// module runs exactly the code it ships.
///
/// The gate on `from` being the zero wallet keeps the two disjoint WITHOUT a
/// protocol change: a committed message always carries a real sender (I-DR-4:
/// a write requires a valid signature, and an address is a hash, never zero).
/// So a user who submits `read all` as a transaction reaches the action path
/// and is refused with `unknown action`, exactly as the native module does —
/// a host-initiated read, which is unsigned, is the only thing that routes
/// here.
///
/// Fields are unit-separated (0x1F), not space-separated. The pipeline hands
/// the handler path segments, and re-splitting on whitespace would collapse
/// an empty or all-blank segment; the native Reader takes its `[]string`
/// directly and never round-trips, so arguments must survive byte-for-byte
/// for the two to stay equivalent.
const READ_PREFIX: &str = "read\x1f";
const READ_SEP: char = '\x1f';

/// Host-injected read context. `hb-state-keys` is the snapshot's key list —
/// `env.hb_get` is the sandbox's ONLY import and cannot enumerate, so a
/// handler that walks the registry (`all`, `gateways`) is handed the keys and
/// fetches values through the normal point lookup. `hb-now` is the serving
/// node's clock, used only by `gateways` — matching the native read, which
/// filters on `time.Now()`. Both are read-only, node-local, and unsigned by
/// design (I-DR-1..3).
const TAG_STATE_KEYS: &str = "hb-state-keys";
const TAG_NOW: &str = "hb-now";

// ---------------------------------------------------------------------------
// Records — the stored JSON is a public contract, read directly by Go.
// ---------------------------------------------------------------------------

/// A per-path routing hint (`AppRoute` has NO json tags in Go, so it emits
/// capitalized keys; `NodeRef` does have them, so it emits lowercase).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AppRoute {
    #[serde(rename = "Path")]
    pub path: String,
    #[serde(rename = "Target")]
    pub target: String,
}

/// A serving-node routing hint.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeRef {
    pub id: String,
    pub locality: String,
}

/// A registry entry. `owner` is a 32-byte wallet, which `json.Marshal` emits
/// as an ARRAY OF NUMBERS — not hex — so serde's default array encoding is
/// exactly right. `routes`/`nodes` are `Option` so that absent marshals as
/// `null` (Go's nil slice) while `[]` marshals as `[]` (Go's empty slice).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NameRecord {
    pub name: String,
    pub owner: [u8; 32],
    pub target: String,
    pub routes: Option<Vec<AppRoute>>,
    pub nodes: Option<Vec<NodeRef>>,
    #[serde(rename = "expiresAt")]
    pub expires_at: i64,
}

// ---------------------------------------------------------------------------
// Action path
// ---------------------------------------------------------------------------

/// Envelope → outputs. A `read`-prefixed payload from an unsigned sender is
/// a read handler; anything else is a registry action.
pub fn execute(env: &Envelope, st: &dyn StateRead) -> ExecOut {
    let data = String::from_utf8_lossy(&env.data);
    if env.from == [0u8; 32] && data.starts_with(READ_PREFIX) {
        let mut parts = data[READ_PREFIX.len()..].split(READ_SEP);
        let fn_name = parts.next().unwrap_or("");
        let args: Vec<&str> = parts.collect();
        return read(fn_name, &args, env, st);
    }
    let fields: Vec<&str> = data.split_whitespace().collect();
    action(&fields, env, st)
}

fn action(fields: &[&str], env: &Envelope, st: &dyn StateRead) -> ExecOut {
    if fields.is_empty() {
        return ExecOut::err("hns: empty message");
    }
    if fields.len() < 2 || fields[1].is_empty() {
        return ExecOut::err(format!("hns: {} requires a name", fields[0]));
    }
    // Canonical lowercase: the registry stores and resolves names
    // case-insensitively (hostnames are, and browsers lowercase the Host
    // header), so `Explorer.hb` and `explorer.hb` are the SAME name.
    let name = fields[1].to_lowercase();
    let key = name_key(&name);
    let raw = st.get(&key);

    match fields[0] {
        // A taken name is refused; an expired one may be re-registered
        // (anti-squatting, §21.5). Subdomains are controlled by the parent's
        // owner: api.tiktok.hb needs tiktok.hb registered and owned by the
        // sender.
        "register" => {
            // Positional: name, then an OPTIONAL owner hex (a token with no
            // '='). Everything after is a trailing key=value option. Parsed
            // FIRST, before any state read: syntax is state-free, and for the
            // pre-existing forms this consumes everything, so `register x.hb`
            // and `register x.hb <owner>` reach exactly the checks they
            // always did.
            let mut owner = env.from;
            let mut rest = &fields[2..];
            if !rest.is_empty() && !rest[0].contains('=') {
                match parse_addr(rest[0]) {
                    Ok(a) => owner = a,
                    Err(e) => return ExecOut::err(e),
                }
                rest = &rest[1..];
            }
            let opts = match parse_options(rest) {
                Ok(o) => o,
                Err(e) => return ExecOut::err(e),
            };
            if let Err(e) = refuse_spent_payment(st, &opts.pay) {
                return ExecOut::err(e);
            }
            if let Some(raw) = &raw {
                let cur: NameRecord = match serde_json::from_slice(raw) {
                    Ok(r) => r,
                    Err(e) => return ExecOut::err(format!("hns: unmarshal name {:?}: {}", name, e)),
                };
                if cur.expires_at > env.timestamp {
                    return ExecOut::err(format!(
                        "hns: {:?} is already registered (expires {})",
                        name, cur.expires_at
                    ));
                }
            }
            if let Some(parent) = parent_name(&name) {
                if let Some(praw) = st.get(&name_key(&parent)) {
                    let p: NameRecord = match serde_json::from_slice(&praw) {
                        Ok(r) => r,
                        Err(e) => return ExecOut::err(format!("hns: unmarshal parent {:?}: {}", parent, e)),
                    };
                    if p.expires_at <= env.timestamp {
                        return ExecOut::err(format!("hns: parent {:?} is expired", parent));
                    }
                    if p.owner != env.from {
                        return ExecOut::err(format!(
                            "hns: {:?} is controlled by its parent {:?}'s owner (I-NAME-2)",
                            name, parent
                        ));
                    }
                }
            }
            // Positional split already done above; the record is now built
            // from the parsed owner and rental length.
            let rec = NameRecord {
                name: name.clone(),
                owner,
                expires_at: env.timestamp + opts.years * RENTAL_SECONDS,
                ..Default::default()
            };
            let mut out = written(format!("ok registered {}", name), key, json(&rec));
            // The payment is part of the same write set as the name, so a
            // purchase and its spent payment land (or fail) together.
            record_payment(&mut out, &opts.pay, &name);
            out
        }

        "settarget" => {
            if fields.len() != 3 {
                return ExecOut::err("hns: settarget requires <name> <target>");
            }
            let mut rec = match owner_record(&key, raw.as_deref(), env.from) {
                Ok(r) => r,
                Err(e) => return ExecOut::err(e),
            };
            if !valid_target(fields[2]) {
                return ExecOut::err("hns: target must be app:<name>, process:<id>, or asset:<path>");
            }
            rec.target = fields[2].to_string();
            written(format!("ok target {} \u{2192} {}", name, fields[2]), key, json(&rec))
        }

        "setroutes" => {
            if fields.len() != 3 {
                return ExecOut::err("hns: setroutes requires <name> <routes-json>");
            }
            let mut rec = match owner_record(&key, raw.as_deref(), env.from) {
                Ok(r) => r,
                Err(e) => return ExecOut::err(e),
            };
            match serde_json::from_slice::<Vec<AppRoute>>(fields[2].as_bytes()) {
                Ok(routes) => rec.routes = Some(routes),
                Err(_) => return ExecOut::err("hns: setroutes: routes not valid JSON".to_string()),
            }
            written(format!("ok routes {}", name), key, json(&rec))
        }

        "setnodes" => {
            if fields.len() != 3 {
                return ExecOut::err("hns: setnodes requires <name> <nodes-json>");
            }
            let mut rec = match owner_record(&key, raw.as_deref(), env.from) {
                Ok(r) => r,
                Err(e) => return ExecOut::err(e),
            };
            match serde_json::from_slice::<Vec<NodeRef>>(fields[2].as_bytes()) {
                Ok(nodes) => rec.nodes = Some(nodes),
                Err(_) => return ExecOut::err("hns: setnodes: nodes not valid JSON".to_string()),
            }
            written(format!("ok nodes {}", name), key, json(&rec))
        }

        "transfer" => {
            if fields.len() != 3 {
                return ExecOut::err("hns: transfer requires <name> <owner-hex>");
            }
            let mut rec = match owner_record(&key, raw.as_deref(), env.from) {
                Ok(r) => r,
                Err(e) => return ExecOut::err(e),
            };
            match parse_addr(fields[2]) {
                Ok(a) => rec.owner = a,
                Err(e) => return ExecOut::err(e),
            }
            written(format!("ok transferred {}", name), key, json(&rec))
        }

        "renew" => {
            // Syntax first — see the register branch. For `renew x.hb` this
            // consumes nothing and returns the default, so the pre-existing
            // form reaches `owner_record` exactly as it always did.
            let opts = match parse_options(&fields[2..]) {
                Ok(o) => o,
                Err(e) => return ExecOut::err(e),
            };
            if let Err(e) = refuse_spent_payment(st, &opts.pay) {
                return ExecOut::err(e);
            }
            let mut rec = match owner_record(&key, raw.as_deref(), env.from) {
                Ok(r) => r,
                Err(e) => return ExecOut::err(e),
            };
            // Renewal extends from the current expiry, but never from a point
            // already in the past — an expired name renews from NOW, so the
            // rental always buys a full period forward.
            let base = rec.expires_at.max(env.timestamp);
            rec.expires_at = base + opts.years * RENTAL_SECONDS;
            let mut out = written(format!("ok renewed {}", name), key, json(&rec));
            record_payment(&mut out, &opts.pay, &name);
            out
        }

        // Anyone may register a gateway URL — the registry just collects them.
        // Gateways re-register periodically to stay in the list. The URL is
        // NOT normalized: gateways are matched by exact URL, not hostname.
        "register_gateway" => {
            let gw_key = format!("g:{}", fields[1]);
            let rec = NameRecord {
                name: fields[1].to_string(),
                owner: env.from,
                expires_at: env.timestamp + RENTAL_SECONDS,
                ..Default::default()
            };
            written(format!("ok gateway {}", fields[1]), gw_key, json(&rec))
        }

        other => ExecOut::err(format!("hns: unknown action {:?}", other)),
    }
}

/// Loads a name's record, enforcing existence and ownership (I-NAME-2: only
/// the owner may mutate the alias or transfer the name).
fn owner_record(key: &str, raw: Option<&[u8]>, from: [u8; 32]) -> Result<NameRecord, String> {
    let raw = match raw {
        Some(r) => r,
        None => return Err(format!("hns: {:?} is not registered", trim_name_key(key))),
    };
    let rec: NameRecord = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
    if rec.owner != from {
        return Err(format!(
            "hns: {:?} is owned by {}, not the sender (I-NAME-2)",
            rec.name,
            to_hex(&rec.owner)
        ));
    }
    Ok(rec)
}

// ---------------------------------------------------------------------------
// Read handlers (SDD §17.4) — served over the URL pipeline, never mutate.
// ---------------------------------------------------------------------------

fn read(fn_name: &str, args: &[&str], env: &Envelope, st: &dyn StateRead) -> ExecOut {
    let fargs = args;
    match fn_name {
        // The full record — target plus routing hints (I-NAME-4). Returned
        // byte-for-byte as stored: clients parse the JSON themselves.
        "resolve" => {
            if fargs.len() != 1 || fargs[0].is_empty() {
                return ExecOut::err("hns: resolve requires <name>");
            }
            let key = name_key(fargs[0]);
            let raw = match st.get(&key) {
                Some(r) => r,
                None => return ExecOut::err(format!("hns: {:?} is not registered", fargs[0])),
            };
            ExecOut {
                err: None,
                outputs: String::from_utf8_lossy(&raw).into_owned(),
                diff: Vec::new(),
                reads: vec![key],
                writes: Vec::new(),
                emissions: Vec::new(),
            }
        }

        "owner" => {
            if fargs.len() != 1 || fargs[0].is_empty() {
                return ExecOut::err("hns: owner requires <name>");
            }
            let key = name_key(fargs[0]);
            let raw = match st.get(&key) {
                Some(r) => r,
                None => return ExecOut::err(format!("hns: {:?} is not registered", fargs[0])),
            };
            let rec: NameRecord = match serde_json::from_slice(&raw) {
                Ok(r) => r,
                Err(e) => return ExecOut::err(e.to_string()),
            };
            ExecOut {
                err: None,
                outputs: to_hex(&rec.owner),
                diff: Vec::new(),
                reads: vec![key],
                writes: Vec::new(),
                emissions: Vec::new(),
            }
        }

        // Every registered name, sorted by name — the registry's own listing.
        "all" => {
            let mut recs: Vec<NameRecord> = Vec::new();
            for k in state_keys(env) {
                if !k.starts_with("n:") {
                    continue;
                }
                if let Some(raw) = st.get(&k) {
                    // An undecodable record is skipped rather than failing the
                    // whole listing, exactly as the native read does.
                    if let Ok(rec) = serde_json::from_slice::<NameRecord>(&raw) {
                        recs.push(rec);
                    }
                }
            }
            recs.sort_by(|a, b| a.name.cmp(&b.name));
            ExecOut {
                err: None,
                outputs: serde_json::to_string(&recs).unwrap_or_else(|_| "[]".into()),
                diff: Vec::new(),
                reads: Vec::new(),
                writes: Vec::new(),
                emissions: Vec::new(),
            }
        }

        // Registered gateway URLs that have not yet expired.
        "gateways" => {
            let now = env
                .tag(TAG_NOW)
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);
            let mut gws: Vec<String> = Vec::new();
            for k in state_keys(env) {
                if !k.starts_with("g:") {
                    continue;
                }
                if let Some(raw) = st.get(&k) {
                    if let Ok(rec) = serde_json::from_slice::<NameRecord>(&raw) {
                        if rec.expires_at > now {
                            gws.push(rec.name);
                        }
                    }
                }
            }
            gws.sort();
            ExecOut {
                err: None,
                outputs: format!("{{\"gateways\":{}}}", serde_json::to_string(&gws).unwrap_or_else(|_| "[]".into())),
                diff: Vec::new(),
                reads: Vec::new(),
                writes: Vec::new(),
                emissions: Vec::new(),
            }
        }

        other => ExecOut::err(format!("hns: unknown read handler {:?}", other)),
    }
}

// ---------------------------------------------------------------------------
// Admission (SDD §9.2): a message that could NEVER execute is refused at the
// door, before it can hold a slot.
// ---------------------------------------------------------------------------

pub fn validate(env: &Envelope) -> Result<(), String> {
    let data = String::from_utf8_lossy(&env.data);
    let fields: Vec<&str> = data.split_whitespace().collect();
    let first = match fields.first() {
        Some(f) => *f,
        None => return Err("hns: empty message".into()),
    };
    match first {
        "register" => {
            if fields.len() < 2 || fields[1].is_empty() {
                return Err("hns: register requires <name> [<owner-hex>]".into());
            }
            // An owner hex is a token with no '='; anything after it is a
            // trailing option (dur=…, pay=…).
            let mut rest = &fields[2..];
            if !rest.is_empty() && !rest[0].contains('=') {
                parse_addr(rest[0]).map_err(|e| format!("hns: register: {}", e))?;
                rest = &rest[1..];
            }
            parse_options(rest)?;
            Ok(())
        }
        "settarget" => {
            if fields.len() != 3 || fields[1].is_empty() {
                return Err("hns: settarget requires <name> <target>".into());
            }
            if !valid_target(fields[2]) {
                return Err("hns: target must be app:<name>, process:<id>, or asset:<path>".into());
            }
            Ok(())
        }
        "setroutes" => {
            if fields.len() != 3 {
                return Err("hns: setroutes requires <name> <routes-json>".into());
            }
            serde_json::from_slice::<Vec<AppRoute>>(fields[2].as_bytes())
                .map_err(|_| "hns: setroutes: routes not valid JSON".to_string())?;
            Ok(())
        }
        "setnodes" => {
            if fields.len() != 3 {
                return Err("hns: setnodes requires <name> <nodes-json>".into());
            }
            serde_json::from_slice::<Vec<NodeRef>>(fields[2].as_bytes())
                .map_err(|_| "hns: setnodes: nodes not valid JSON".to_string())?;
            Ok(())
        }
        "transfer" => {
            if fields.len() != 3 || fields[1].is_empty() {
                return Err("hns: transfer requires <name> <owner-hex>".into());
            }
            parse_addr(fields[2]).map_err(|e| format!("hns: transfer: {}", e))?;
            Ok(())
        }
        "renew" => {
            if fields.len() < 2 || fields[1].is_empty() {
                return Err("hns: renew requires <name>".into());
            }
            parse_options(&fields[2..])?;
            Ok(())
        }
        "register_gateway" => {
            if fields.len() != 2 || fields[1].is_empty() {
                return Err("hns: register_gateway requires <url>".into());
            }
            Ok(())
        }
        // Engine-level management commands, intercepted by the engine before
        // VM execution: whitelisted so the genesis renunciation of the core
        // hns process passes admission.
        "setowner" => {
            if fields.len() != 2 || fields[1].is_empty() {
                return Err("hns: setowner requires <new-owner|nil>".into());
            }
            Ok(())
        }
        "topup" | "setfeepolicy" | "delete" => Ok(()),
        other => Err(format!("hns: unknown action {:?}", other)),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn name_key(name: &str) -> String {
    format!("n:{}", name.to_lowercase())
}

fn trim_name_key(key: &str) -> &str {
    key.strip_prefix("n:").unwrap_or(key)
}

/// The parent of a dotted name ("api.tiktok.hb" → "tiktok.hb"). A name with no
/// dot, or a trailing dot, has no parent.
fn parent_name(name: &str) -> Option<String> {
    let i = name.find('.')?;
    if i == name.len() - 1 {
        return None;
    }
    Some(name[i + 1..].to_string())
}

/// The alias form: app:<name>, process:<id>, asset:<path>.
fn valid_target(target: &str) -> bool {
    ["app:", "process:", "asset:"]
        .iter()
        .any(|p| target.starts_with(p) && target.len() > p.len())
}

/// A purchase's trailing options.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Purchase {
    /// Rental length in YEARS. Default 1 — the original single-year rental,
    /// so a purchase with no `dur=` behaves exactly as it always did.
    years: i64,
    /// The payment transaction id, normalized to lowercase hex, or `None` for
    /// a purchase that carried no `pay=`.
    pay: Option<String>,
}

/// The state key a payment is recorded under — one payment, one purchase.
fn pay_key(tx: &str) -> String {
    format!("pay:{}", tx)
}

/// Parses a purchase's trailing options: `dur=<years>` and `pay=<txid>`.
///
/// Options are strictly TRAILING — everything before them is positional and a
/// token containing '=' after the positionals is an option. That keeps every
/// pre-existing form byte-identical (`register x.hb`, `register x.hb <owner>`
/// and `renew x.hb` parse exactly as they always did) while the two options
/// are purely additive.
///
/// # What the module does with `pay=` — and what it deliberately does not
///
/// Price is a node-local quote, never a chain fact: each node names its own
/// price and refuses to admit a purchase it was not paid for (P1/P4), so a
/// number compiled into this artifact would be every node asserting a figure
/// none of them agree on. The module therefore never prices and never reads a
/// ledger.
///
/// What it does do is RECORD the payment: a purchase that carried `pay=`
/// writes `pay:<txid> → <name>` and refuses any later purchase naming a txid
/// that is already recorded. That makes "one payment buys one name" a chain
/// fact — durable across restarts, and identical on every node because the
/// same bytes produce it at exec rather than a node-local check that could
/// differ (or expire) between two nodes. The admitting node checks the
/// transfer too — is there a payment, to MY wallet, from this sender, for at
/// least my price, and unspent — but that check only saves a slot; this one
/// is authoritative.
///
/// The id is bounded to 64 hex characters so a purchase can never write an
/// arbitrarily large key into the registry.
fn parse_options(tokens: &[&str]) -> Result<Purchase, String> {
    let mut years: i64 = 1; // the original single-year rental
    let mut pay: Option<String> = None;
    for t in tokens {
        let (k, v) = match t.split_once('=') {
            Some(kv) => kv,
            None => {
                return Err(format!(
                    "hns: unexpected argument {:?} (options are key=value: dur=<years>, pay=<txid>)",
                    t
                ))
            }
        };
        match k {
            "dur" => {
                years = v
                    .parse::<i64>()
                    .ok()
                    .filter(|y| (1..=MAX_YEARS).contains(y))
                    .ok_or_else(|| {
                        format!(
                            "hns: dur must be a whole number of years in 1..={} (got {:?})",
                            MAX_YEARS, v
                        )
                    })?;
            }
            "pay" => {
                // Lowercased so `pay=AB…` and `pay=ab…` are the SAME key —
                // otherwise one payment could be spent twice by changing its
                // case. The value is deliberately NOT echoed in the error: a
                // rejection message must not grow with its input.
                let norm = v.to_ascii_lowercase();
                if norm.len() != 64 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("hns: pay must be 64 hex characters".into());
                }
                pay = Some(norm);
            }
            _ => {
                return Err(format!(
                    "hns: unknown option {:?} (expected dur=<years> or pay=<txid>)",
                    t
                ))
            }
        }
    }
    Ok(Purchase { years, pay })
}

/// Refuses a purchase whose payment has already bought a name.
///
/// Checked before any other state work in both purchase actions: the sender
/// needs to learn that their money is spent rather than that the name is
/// taken, and a direct key read is cheaper than the record unmarshal.
fn refuse_spent_payment(st: &dyn StateRead, pay: &Option<String>) -> Result<(), String> {
    let tx = match pay {
        Some(tx) => tx,
        None => return Ok(()),
    };
    match st.get(&pay_key(tx)) {
        Some(bought) => Err(format!(
            "hns: payment {} has already been used (bought {:?})",
            tx,
            String::from_utf8_lossy(&bought)
        )),
        None => Ok(()),
    }
}

/// Records the payment that bought a name, making single-use a chain fact.
fn record_payment(out: &mut ExecOut, pay: &Option<String>, name: &str) {
    let tx = match pay {
        Some(tx) => tx,
        None => return,
    };
    let k = pay_key(tx);
    out.diff.push((k.clone(), name.as_bytes().to_vec()));
    out.writes.push(k);
}

/// Decodes a 32-byte lowercase-hex address.
fn parse_addr(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 {
        return Err(format!("bad address {:?}", s));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hexval(s.as_bytes()[2 * i])?;
        let lo = hexval(s.as_bytes()[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hexval(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("bad address".into()),
    }
}

/// Serializes a record. A record is a plain data structure, so this cannot
/// fail — but a swallowed failure here would write empty state, so it traps.
fn json(rec: &NameRecord) -> Vec<u8> {
    serde_json::to_vec(rec).expect("hns: NameRecord serialization cannot fail")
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

/// The snapshot's key list, as injected by the host for read handlers.
fn state_keys(env: &Envelope) -> Vec<String> {
    env.tag(TAG_STATE_KEYS)
        .map(|v| v.split('\n').filter(|s| !s.is_empty()).map(str::to_string).collect())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Unit tests over a local state map — the same golden JSON the Go side emits.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone)]
    struct MapState(std::collections::HashMap<String, Vec<u8>>);

    impl StateRead for MapState {
        fn get(&self, key: &str) -> Option<Vec<u8>> {
            self.0.get(key).cloned()
        }
    }

    fn env(data: &str, from: [u8; 32], ts: i64) -> Envelope {
        Envelope {
            data: data.as_bytes().to_vec(),
            from,
            from_process: String::new(),
            process_id: "hns".into(),
            parent_tx: [0u8; 32],
            emit_index: 0,
            timestamp: ts,
            nonce: 0,
            tags: Vec::new(),
        }
    }

    fn read_env(fn_name: &str, args: &[&str], from: [u8; 32], ts: i64) -> Envelope {
        let mut data = format!("read\x1f{fn_name}");
        for a in args {
            data.push(READ_SEP);
            data.push_str(a);
        }
        let mut e = env("", from, ts);
        e.data = data.into_bytes();
        e
    }

    fn run(st: &mut MapState, msg: &Envelope) -> Result<(String, Vec<u8>), String> {
        let out = execute(msg, st);
        match out.err {
            Some(e) => Err(e),
            None => {
                for (k, v) in out.diff {
                    st.0.insert(k, v);
                }
                Ok((out.outputs, Vec::new()))
            }
        }
    }

    /// The stored bytes must match Go's `json.Marshal(types.NameRecord{})`
    /// character for character — six Go call sites read this JSON directly.
    #[test]
    fn stored_json_is_go_byte_exact() {
        let rec = NameRecord {
            name: "tiktok.hb".into(),
            expires_at: 1_700_000_000,
            ..Default::default()
        };
        assert_eq!(
            json(&rec),
            br#"{"name":"tiktok.hb","owner":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"target":"","routes":null,"nodes":null,"expiresAt":1700000000}"#.to_vec()
        );

        let mut owner = [0u8; 32];
        owner[0] = 0xab;
        owner[31] = 0xcd;
        let rec = NameRecord {
            name: "tiktok.hb".into(),
            owner,
            target: "app:foo".into(),
            routes: Some(vec![AppRoute {
                path: "/".into(),
                target: "asset:index.html".into(),
            }]),
            nodes: Some(vec![NodeRef {
                id: "n1".into(),
                locality: "nairobi-07".into(),
            }]),
            expires_at: 1_700_000_000,
        };
        assert_eq!(
            json(&rec),
            br#"{"name":"tiktok.hb","owner":[171,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,205],"target":"app:foo","routes":[{"Path":"/","Target":"asset:index.html"}],"nodes":[{"id":"n1","locality":"nairobi-07"}],"expiresAt":1700000000}"#.to_vec()
        );

        // An EMPTY route list must marshal as [] — distinct from absent/null.
        let rec = NameRecord {
            routes: Some(vec![]),
            nodes: Some(vec![]),
            ..rec
        };
        let s = String::from_utf8(json(&rec)).unwrap();
        assert!(s.contains(r#""routes":[]"#), "{s}");
        assert!(s.contains(r#""nodes":[]"#), "{s}");
    }

    #[test]
    fn register_then_resolve() {
        let mut st = MapState(std::collections::HashMap::new());
        let alice = [1u8; 32];
        let (out, _) = run(&mut st, &env("register explorer.hb", alice, 1_000)).unwrap();
        assert_eq!(out, "ok registered explorer.hb");
        // Expiry is the signed timestamp + one rental, never a wall clock.
        assert_eq!(
            st.0["n:explorer.hb"],
            json(&NameRecord {
                name: "explorer.hb".into(),
                owner: alice,
                expires_at: 1_000 + RENTAL_SECONDS,
                ..Default::default()
            })
        );
    }

    #[test]
    fn names_are_case_insensitive() {
        let mut st = MapState(std::collections::HashMap::new());
        run(&mut st, &env("register Explorer.HB", [1u8; 32], 1_000)).unwrap();
        let e = read_env("resolve", &["EXPLORER.hb"], [0u8; 32], 1_000);
        let out = execute(&e, &st);
        assert_eq!(out.err, None);
        assert!(out.outputs.contains(r#""name":"explorer.hb""#));
    }

    #[test]
    fn expired_name_is_takable_again() {
        let mut st = MapState(std::collections::HashMap::new());
        run(&mut st, &env("register x.hb", [1u8; 32], 1_000)).unwrap();
        // Taken for the whole rental; free AT expiry (native: expiresAt > ts).
        let err = run(&mut st, &env("register x.hb", [2u8; 32], 1_000 + RENTAL_SECONDS - 1)).unwrap_err();
        assert_eq!(
            err,
            format!("hns: \"x.hb\" is already registered (expires {})", 1_000 + RENTAL_SECONDS)
        );
        // Released at expiry (anti-squatting, §21.5).
        run(&mut st, &env("register x.hb", [2u8; 32], 1_000 + RENTAL_SECONDS)).unwrap();
    }

    #[test]
    fn owner_only_mutation() {
        let mut st = MapState(std::collections::HashMap::new());
        let alice = [1u8; 32];
        run(&mut st, &env("register x.hb", alice, 1_000)).unwrap();
        let err = run(&mut st, &env("settarget x.hb app:v2", [2u8; 32], 1_001)).unwrap_err();
        assert_eq!(
            err,
            format!("hns: \"x.hb\" is owned by {}, not the sender (I-NAME-2)", to_hex(&alice))
        );
        let (out, _) = run(&mut st, &env("settarget x.hb app:v2", alice, 1_001)).unwrap();
        assert_eq!(out, "ok target x.hb \u{2192} app:v2");
    }

    #[test]
    fn subdomain_is_controlled_by_the_parent_owner() {
        let mut st = MapState(std::collections::HashMap::new());
        run(&mut st, &env("register x.hb", [1u8; 32], 1_000)).unwrap();
        let err = run(&mut st, &env("register api.x.hb", [2u8; 32], 1_000)).unwrap_err();
        assert_eq!(
            err,
            "hns: \"api.x.hb\" is controlled by its parent \"x.hb\"'s owner (I-NAME-2)"
        );
        // The parent's owner may register it.
        run(&mut st, &env("register api.x.hb", [1u8; 32], 1_000)).unwrap();
    }

    #[test]
    fn unknown_action_and_empty_are_refused() {
        let mut st = MapState(std::collections::HashMap::new());
        assert_eq!(
            run(&mut st, &env("", [1u8; 32], 1_000)).unwrap_err(),
            "hns: empty message"
        );
        assert_eq!(
            run(&mut st, &env("frobnicate x.hb", [1u8; 32], 1_000)).unwrap_err(),
            "hns: unknown action \"frobnicate\""
        );
        // A bare action with no name never reaches the switch.
        assert_eq!(
            run(&mut st, &env("register", [1u8; 32], 1_000)).unwrap_err(),
            "hns: register requires a name"
        );
    }

    /// A user-submitted `read` is NOT a read handler — it must be refused as
    /// an unknown action, or it would burn a slot as a no-op.
    #[test]
    fn submitted_read_is_not_a_read_handler() {
        let mut st = MapState(std::collections::HashMap::new());
        let err = run(&mut st, &env("read all", [1u8; 32], 1_000)).unwrap_err();
        assert_eq!(err, "hns: unknown action \"read\"");
    }

    #[test]
    fn read_handlers_never_mutate() {
        let mut st = MapState(std::collections::HashMap::new());
        run(&mut st, &env("register x.hb", [1u8; 32], 1_000)).unwrap();
        run(&mut st, &env("register y.hb", [1u8; 32], 1_000)).unwrap();
        let before = st.0.len();

        let mut listing = read_env("all", &[], [0u8; 32], 1_000);
        // The host injects the snapshot's key list — env.hb_get cannot enumerate.
        listing.tags.push((TAG_STATE_KEYS.into(), "n:x.hb\nn:y.hb".into()));
        let out = execute(&listing, &st);
        assert_eq!(out.err, None);
        assert!(out.diff.is_empty(), "a read must never produce a diff");
        assert_eq!(out.outputs, "[{\"name\":\"x.hb\",\"owner\":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],\"target\":\"\",\"routes\":null,\"nodes\":null,\"expiresAt\":31537000},{\"name\":\"y.hb\",\"owner\":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],\"target\":\"\",\"routes\":null,\"nodes\":null,\"expiresAt\":31537000}]");

        assert_eq!(st.0.len(), before, "reads mutated state");
        let ghost = execute(&read_env("resolve", &["ghost.hb"], [0u8; 32], 1_000), &st);
        assert_eq!(ghost.err, Some("hns: \"ghost.hb\" is not registered".into()));
    }

    #[test]
    fn gateways_expiry_filters_on_the_injected_clock() {
        let mut st = MapState(std::collections::HashMap::new());
        // register_gateway takes the URL verbatim — no normalization.
        run(&mut st, &env("register_gateway http://phone-1.hb", [1u8; 32], 1_000)).unwrap();
        assert!(st.0.contains_key("g:http://phone-1.hb"));

        let mut e = read_env("gateways", &[], [0u8; 32], 0);
        e.tags.push((TAG_STATE_KEYS.into(), "g:http://phone-1.hb\nn:x.hb".into()));
        e.tags.push((TAG_NOW.into(), "1000".into()));
        assert_eq!(execute(&e, &st).outputs, r#"{"gateways":["http://phone-1.hb"]}"#);

        // Past expiry the gateway drops out of the listing.
        e.tags[1].1 = "99999999".into();
        assert_eq!(execute(&e, &st).outputs, r#"{"gateways":[]}"#);
    }

    #[test]
    fn validation_mirrors_execution() {
        let ok = [
            "register x.hb",
            &format!("register x.hb {}", to_hex(&[9u8; 32])),
            "settarget x.hb app:v",
            "setroutes x.hb [{\"Path\":\"/\",\"Target\":\"asset:index.html\"}]",
            "setnodes x.hb [{\"id\":\"n1\",\"locality\":\"k\"}]",
            "renew x.hb",
            "register_gateway http://a.hb",
            "setowner nil",
            "topup",
            "delete",
        ];
        for data in ok {
            assert_eq!(validate(&env(data, [1u8; 32], 1_000)), Ok(()), "{data}");
        }
        assert_eq!(
            validate(&env("", [1u8; 32], 1_000)),
            Err("hns: empty message".into())
        );
        assert_eq!(
            validate(&env("register", [1u8; 32], 1_000)),
            Err("hns: register requires <name> [<owner-hex>]".into())
        );
        assert_eq!(
            validate(&env("register x.hb nope", [1u8; 32], 1_000)),
            Err("hns: register: bad address \"nope\"".into())
        );
        assert_eq!(
            validate(&env("settarget x.hb bad:v", [1u8; 32], 1_000)),
            Err("hns: target must be app:<name>, process:<id>, or asset:<path>".into())
        );
        assert_eq!(
            validate(&env("setroutes x.hb nope", [1u8; 32], 1_000)),
            Err("hns: setroutes: routes not valid JSON".into())
        );
        assert_eq!(
            validate(&env("renew", [1u8; 32], 1_000)),
            Err("hns: renew requires <name>".into())
        );
        assert_eq!(
            validate(&env("register_gateway", [1u8; 32], 1_000)),
            Err("hns: register_gateway requires <url>".into())
        );
        assert_eq!(
            validate(&env("frobnicate x.hb", [1u8; 32], 1_000)),
            Err("hns: unknown action \"frobnicate\"".into())
        );
    }

    /// A purchase may name a rental length. `dur=<years>` is purely additive:
    /// the default is one year, which reproduces the original rental
    /// byte-for-byte, and `pay=` is accepted then IGNORED by the module —
    /// price is a node-local quote, not a chain fact.
    #[test]
    fn purchase_options_extend_the_rental() {
        let alice = [0xaa; 32];
        let mut st = MapState(std::collections::HashMap::new());

        // No option: the original single-year rental, unchanged.
        let (out, _) = run(&mut st, &env("register a.hb", alice, 1_000)).unwrap();
        assert_eq!(out, "ok registered a.hb");
        let rec: NameRecord = serde_json::from_slice(&st.0["n:a.hb"]).expect("stored record");
        assert_eq!(rec.expires_at, 1_000 + RENTAL_SECONDS);

        // dur=2 buys two years.
        let (out, _) = run(&mut st, &env("register b.hb dur=2", alice, 1_000)).unwrap();
        assert_eq!(out, "ok registered b.hb");
        let rec: NameRecord = serde_json::from_slice(&st.0["n:b.hb"]).unwrap();
        assert_eq!(rec.expires_at, 1_000 + 2 * RENTAL_SECONDS);

        // An owner hex and an option compose.
        let bob = [0xbb; 32];
        let with_owner = format!("register c.hb {} dur=3", to_hex(&bob));
        let (out, _) = run(&mut st, &env(&with_owner, alice, 1_000)).unwrap();
        assert_eq!(out, "ok registered c.hb");
        let rec: NameRecord = serde_json::from_slice(&st.0["n:c.hb"]).unwrap();
        assert_eq!(rec.owner, bob);
        assert_eq!(rec.expires_at, 1_000 + 3 * RENTAL_SECONDS);

        // pay= is parsed for shape and then DROPPED: the record it produces is
        // identical to one without it, because the module never prices and
        // never reads a ledger.
        let with_pay = format!("register d.hb pay={}", "ab".repeat(32));
        let (out, _) = run(&mut st, &env(&with_pay, alice, 1_000)).unwrap();
        assert_eq!(out, "ok registered d.hb");
        let paid: NameRecord = serde_json::from_slice(&st.0["n:d.hb"]).unwrap();
        let mut st2 = MapState(std::collections::HashMap::new());
        run(&mut st2, &env("register d.hb", alice, 1_000)).unwrap();
        assert_eq!(paid, serde_json::from_slice::<NameRecord>(&st2.0["n:d.hb"]).unwrap());

        // Renewal buys N years forward from the CURRENT expiry.
        let (out, _) = run(&mut st, &env("renew a.hb dur=5", alice, 2_000)).unwrap();
        assert_eq!(out, "ok renewed a.hb");
        let rec: NameRecord = serde_json::from_slice(&st.0["n:a.hb"]).unwrap();
        assert_eq!(rec.expires_at, 1_000 + RENTAL_SECONDS + 5 * RENTAL_SECONDS);
    }

    /// Malformed options are refused with the module's own exact text — the
    /// admission check and Exec both go through the same parser.
    #[test]
    fn malformed_purchase_options_are_refused() {
        let alice = [0xaa; 32];
        let owner = format!("register a.hb {} dur=2", to_hex(&[0xbb; 32]));
        let cases: Vec<(String, &str)> = vec![
            ("register a.hb dur=0".into(), "hns: dur must be a whole number of years in 1..=100 (got \"0\")"),
            ("register a.hb dur=101".into(), "hns: dur must be a whole number of years in 1..=100 (got \"101\")"),
            ("register a.hb dur=abc".into(), "hns: dur must be a whole number of years in 1..=100 (got \"abc\")"),
            ("register a.hb dur=-1".into(), "hns: dur must be a whole number of years in 1..=100 (got \"-1\")"),
            ("register a.hb dur=".into(), "hns: dur must be a whole number of years in 1..=100 (got \"\")"),
            ("register a.hb dur=1.5".into(), "hns: dur must be a whole number of years in 1..=100 (got \"1.5\")"),
            ("register a.hb foo=bar".into(), "hns: unknown option \"foo=bar\" (expected dur=<years> or pay=<txid>)"),
            ("register a.hb pay=".into(), "hns: pay must be 64 hex characters"),
            ("register a.hb pay=abc".into(), "hns: pay must be 64 hex characters"),
            // 64 characters, but not hex — and a 66-character id. The bound
            // exists because this string becomes a state KEY: unbounded, a
            // purchase could write an arbitrarily large key into the registry.
            (format!("register a.hb pay={}", "z".repeat(64)), "hns: pay must be 64 hex characters"),
            (format!("register a.hb pay={}", "ab".repeat(33)), "hns: pay must be 64 hex characters"),
            (format!("register a.hb pay={}", "ab".repeat(31)), "hns: pay must be 64 hex characters"),
            ("register a.hb dur=2 extra".into(), "hns: unexpected argument \"extra\" (options are key=value: dur=<years>, pay=<txid>)"),
            ("renew a.hb dur=0".into(), "hns: dur must be a whole number of years in 1..=100 (got \"0\")"),
            ("renew a.hb foo=bar".into(), "hns: unknown option \"foo=bar\" (expected dur=<years> or pay=<txid>)"),
        ];
        for (data, want) in cases {
            let mut st = MapState(std::collections::HashMap::new());
            let got = run(&mut st, &env(&data, alice, 1_000)).unwrap_err();
            assert_eq!(got, want, "{data}");
            // Admission reaches the same verdict, so junk never costs a slot.
            assert_eq!(validate(&env(&data, alice, 1_000)), Err(want.into()), "admission: {data}");
            // And a refused message leaves no state behind.
            assert!(st.0.is_empty(), "{data} wrote state");
        }
        // The owner-hex form must reach the same parser.
        let mut st = MapState(std::collections::HashMap::new());
        assert!(run(&mut st, &env(&format!("{owner} foo=bar"), alice, 1_000)).is_err());
    }

    /// One payment buys one name. The record is written with the purchase and
    /// refuses any later purchase naming the same txid — on every node, as a
    /// chain fact, because it is produced by these bytes rather than by a
    /// node-local check. The txid is lowercased so paying the same id in a
    /// different case cannot buy twice.
    #[test]
    fn a_payment_can_buy_only_one_name() {
        let alice = [0xaa; 32];
        let tx = "ab".repeat(32);
        let upper = "AB".repeat(32);
        let mut st = MapState(std::collections::HashMap::new());

        let paid = format!("register a.hb dur=2 pay={tx}");
        let (out, _) = run(&mut st, &env(&paid, alice, 1_000)).unwrap();
        assert_eq!(out, "ok registered a.hb");
        // The payment is recorded alongside the name it bought.
        assert_eq!(st.0[&format!("pay:{tx}")], b"a.hb".to_vec());

        // Reusing it — even with different hex CASE, which is the same id —
        // buys nothing and writes nothing.
        for data in [
            format!("register b.hb pay={tx}"),
            format!("register b.hb pay={upper}"),
            format!("renew a.hb pay={tx}"),
        ] {
            let mut st2 = st.clone();
            let err = run(&mut st2, &env(&data, alice, 1_000)).unwrap_err();
            assert_eq!(
                err,
                format!("hns: payment {tx} has already been used (bought \"a.hb\")"),
                "{data}"
            );
            assert_eq!(st2.0.len(), st.0.len(), "{data} wrote state");
        }

        // A different payment still buys.
        let other = "cd".repeat(32);
        let again = format!("register b.hb pay={other}");
        let (out, _) = run(&mut st, &env(&again, alice, 1_000)).unwrap();
        assert_eq!(out, "ok registered b.hb");
        assert_eq!(st.0[&format!("pay:{other}")], b"b.hb".to_vec());

        // A purchase with no pay= is accepted by the module — the module does
        // not price (P1); requiring payment is the admitting node's job (P4).
        let mut unpaid = MapState(std::collections::HashMap::new());
        let (out, _) = run(&mut unpaid, &env("register free.hb", alice, 1_000)).unwrap();
        assert_eq!(out, "ok registered free.hb");
    }
}
