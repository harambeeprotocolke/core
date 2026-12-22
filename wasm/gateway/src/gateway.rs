//! The gateway registry state machine (SDD §21.6).
//!
//! A mechanical port of the native `GatewayRegistryProcess`: same actions,
//! same error text, same stored bytes — the Go parity test holds it to that.
//!
//! # Two deliberate departures, and why
//!
//! **No environment configuration.** The native process read
//! `HB_READ_EPOCH_SECONDS` to shorten the reward epoch for fast tests. That
//! variable feeds `epochOf`, which feeds the settlement diff — so two nodes
//! with different environments would commit DIFFERENT state for the same log.
//! The sandbox has no environment, no clock and no entropy by construction
//! (only `env.hb_get` is imported), so the epoch length and budget are
//! compiled into the artifact: every node running these bytes computes the
//! same epochs. Removing the override removes a fork hazard rather than a
//! feature; nothing in the tree set the variable.
//!
//! **Parser diagnostics are not part of the contract.** Wherever the native
//! code surfaced a JSON or number parser's own sentence, this module reports
//! the stable reason instead. Two parsers (Go's stdlib, serde) cannot produce
//! byte-identical diagnostics, and a contract that leaks them can never be
//! stable across implementations or library versions.

use harambee_abi::{to_hex, Envelope, ExecOut, StateRead};
use serde::{Deserialize, Serialize};

// ── Reward epoch constants (compiled in — see the module doc) ───────────────

/// Reward epoch length, seconds. 6h.
const EPOCH_SECONDS: u64 = 6 * 3600;
/// mHB payable across ALL gateways per epoch.
const EPOCH_BUDGET: u64 = 5_000_000;
/// Cost-based ceiling: a gateway never earns more than `weight × this` per
/// epoch, bounding overpay when demand is low.
const MAX_REWARD_PER_WEIGHT: u64 = 3;
/// Caps a single address at 1/N of an epoch budget (anti-drain).
const EPOCH_SHARE_CAP_DIVISOR: u64 = 4;
/// Bounds one lazy-settlement pass.
const MAX_EPOCHS_PER_SETTLEMENT: u64 = 64;
/// Weight coefficients: bytes dominate, requests still count.
const REWARD_WEIGHT_BYTES: u64 = 3;
const REWARD_WEIGHT_REQUESTS: u64 = 2;
/// Sanity caps on per-report deltas and per-epoch weights (forked-state and
/// overflow protection).
const MAX_REPORT_BYTES: u64 = 1 << 50;
const MAX_REPORT_REQUESTS: u64 = 1 << 32;
const MAX_EPOCH_WEIGHT: u64 = 1 << 48;

// ── Stake weighting ────────────────────────────────────────────────────────

/// The gateway bond floor in base units: 10,000 HB = 1e22. This MIRRORS
/// scp.GatewayStakeMinimum (the registry cannot import Go policy). It is
/// pinned from the Go side by a golden case that bonds exactly 1e22 and
/// expects the 1x factor.
const STAKE_FLOOR: u128 = 10_000_000_000_000_000_000_000;
/// Fixed-point denominator of the stake multiplier, so no float is involved:
/// effective weight = traffic × factorScaled / STAKE_FACTOR_SCALE.
const STAKE_FACTOR_SCALE: u128 = 1_000_000;
/// Ceiling on the multiplier. Bounds how far deep capital can out-earn the
/// same work, and keeps the 1/4-of-budget anti-drain cap meaningful.
const MAX_STAKE_MULTIPLIER: u128 = 10;

// ── Read transport (mirrors the Go host's readPrefix/readSep) ───────────────

/// Marks a read handler. Fields are unit-separated (0x1F) so an argument
/// survives byte-for-byte — see wasm/hns for the full rationale.
const READ_PREFIX: &str = "read\x1f";
const READ_SEP: char = '\x1f';
/// Host-injected snapshot key list: `env.hb_get` is the sandbox's only import
/// and cannot enumerate, so `list` is handed the keys and fetches through the
/// normal point lookup.
const TAG_STATE_KEYS: &str = "hb-state-keys";

/// The engine's top-up cursor, written as a bare `gw:` key next to the
/// records (see `core/scp` gatewayPoolMarkKey). Bookkeeping, not an address.
const POOL_MARK_KEY: &str = "gw:poolmark";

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

/// Cumulative data served by a gateway. Display only — rewards come from
/// epoch weights now, so the counters are never reset.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UsageRecord {
    #[serde(rename = "bytesServed")]
    pub bytes_served: u64,
    #[serde(rename = "requestsServed")]
    pub requests_served: u64,
    #[serde(rename = "lastClaimAt")]
    pub last_claim_at: i64,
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
    // Process-originated messages are accepted from exactly one sender and
    // for exactly one action: the stake vault reports a bond the module
    // could never read for itself. Everything else is refused, so a wallet
    // or another process cannot mint stake out of thin air.
    if !env.from_process.is_empty() {
        if env.from_process == "stakevault" && parts[0] == "bond-notice" {
            return exec_bond_notice(parts, st);
        }
        return ExecOut::err(format!(
            "gateway: {:?} is not accepted from process {:?}",
            parts[0], env.from_process
        ));
    }
    match parts[0] {
        "register" => exec_register(parts, env, st),
        "heartbeat" => exec_heartbeat(parts, env, st),
        "report-usage" => exec_report_usage(parts, env, st),
        "claim" => exec_claim(parts, env, st),
        "topup-pool" => exec_topup_pool(parts, st),
        other => ExecOut::err(format!("gateway: unknown action {:?}", other)),
    }
}

/// Records the address's NEW bond total after a stakevault action. The notice
/// is an inter-process message: its `from_process` is authenticated by the
/// engine from the emitting log, so only the vault can have sent it. A notice
/// may arrive before the address registers (bonding precedes registration),
/// so this does not require an existing record.
fn exec_bond_notice(parts: &[&str], st: &dyn StateRead) -> ExecOut {
    if parts.len() != 3 {
        return ExecOut::err("gateway: bond-notice requires <address> <bond>".to_string());
    }
    let addr = parts[1];
    let bond: u128 = match parts[2].parse() {
        Ok(b) => b,
        Err(_) => return ExecOut::err("gateway: invalid bond amount".to_string()),
    };
    let key = format!("gw:stake:{}", addr);
    let mut reads = Vec::new();
    if st.get(&key).is_some() {
        reads.push(key.clone());
    }
    ExecOut {
        err: None,
        outputs: format!("ok bond {} for {}", bond, addr),
        diff: vec![(key.clone(), must_marshal(&bond))],
        reads,
        writes: vec![key],
        emissions: Vec::new(),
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

fn exec_report_usage(parts: &[&str], env: &Envelope, st: &dyn StateRead) -> ExecOut {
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
    // a malformed report cannot over-weight an epoch or overflow.
    let delta_bytes = wire.bytes_served.min(MAX_REPORT_BYTES);
    let delta_requests = wire.requests_served.min(MAX_REPORT_REQUESTS);

    // Merge into the cumulative display record (preserve last_claim_at: only
    // claim sets it, and the wire JSON never carries it). An undecodable
    // existing record is treated as empty, as the native read does — and is
    // then NOT declared as read, since the merge did not depend on it.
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

    let mut out = ExecOut::ok(String::new());

    // 1) Lazy pro-rata settlement: pay every completed epoch since this
    //    gateway's cursor from its recorded weight share.
    let (reward_now, cursor, rk) = settle_epochs(addr, env.timestamp, st);
    reads.extend(rk);
    let reward_key = format!("gw:rewards:{}", addr);
    let settled_key = format!("gw:settled:{}", addr);

    // 2) Add this report's weight to the CURRENT epoch.
    let cur = epoch_of(env.timestamp);
    let total_key = format!("gw:epoch:{}:total", cur);
    let w_key = format!("gw:epoch:{}:w:{}", cur, addr);
    let mut total: u64 = st.get(&total_key).and_then(|r| serde_json::from_slice(&r).ok()).unwrap_or(0);
    let mut w: u64 = st.get(&w_key).and_then(|r| serde_json::from_slice(&r).ok()).unwrap_or(0);
    if st.get(&total_key).is_some() {
        reads.push(total_key.clone());
    }
    if st.get(&w_key).is_some() {
        reads.push(w_key.clone());
    }

    // Traffic sets the base weight; the verified bond scales it. A gateway
    // with no bond notice (or one below the floor) is exactly 1x, so existing
    // gateways keep today's payout and bridging the upgrade changes nothing
    // for them.
    let traffic = delta_bytes
        .wrapping_mul(REWARD_WEIGHT_BYTES)
        .wrapping_add(delta_requests.wrapping_mul(REWARD_WEIGHT_REQUESTS))
        .min(MAX_EPOCH_WEIGHT);
    let factor = stake_factor(stake_of(addr, st, &mut reads));
    let weight = ((traffic as u128) * factor / STAKE_FACTOR_SCALE)
        .min(MAX_EPOCH_WEIGHT as u128) as u64;
    total = total.wrapping_add(weight);
    w = w.wrapping_add(weight);

    out.diff.push((usage_key.clone(), must_marshal(&usage)));
    out.diff.push((reward_key.clone(), must_marshal(&reward_now)));
    out.diff.push((settled_key.clone(), must_marshal(&cursor)));
    out.diff.push((total_key.clone(), must_marshal(&total)));
    out.diff.push((w_key.clone(), must_marshal(&w)));
    out.writes = vec![usage_key, reward_key, settled_key, total_key, w_key];
    out.reads = reads;
    out.outputs = format!("ok usage recorded, rewards now {} mHB", reward_now);
    out
}

fn exec_claim(parts: &[&str], env: &Envelope, st: &dyn StateRead) -> ExecOut {
    if parts.len() < 2 {
        return ExecOut::err("gateway: claim requires <address>".to_string());
    }
    let addr = parts[1];
    let reward_key = format!("gw:rewards:{}", addr);
    let pool_key = "gw:pool".to_string();

    // Settle completed epochs first so the claim pays everything earned up to
    // now (including epochs that closed since the last report).
    let (reward_balance, cursor, rk) = settle_epochs(addr, env.timestamp, st);
    let mut reads: Vec<String> = rk;
    if reward_balance == 0 {
        return ExecOut::err(format!("gateway: no rewards to claim for {}", addr));
    }

    let mut pool_balance: u64 = st.get(&pool_key).and_then(|r| serde_json::from_slice(&r).ok()).unwrap_or(0);
    if pool_balance < reward_balance {
        return ExecOut::err(format!(
            "gateway: pool insufficient (have {}, need {})",
            pool_balance, reward_balance
        ));
    }
    let claimed = reward_balance;
    pool_balance -= claimed;
    // The native code also zeroes its local here; it is never read again, so
    // what actually zeroes the balance is the state write below.

    // Stamp the usage record's last_claim_at (deterministic: msg.Timestamp,
    // same as register/heartbeat — wall clocks would fork consensus).
    let usage_key = format!("gw:usage:{}", addr);
    let mut usage: UsageRecord = match st.get(&usage_key) {
        Some(raw) => match serde_json::from_slice(&raw) {
            Ok(u) => u,
            Err(_) => return ExecOut::err("gateway: invalid usage record".to_string()),
        },
        None => UsageRecord::default(),
    };
    reads.push(usage_key.clone());
    usage.last_claim_at = env.timestamp;
    // Counters are cumulative telemetry: never reset, rewards come from epoch
    // weights.

    // Lifetime earnings (dashboard): claims zero gw:rewards, so accumulate
    // the total ever claimed on-chain for a truthful "earned since forever".
    let lifetime_key = format!("gw:lifetime:{}", addr);
    let mut lifetime: u64 = st.get(&lifetime_key).and_then(|r| serde_json::from_slice(&r).ok()).unwrap_or(0);
    if st.get(&lifetime_key).is_some() {
        reads.push(lifetime_key.clone());
    }
    lifetime = lifetime.wrapping_add(claimed);

    let settled_key = format!("gw:settled:{}", addr);
    let mut out = ExecOut::ok(format!("ok claimed {} mHB for {}", claimed, addr));
    out.diff.push((reward_key.clone(), must_marshal(&0u64)));
    out.diff.push((pool_key.clone(), must_marshal(&pool_balance)));
    out.diff.push((usage_key.clone(), must_marshal(&usage)));
    out.diff.push((lifetime_key.clone(), must_marshal(&lifetime)));
    out.diff.push((settled_key.clone(), must_marshal(&cursor)));
    out.writes = vec![reward_key, pool_key, usage_key, lifetime_key, settled_key];
    reads.push("gw:pool".to_string());
    out.reads = reads;
    out
}

fn exec_topup_pool(parts: &[&str], st: &dyn StateRead) -> ExecOut {
    if parts.len() < 2 {
        return ExecOut::err("gateway: topup-pool requires <amount>".to_string());
    }
    let amount: u64 = match parts[1].parse() {
        Ok(a) => a,
        Err(_) => return ExecOut::err("gateway: invalid amount".to_string()),
    };
    let pool_key = "gw:pool".to_string();
    let mut pool_balance: u64 = st.get(&pool_key).and_then(|r| serde_json::from_slice(&r).ok()).unwrap_or(0);
    let mut reads = Vec::new();
    if st.get(&pool_key).is_some() {
        reads.push(pool_key.clone());
    }
    pool_balance = pool_balance.wrapping_add(amount);
    ExecOut {
        err: None,
        outputs: format!("ok pool now {}", pool_balance),
        diff: vec![(pool_key.clone(), must_marshal(&pool_balance))],
        reads,
        writes: vec![pool_key],
        emissions: Vec::new(),
    }
}

// ── Stake weighting ──────────────────────────────────────────────────────────

/// The bond the vault last reported for this address, or 0 when it has never
/// reported one (a pre-upgrade gateway, or an address that merely registered).
fn stake_of(addr: &str, st: &dyn StateRead, reads: &mut Vec<String>) -> u128 {
    let key = format!("gw:stake:{}", addr);
    let raw = st.get(&key);
    if raw.is_some() {
        reads.push(key);
    }
    raw.and_then(|r| serde_json::from_slice::<u128>(&r).ok())
        .unwrap_or(0)
}

/// Bond → multiplier in fixed point: 1x at the floor, rising linearly with
/// the bond and capped at MAX_STAKE_MULTIPLIER. Integer math only, so every
/// node computes the same factor.
fn stake_factor(stake: u128) -> u128 {
    let scaled = stake.saturating_mul(STAKE_FACTOR_SCALE) / STAKE_FLOOR;
    scaled.clamp(STAKE_FACTOR_SCALE, STAKE_FACTOR_SCALE * MAX_STAKE_MULTIPLIER)
}

// ── Pro-rata epoch math ─────────────────────────────────────────────────────

fn epoch_of(ts: i64) -> u64 {
    if ts <= 0 {
        0
    } else {
        (ts as u64) / EPOCH_SECONDS
    }
}

/// One address's slice of an epoch budget: proportional to its weight,
/// capped at 1/EPOCH_SHARE_CAP_DIVISOR of the budget and at the cost-based
/// ceiling (weight × MAX_REWARD_PER_WEIGHT).
///
/// The float division is reproduced exactly: the native code computes this in
/// float64, and IEEE-754 basic operations plus a truncating cast are
/// specified identically in Go and Rust, so both produce the same integer.
fn epoch_share(budget: u64, w: u64, total: u64) -> u64 {
    if total == 0 || w == 0 {
        return 0;
    }
    let mut share = (budget as f64 * (w as f64 / total as f64)) as u64;
    let cap_by_div = budget / EPOCH_SHARE_CAP_DIVISOR;
    if share > cap_by_div {
        share = cap_by_div;
    }
    let cap_by_cost = w.wrapping_mul(MAX_REWARD_PER_WEIGHT);
    if share > cap_by_cost {
        share = cap_by_cost;
    }
    share
}

/// Computes `addr`'s rewards after lazily settling every completed epoch since
/// its cursor. Returns (new total reward balance, cursor to persist, reads).
fn settle_epochs(addr: &str, now: i64, st: &dyn StateRead) -> (u64, u64, Vec<String>) {
    let cur = if now > 0 { (now as u64) / EPOCH_SECONDS } else { 0 };

    let reward_key = format!("gw:rewards:{}", addr);
    let settled_key = format!("gw:settled:{}", addr);
    let mut reads: Vec<String> = Vec::new();
    let mut rewards: u64 = st.get(&reward_key).and_then(|r| serde_json::from_slice(&r).ok()).unwrap_or(0);
    if st.get(&reward_key).is_some() {
        reads.push(reward_key);
    }
    let mut settled: u64 = st.get(&settled_key).and_then(|r| serde_json::from_slice(&r).ok()).unwrap_or(0);
    if st.get(&settled_key).is_some() {
        reads.push(settled_key);
    }
    if settled > cur {
        settled = cur; // clock moved backwards — never settle the future
    }
    let mut start = settled;
    if cur > start.wrapping_add(MAX_EPOCHS_PER_SETTLEMENT) {
        start = cur - MAX_EPOCHS_PER_SETTLEMENT;
    }
    let mut e = start;
    while e < cur {
        let total_key = format!("gw:epoch:{}:total", e);
        let w_key = format!("gw:epoch:{}:w:{}", e, addr);
        reads.push(total_key.clone());
        reads.push(w_key.clone());
        let total: u64 = st.get(&total_key).and_then(|r| serde_json::from_slice(&r).ok()).unwrap_or(0);
        let w: u64 = st.get(&w_key).and_then(|r| serde_json::from_slice(&r).ok()).unwrap_or(0);
        if total > 0 && w > 0 {
            rewards = rewards.wrapping_add(epoch_share(EPOCH_BUDGET, w, total));
        }
        e += 1;
    }
    (rewards, cur, reads)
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
        "rewards" => {
            if args.len() != 1 {
                return ExecOut::err("gateway: rewards requires <address>".to_string());
            }
            let key = format!("gw:rewards:{}", args[0]);
            match st.get(&key) {
                Some(v) => ok_read(String::from_utf8_lossy(&v).into_owned(), vec![key]),
                None => ExecOut::err(format!("gateway: no rewards for {}", args[0])),
            }
        }
        "pool" => {
            let key = "gw:pool".to_string();
            match st.get(&key) {
                Some(v) => ok_read(String::from_utf8_lossy(&v).into_owned(), vec![key]),
                // A pool that has never been topped up reads as zero.
                None => ok_read("0".to_string(), Vec::new()),
            }
        }
        // Every registered gateway address, sorted. Only BARE gw:<address>
        // records: settlement/epoch/usage sub-keys contain another colon and
        // must not be listed. The two bare bookkeeping keys the engine writes
        // beside the records — the `gw:pool` mirror and its `gw:poolmark`
        // top-up cursor — are not addresses either.
        "list" => {
            let mut addresses: Vec<String> = Vec::new();
            let mut keys: Vec<String> = Vec::new();
            for k in state_keys(env) {
                if !k.starts_with("gw:") {
                    continue;
                }
                let rest = &k[3..];
                if k != "gw:" && !rest.contains(':') && rest != "pool" && k != POOL_MARK_KEY {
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
        if env.from_process != "stakevault" || parts[0] != "bond-notice" {
            return Err(format!(
                "gateway: {:?} is not accepted from process {:?}",
                parts[0], env.from_process
            ));
        }
        if parts.len() != 3 {
            return Err("gateway: bond-notice requires <address> <bond>".to_string());
        }
        if parts[1].is_empty() || parts[2].parse::<u128>().is_err() {
            return Err("gateway: invalid bond amount".to_string());
        }
        return Ok(());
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
        "claim" => {
            if parts.len() < 2 {
                return Err("gateway: claim requires <address>".to_string());
            }
            Ok(())
        }
        "topup-pool" => {
            if parts.len() < 2 {
                return Err("gateway: topup-pool requires <amount>".to_string());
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
            last_claim_at: 42,
        };
        assert_eq!(
            must_marshal(&usage),
            br#"{"bytesServed":4096,"requestsServed":12,"lastClaimAt":42}"#.to_vec()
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
    fn topup_pool_accumulates_like_the_engine_write() {
        let mut st = MapState(HashMap::new());
        assert_eq!(run(&mut st, "topup-pool 1000", 1).unwrap(), "ok pool now 1000");
        assert_eq!(st.0["gw:pool"], b"1000".to_vec());
        assert_eq!(run(&mut st, "topup-pool 500", 2).unwrap(), "ok pool now 1500");
        // The engine's topUpGatewayPool writes the SAME plain-decimal bytes,
        // so the two mechanisms meet on one format.
        st.0.insert("gw:pool".into(), b"9999".to_vec());
        assert_eq!(run(&mut st, "topup-pool 1", 3).unwrap(), "ok pool now 10000");

        assert_eq!(
            run(&mut st, "topup-pool nope", 3).unwrap_err(),
            "gateway: invalid amount"
        );
        assert_eq!(
            run(&mut st, "topup-pool", 3).unwrap_err(),
            "gateway: topup-pool requires <amount>"
        );
    }

    #[test]
    fn report_usage_pays_out_pro_rata_and_claims() {
        let mut st = MapState(HashMap::new());
        run(&mut st, "register 0xa https://a.hb", 1).unwrap();
        run(&mut st, "register 0xb https://b.hb", 1).unwrap();
        run(&mut st, "topup-pool 1000000", 1).unwrap();

        // Two gateways report in epoch 0 (t < 21600), sharing the weight.
        let out = run(&mut st, "report-usage 0xa {\"bytesServed\":30,\"requestsServed\":0}", 10).unwrap();
        assert_eq!(out, "ok usage recorded, rewards now 0 mHB");
        let out = run(&mut st, "report-usage 0xb {\"bytesServed\":10,\"requestsServed\":0}", 20).unwrap();
        assert_eq!(out, "ok usage recorded, rewards now 0 mHB");
        assert_eq!(st.0["gw:epoch:0:total"], b"120".to_vec()); // 3×40 bytes
        assert_eq!(st.0["gw:epoch:0:w:0xa"], b"90".to_vec());
        assert_eq!(st.0["gw:epoch:0:w:0xb"], b"30".to_vec());

        // Claiming BEFORE the epoch closes settles nothing.
        assert_eq!(
            run(&mut st, "claim 0xa", 100).unwrap_err(),
            "gateway: no rewards to claim for 0xa"
        );

        // At the next epoch the completed epoch 0 is paid pro-rata:
        // raw = budget×(90/120) = 3_750_000, divisor cap = 1_250_000,
        // cost cap = 90×3 = 270 — the cost ceiling binds.
        let ts = (EPOCH_SECONDS * 2) as i64;
        let out = run(&mut st, "claim 0xa", ts).unwrap();
        assert_eq!(out, "ok claimed 270 mHB for 0xa");
        assert_eq!(st.0["gw:rewards:0xa"], b"0".to_vec());
        assert_eq!(st.0["gw:pool"], b"999730".to_vec());
        assert_eq!(st.0["gw:lifetime:0xa"], b"270".to_vec());
        assert_eq!(st.0["gw:settled:0xa"], b"2".to_vec());
        // Counters are cumulative telemetry — never reset.
        let usage: UsageRecord = serde_json::from_slice(&st.0["gw:usage:0xa"]).unwrap();
        assert_eq!(usage.bytes_served, 30);
        assert_eq!(usage.last_claim_at, ts);

        // An empty pool refuses the payout rather than going negative.
        let ts3 = (EPOCH_SECONDS * 3) as i64;
        st.0.insert("gw:pool".into(), b"1".to_vec());
        assert_eq!(
            run(&mut st, "claim 0xb", ts3).unwrap_err(),
            format!(
                "gateway: pool insufficient (have 1, need {})",
                epoch_share(EPOCH_BUDGET, 30, 120)
            )
        );
    }

    /// Each address is capped at 1/4 of the epoch budget AND at
    /// weight × MaxRewardPerWeight — so low demand cannot overpay. With the
    /// compiled-in weights the cost ceiling binds first: it is a small
    /// multiplier, so a modest weight earns only a few hundred mHB.
    #[test]
    fn epoch_share_applies_both_caps() {
        // raw = 750000, divisor cap = 250000, cost cap = 90×3 = 270 → cost wins.
        assert_eq!(epoch_share(1_000_000, 90, 120), 270);
        // A dominant gateway is held to the divisor cap (cost cap is huge).
        assert_eq!(epoch_share(1_000_000, 999_999, 1_000_000), 250_000);
        // A tiny weight earns its raw share, under both caps.
        assert_eq!(epoch_share(1_000_000, 1, 1_000_000), 1);
        assert_eq!(epoch_share(1_000_000, 0, 100), 0);
        assert_eq!(epoch_share(1_000_000, 100, 0), 0);
    }

    #[test]
    fn report_deltas_are_clamped() {
        let mut st = MapState(HashMap::new());
        run(&mut st, "register 0xa https://a.hb", 1).unwrap();
        // A malicious report cannot inflate an epoch past its sanity cap.
        run(&mut st, "report-usage 0xa {\"bytesServed\":18446744073709551615,\"requestsServed\":18446744073709551615}", 10).unwrap();
        assert_eq!(
            st.0["gw:epoch:0:total"],
            must_marshal(&MAX_EPOCH_WEIGHT)
        );
    }

    #[test]
    fn read_handlers_never_mutate() {
        let mut st = MapState(HashMap::new());
        run(&mut st, "register 0xa https://a.hb", 1).unwrap();
        run(&mut st, "register 0xb https://b.hb", 1).unwrap();
        run(&mut st, "topup-pool 7", 1).unwrap();
        run(&mut st, "report-usage 0xa {\"bytesServed\":5,\"requestsServed\":1}", 10).unwrap();
        // The engine's pool mirror cursor lives beside the records as a bare
        // gw: key; it is bookkeeping, never a gateway address.
        st.0.insert(POOL_MARK_KEY.into(), b"3".to_vec());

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
        assert_eq!(read("rewards", &["0xa"]).outputs, "0");
        assert_eq!(read("pool", &[]).outputs, "7");
        assert_eq!(read("list", &[]).outputs, "[\"0xa\",\"0xb\"]");

        // Only BARE gw:<address> records are listed — no sub-keys.
        let listed: Vec<String> = serde_json::from_str(&read("list", &[]).outputs).unwrap();
        assert!(!listed.contains(&"usage:0xa".to_string()));
        assert!(!listed.contains(&"pool".to_string()));
        assert!(
            !listed.contains(&"poolmark".to_string()),
            "the engine's top-up cursor must not be listed as a gateway: {listed:?}"
        );
        assert!(!listed.contains(&"epoch:0:total".to_string()));

        // A pool never topped up reads as zero rather than failing.
        let empty = MapState(HashMap::new());
        assert_eq!(execute(&read_env("pool", &[], &[]), &empty).outputs, "0");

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
            "claim 0xa",
            "topup-pool 5",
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
            validate(&env("claim", 1)),
            Err("gateway: claim requires <address>".to_string())
        );
        assert_eq!(
            validate(&env("topup-pool", 1)),
            Err("gateway: topup-pool requires <amount>".to_string())
        );
        assert_eq!(
            validate(&env("setowner", 1)),
            Err("gateway: setowner requires <new-owner|nil>".to_string())
        );
        assert_eq!(
            validate(&env("frobnicate", 1)),
            Err("gateway: unknown action \"frobnicate\"".to_string())
        );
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

    /// Only the stake vault may set an address's stake, and only through
    /// the one action it is allowed to send.
    #[test]
    fn bond_notice_is_vault_only() {
        let mut st = MapState(HashMap::new());
        let mut e = env("bond-notice 0xa 1000000000000000000000", 1000);
        e.from_process = "stakevault".into();
        let out = execute(&e, &st);
        assert!(out.err.is_none(), "vault notice refused: {:?}", out.err);
        apply(&mut st, &out);
        assert_eq!(st.0["gw:stake:0xa"], b"1000000000000000000000".to_vec());

        // A wallet (no from_process) can never write stake directly.
        assert_eq!(
            run(&mut st, "bond-notice 0xa 1", 1000).unwrap_err(),
            "gateway: unknown action \"bond-notice\""
        );
        // Nor can another process, nor the vault send a normal action.
        let mut evil = env("bond-notice 0xa 1", 1000);
        evil.from_process = "someapp".into();
        assert!(execute(&evil, &st).err.is_some());
        let mut misplaced = env("report-usage 0xa {\"bytesServed\":1}", 1000);
        misplaced.from_process = "stakevault".into();
        assert!(execute(&misplaced, &st).err.is_some());

        assert!(validate(&e).is_ok());
        assert!(validate(&evil).is_err());
        assert!(validate(&misplaced).is_err());
    }

    /// Stake scales an epoch's weight for the SAME work: at the 10,000 HB
    /// floor the factor is 1x, at 100,000 HB it is the 10x cap.
    #[test]
    fn stake_scales_epoch_weight() {
        let mut st = MapState(HashMap::new());
        st.0.insert(
            "gw:stake:0xa".into(),
            b"10000000000000000000000".to_vec(), // 1e22 = floor
        );
        st.0.insert(
            "gw:stake:0xb".into(),
            b"100000000000000000000000".to_vec(), // 1e23 = 10x
        );
        run(&mut st, "report-usage 0xa {\"bytesServed\":1000,\"requestsServed\":0}", 100).unwrap();
        run(&mut st, "report-usage 0xb {\"bytesServed\":1000,\"requestsServed\":0}", 100).unwrap();
        // traffic = 1000 bytes × 3 = 3000 weight; factor doubles it linearly.
        assert_eq!(st.0["gw:epoch:0:w:0xa"], b"3000".to_vec());
        assert_eq!(st.0["gw:epoch:0:w:0xb"], b"30000".to_vec());
        assert_eq!(st.0["gw:epoch:0:total"], b"33000".to_vec());
    }
}
