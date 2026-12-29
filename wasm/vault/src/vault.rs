//! The vault: chain-fact escrow over the single HB ledger.
//!
//! The vault holds two internal ledgers against its own HB wallet balance:
//!
//! * `held`  — mHB escrowed by users awaiting settlement (`paid`) or refund
//!   (`failed`); the vault owes it back until an operator decides.
//! * `owned` — the vault's own liquidity, available for deposit payouts.
//!
//! Invariant at rest: `held + owned ==` the vault's `bal:` entry in the HB
//! token process. Every operation preserves it:
//!
//! * Credit-Notice (from `hb` only): `held += qty`, order recorded.
//! * `failed`: `held -= qty`, refund emitted as a plain `transfer` to `hb`.
//! * `paid`: `held -= qty`, `owned += qty` (settled — no money moves).
//! * `deposit-paid`: `owned -= payout`, payout emitted as a `transfer`.
//!
//! Orders are addressed by the parent log that created them
//! (`<parent12hex>:<emitIndex>` — notices) or by content hash (`d:<fnv64>`
//! — direct operator messages), recorded as compact `k=v` lines (rendered
//! as JSON on read) and indexed per sender with paged index keys.
//!
//! Text ops in, JSON out: every mutating op is a single-line command (the
//! harambee text-op convention), every read op answers JSON for frontends.
//! Amounts are u128 mHB and stay strings in JSON (JS-safe).

use harambee_abi::{Emission, Envelope, ExecOut, StateRead};
#[cfg(test)]
use harambee_abi::to_hex;

/// The token process — the ONLY ledger of account. Refunds and payouts are
/// emitted to it as `transfer`s; the node stamps the emission's From with
/// the vault's own wallet, so a module can never spend anyone else's.
pub const HB: &str = "hb";

/// Max bytes per index page; a new page key (`<base>:p<n>`) starts past it.
/// Kept below the declared `hb_getbuf` (64 KiB — harambee-abi::GETBUF), so
/// every state value the vault ever writes fits a single read.
const MAX_PAGE: usize = 60_000;

/// Providers an operator may name on a withdraw (the W4a removal keeps
/// provider code out of core: the vault only records WHO to pay).
const PROVIDERS: [&str; 3] = ["bank", "mpesa", "airtel"];

// ─── state access ───────────────────────────────────────────────────────────

// `StateRead` lives in harambee-abi so every process template (Rust,
// AssemblyScript, TinyGo) reads state through the same host contract.

/// Execution context: state reads (tracked as read keys) and the diff,
/// write set, and emissions being accumulated. A failed op discards the
/// whole context — no partial write ever escapes (`execute` only builds an
/// ExecOut from an Ok result).
pub struct Ctx<'a> {
    st: &'a dyn StateRead,
    reads: Vec<String>,
    diff: Vec<(String, Vec<u8>)>,
    writes: Vec<String>,
    pub emissions: Vec<Emission>,
}

impl<'a> Ctx<'a> {
    pub fn new(st: &'a dyn StateRead) -> Self {
        Ctx {
            st,
            reads: Vec::new(),
            diff: Vec::new(),
            writes: Vec::new(),
            emissions: Vec::new(),
        }
    }

    fn track(&mut self, key: &str) {
        if !self.reads.iter().any(|k| k == key) {
            self.reads.push(key.to_string());
        }
    }

    /// Read state through the context: pending writes from this execution
    /// shadow the snapshot (read-your-writes — an op that writes a key and
    /// reads it back must see its own value).
    pub fn get(&mut self, key: &str) -> Option<Vec<u8>> {
        self.track(key);
        if let Some((_, v)) = self.diff.iter().find(|(k, _)| k == key) {
            return Some(v.clone());
        }
        self.st.get(key)
    }

    fn get_text(&mut self, key: &str) -> Result<Option<String>, String> {
        match self.get(key) {
            None => Ok(None),
            Some(v) => String::from_utf8(v)
                .map(Some)
                .map_err(|_| format!("vault: state key {key} is not utf-8")),
        }
    }

    /// Numeric ledger value: absent reads as 0, corrupt reads as a hard
    /// error (never silently zero — a broken ledger must fail loudly, and
    /// identically on every node).
    fn get_u128(&mut self, key: &str) -> Result<u128, String> {
        match self.get_text(key)? {
            None => Ok(0),
            Some(s) => parse_u128(&s).map_err(|_| format!("vault: corrupt state key {key}")),
        }
    }

    fn put(&mut self, key: &str, val: Vec<u8>) {
        match self.diff.iter_mut().find(|(k, _)| k == key) {
            Some((_, v)) => *v = val,
            None => self.diff.push((key.to_string(), val)),
        }
        if !self.writes.iter().any(|k| k == key) {
            self.writes.push(key.to_string());
        }
    }
}

// ─── parsing helpers ────────────────────────────────────────────────────────

fn parse_u128(s: &str) -> Result<u128, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("vault: invalid amount {s:?}"));
    }
    s.parse()
        .map_err(|_| format!("vault: invalid amount {s:?}"))
}

fn parse_u64(s: &str) -> Result<u64, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("vault: invalid number {s:?}"));
    }
    s.parse().map_err(|_| format!("vault: invalid number {s:?}"))
}

/// Single-token charset for operator-set text (account, ref, note, user):
/// no quotes, backslashes, or spaces, so records and JSON stay plain.
fn token_ok(s: &str) -> bool {
    s.len() <= 128
        && s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._+:@/#".contains(c))
}

/// An order id: lowercase hex with an optional `:` separator (both id
/// forms — `<parent12>:<idx>` and `d:<fnv64>` — fit).
fn id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c) || c == ':')
}

/// A wallet address: exactly 64 hex chars, normalized to lowercase.
fn norm_hex64(s: &str) -> Result<String, String> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("vault: expected 64-char hex address, got {s:?}"));
    }
    Ok(s.to_ascii_lowercase())
}

// ─── config ─────────────────────────────────────────────────────────────────

/// Fee/config policy. Stored as text `k=v` pairs (parsed leniently for
/// absent keys, hard-failing on corrupt values), rendered as JSON on read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// mHB per KES (display/quote rate). u128 so a rate above ~18.44 HB/KES
    /// (e.g. 100 HB/KES = 1e20 base units per KES) fits without overflow.
    pub rate: u128,
    /// Vault-side withdraw fee, basis points of the escrowed amount.
    pub fee_withdraw: u64,
    /// Provider fee, basis points (displayed to the user at escrow).
    pub fee_provider: u64,
    /// Deposit fee, basis points of the credited amount.
    pub fee_deposit: u64,
    /// Minimum withdraw in KES (frontend policy; the vault never rejects
    /// an escrow — funds already moved, an operator refunds instead).
    pub min_withdraw: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            rate: 1000,
            fee_withdraw: 300,
            fee_provider: 0,
            fee_deposit: 20,
            min_withdraw: 10,
        }
    }
}

impl Config {
    fn load(ctx: &mut Ctx) -> Result<Config, String> {
        match ctx.get_text("cfg")? {
            None => Ok(Config::default()),
            Some(text) => Config::parse(&text),
        }
    }

    fn parse(text: &str) -> Result<Config, String> {
        let mut c = Config::default();
        for f in text.split_whitespace() {
            let (k, v) = f
                .split_once('=')
                .ok_or_else(|| format!("vault: corrupt cfg field {f:?}"))?;
            let n = if k == "rate" {
                parse_u128(v).map_err(|_| format!("vault: corrupt cfg field {f:?}"))? as u64
            } else {
                parse_u64(v).map_err(|_| format!("vault: corrupt cfg field {f:?}"))?
            };
            match k {
                "rate" => {
                    let r = parse_u128(v)
                        .map_err(|_| format!("vault: corrupt cfg field {f:?}"))?;
                    if r < 1 {
                        return Err(format!("vault: corrupt cfg field {f:?}"));
                    }
                    c.rate = r;
                }
                "fee-withdraw" if n <= 10_000 => c.fee_withdraw = n,
                "fee-provider" if n <= 10_000 => c.fee_provider = n,
                "fee-deposit" if n <= 10_000 => c.fee_deposit = n,
                "min-withdraw" => c.min_withdraw = n,
                _ => return Err(format!("vault: corrupt cfg field {f:?}")),
            }
        }
        Ok(c)
    }

    fn to_text(&self) -> String {
        format!(
            "rate={} fee-withdraw={} fee-provider={} fee-deposit={} min-withdraw={}",
            self.rate, self.fee_withdraw, self.fee_provider, self.fee_deposit, self.min_withdraw
        )
    }

    fn to_json(&self, operator: &str) -> String {
        format!(
            concat!(
                r#"{{"rate":{},"feeWithdrawVaultBps":{},"feeProviderBps":{},"#,
                r#""feeDepositBps":{},"minWithdrawKES":{},"operator":"{}"}}"#
            ),
            self.rate,
            self.fee_withdraw,
            self.fee_provider,
            self.fee_deposit,
            self.min_withdraw,
            operator
        )
    }
}

// ─── orders ─────────────────────────────────────────────────────────────────

/// One order record (stored as a `k=v` line, rendered as JSON).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Order {
    pub id: String,
    pub ty: String, // "withdraw" | "deposit"
    pub sender: String,
    pub amount: u128, // mHB: escrowed (withdraw) or paid out (deposit)
    pub kes: u64,
    pub status: String, // "escrowed" | "paid" | "failed" | "credited"
    pub provider: String,
    pub account: String,
    pub reference: String,
    pub note: String,
    pub fee_v: u128, // vault fee snapshot (mHB)
    pub fee_p: u128, // provider fee snapshot (mHB)
    pub ev: String,  // evidence: parent log id (hex)
    pub c: i64,      // created at
    pub u: i64,      // updated at
}

fn order_key(id: &str) -> String {
    format!("ord:{id}")
}

impl Order {
    fn to_line(&self) -> String {
        format!(
            "id={} type={} sender={} amount={} kes={} status={} provider={} account={} \
             ref={} note={} feeV={} feeP={} ev={} c={} u={}",
            self.id,
            self.ty,
            self.sender,
            self.amount,
            self.kes,
            self.status,
            self.provider,
            self.account,
            self.reference,
            self.note,
            self.fee_v,
            self.fee_p,
            self.ev,
            self.c,
            self.u
        )
    }

    fn parse(line: &str) -> Result<Order, String> {
        let mut o = Order {
            id: String::new(),
            ty: String::new(),
            sender: String::new(),
            amount: 0,
            kes: 0,
            status: String::new(),
            provider: String::new(),
            account: String::new(),
            reference: String::new(),
            note: String::new(),
            fee_v: 0,
            fee_p: 0,
            ev: String::new(),
            c: 0,
            u: 0,
        };
        for f in line.split_whitespace() {
            let (k, v) = f
                .split_once('=')
                .ok_or_else(|| format!("vault: corrupt order field {f:?}"))?;
            match k {
                "id" => o.id = v.to_string(),
                "type" => o.ty = v.to_string(),
                "sender" => o.sender = v.to_string(),
                "amount" => o.amount = parse_u128(v)?,
                "kes" => o.kes = parse_u64(v)?,
                "status" => o.status = v.to_string(),
                "provider" => o.provider = v.to_string(),
                "account" => o.account = v.to_string(),
                "ref" => o.reference = v.to_string(),
                "note" => o.note = v.to_string(),
                "feeV" => o.fee_v = parse_u128(v)?,
                "feeP" => o.fee_p = parse_u128(v)?,
                "ev" => o.ev = v.to_string(),
                "c" => o.c = parse_u64(v)? as i64,
                "u" => o.u = parse_u64(v)? as i64,
                _ => {} // forward-compatible: ignore keys this build doesn't know
            }
        }
        if o.id.is_empty() || o.ty.is_empty() || o.status.is_empty() {
            return Err("vault: order record missing required fields".into());
        }
        Ok(o)
    }

    fn to_json(&self) -> String {
        format!(
            concat!(
                r#"{{"id":"{}","type":"{}","sender":"{}","amount":"{}","kes":{},"#,
                r#""status":"{}","provider":"{}","account":"{}","ref":"{}","note":"{}","#,
                r#""feeVault":"{}","feeProvider":"{}","evidence":"{}","createdAt":{},"#,
                r#""updatedAt":{}}}"#
            ),
            self.id,
            self.ty,
            self.sender,
            self.amount,
            self.kes,
            self.status,
            self.provider,
            self.account,
            self.reference,
            self.note,
            self.fee_v,
            self.fee_p,
            self.ev,
            self.c,
            self.u
        )
    }
}

// ─── operations ─────────────────────────────────────────────────────────────

/// A parsed, syntax-checked operation. Parsing is completely state-free —
/// it is shared verbatim between admission (`validate`) and execution
/// (`execute`) so the two gates cannot drift.
enum Op<'a> {
    CreditNotice(u128),
    DebitNotice(u128),
    Paid(&'a str, &'a str),
    Failed(&'a str, Option<&'a str>),
    Specify(&'a str, &'a str, &'a str),
    DepositPaid(&'a str, u64, Option<&'a str>),
    SetOperator(String),
    SetConfig(Vec<(&'a str, u128)>),
    Config,
    Liquidity,
    List(Option<String>),
    Order(String),
}

fn arity(action: &str, usage: &str) -> String {
    format!("vault: {action} requires {usage}")
}

fn parse_op<'a>(env: &'a Envelope) -> Result<Op<'a>, String> {
    let data = std::str::from_utf8(&env.data).map_err(|_| "vault: data is not utf-8".to_string())?;
    let mut it = data.split_whitespace();
    let action = it.next().ok_or("vault: empty message data")?;
    let rest: Vec<&str> = it.collect();
    let need = |n: usize, usage: &str| -> Result<(), String> {
        if rest.len() == n {
            Ok(())
        } else {
            Err(arity(action, usage))
        }
    };
    let opt = |n: usize, min: usize, usage: &str| -> Result<(), String> {
        if rest.len() >= min && rest.len() <= n {
            Ok(())
        } else {
            Err(arity(action, usage))
        }
    };
    match action {
        "Credit-Notice" => {
            need(1, "<quantity>")?;
            Ok(Op::CreditNotice(parse_u128(rest[0])?))
        }
        "Debit-Notice" => {
            need(1, "<quantity>")?;
            Ok(Op::DebitNotice(parse_u128(rest[0])?))
        }
        "paid" => {
            need(2, "<order-id> <reference>")?;
            if !id_ok(rest[0]) {
                return Err(format!("vault: invalid order id {:?}", rest[0]));
            }
            if !token_ok(rest[1]) {
                return Err(format!("vault: invalid reference {:?}", rest[1]));
            }
            Ok(Op::Paid(rest[0], rest[1]))
        }
        "failed" => {
            opt(2, 1, "<order-id> [reason]")?;
            if !id_ok(rest[0]) {
                return Err(format!("vault: invalid order id {:?}", rest[0]));
            }
            if let Some(note) = rest.get(1) {
                if !token_ok(note) {
                    return Err(format!("vault: invalid reason {note:?}"));
                }
            }
            Ok(Op::Failed(rest[0], rest.get(1).copied()))
        }
        "specify" => {
            need(3, "<order-id> <provider> <account>")?;
            if !id_ok(rest[0]) {
                return Err(format!("vault: invalid order id {:?}", rest[0]));
            }
            if !PROVIDERS.contains(&rest[1]) {
                return Err(format!(
                    "vault: unknown provider {:?} (bank, mpesa, airtel)",
                    rest[1]
                ));
            }
            if !token_ok(rest[2]) {
                return Err(format!("vault: invalid account {:?}", rest[2]));
            }
            Ok(Op::Specify(rest[0], rest[1], rest[2]))
        }
        "deposit-paid" => {
            opt(3, 2, "<wallet> <kes> [reference]")?;
            let user = norm_hex64(rest[0])?;
            let kes = parse_u64(rest[1])?;
            if kes == 0 {
                return Err("vault: deposit-paid requires kes > 0".into());
            }
            if let Some(r) = rest.get(2) {
                if !token_ok(r) {
                    return Err(format!("vault: invalid reference {r:?}"));
                }
            }
            // norm_hex64 already allocated; re-borrow from rest for the ref.
            let _ = user;
            Ok(Op::DepositPaid(rest[0], kes, rest.get(2).copied()))
        }
        "setoperator" => {
            need(1, "<64-hex-wallet>")?;
            Ok(Op::SetOperator(norm_hex64(rest[0])?))
        }
        "setconfig" => {
            if rest.is_empty() {
                return Err(arity(action, "key=value [key=value ...]"));
            }
            let mut pairs = Vec::with_capacity(rest.len());
            for f in rest {
                let (k, v) = f
                    .split_once('=')
                    .ok_or_else(|| arity(action, "key=value [key=value ...]"))?;
                let n = if k == "rate" {
                    parse_u128(v)?
                } else {
                    parse_u64(v)? as u128
                };
                match k {
                    "rate" if n >= 1 => {}
                    "fee-withdraw" | "fee-provider" | "fee-deposit" if n <= 10_000 => {}
                    "min-withdraw" => {}
                    "rate" => return Err("vault: rate must be >= 1".into()),
                    _ if n > 10_000 => return Err(format!("vault: setconfig {k} must be <= 10000")),
                    _ => return Err(format!("vault: setconfig unknown key {k:?}")),
                }
                pairs.push((k, n));
            }
            Ok(Op::SetConfig(pairs))
        }
        "config" => {
            need(0, "no arguments")?;
            Ok(Op::Config)
        }
        "liquidity" => {
            need(0, "no arguments")?;
            Ok(Op::Liquidity)
        }
        "list" => {
            opt(1, 0, "[wallet]")?;
            match rest.first() {
                None => Ok(Op::List(None)),
                Some(w) => Ok(Op::List(Some(norm_hex64(w)?))),
            }
        }
        "order" => {
            need(1, "<order-id>")?;
            if !id_ok(rest[0]) {
                return Err(format!("vault: invalid order id {:?}", rest[0]));
            }
            Ok(Op::Order(rest[0].to_string()))
        }
        _ => Err(format!("vault: unknown action {action:?}")),
    }
}

/// State-free admission gates — identity and shape only, shared by
/// `validate` (admission) and `execute` (execution). State-dependent
/// gates (operator, balances, order status) live in the op impls where
/// the state is visible.
fn static_gates(env: &Envelope, op: &Op) -> Result<(), String> {
    match op {
        Op::CreditNotice(_) => {
            notice_gate(env)?;
            let sender = env
                .tag("Sender")
                .ok_or("vault: credit notice missing Sender tag")?;
            norm_hex64(sender)?;
            if !env.has_parent() {
                return Err("vault: credit notice missing parent log".into());
            }
        }
        Op::DebitNotice(_) => notice_gate(env)?,
        _ => {}
    }
    Ok(())
}

/// The escrow gate: money-credit evidence is a message attested by the
/// token process — nothing else may claim to deliver funds.
fn notice_gate(env: &Envelope) -> Result<(), String> {
    if env.from_process != HB {
        return Err(format!("vault: notice must come from {HB}, got {:?}", env.from_process));
    }
    Ok(())
}

// ─── op implementations ─────────────────────────────────────────────────────

fn require_operator(ctx: &mut Ctx, env: &Envelope) -> Result<(), String> {
    let op = ctx.get_text("operator")?.unwrap_or_default();
    if !op.is_empty() && env.from_hex() != op {
        return Err("vault: operator only".into());
    }
    Ok(())
}

/// Notice-derived order id: the parent log's first 12 hex chars plus the
/// emission index — globally unique (the parent log is unique).
fn notice_id(env: &Envelope) -> Result<String, String> {
    if !env.has_parent() {
        return Err("vault: message missing parent log".into());
    }
    Ok(format!("{}:{}", &env.parent_hex()[..12], env.emit_index))
}

/// Direct-message order id: content hash (FNV-1a over sender/nonce/time/
/// data) — deterministic on every node, unique per distinct message.
fn content_id(env: &Envelope) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    fn mix(h: &mut u64, b: &[u8]) {
        for &x in b {
            *h ^= x as u64;
            *h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    mix(&mut h, &env.from);
    mix(&mut h, &env.nonce.to_le_bytes());
    mix(&mut h, &env.timestamp.to_le_bytes());
    mix(&mut h, &env.data);
    format!("d:{h:016x}")
}

/// Append an id to a paged index (`<base>`, `<base>:p1`, ...): the last
/// page with room takes it, a missing next page starts fresh. Pages are
/// read (and recorded as reads) until room is found — never fails, so an
/// escrow can always be recorded once the funds have moved.
fn push_id(ctx: &mut Ctx, base: &str, id: &str) -> Result<(), String> {
    let mut page = 0usize;
    let mut key = base.to_string();
    loop {
        let cur = ctx.get_text(&key)?.unwrap_or_default();
        let next = if cur.is_empty() {
            id.to_string()
        } else {
            format!("{cur},{id}")
        };
        if next.len() <= MAX_PAGE {
            ctx.put(&key, next.into_bytes());
            return Ok(());
        }
        page += 1;
        key = format!("{base}:p{page}");
    }
}

fn read_pages(ctx: &mut Ctx, base: &str) -> Result<Vec<String>, String> {
    let mut ids = Vec::new();
    let mut page = 0usize;
    loop {
        let key = if page == 0 {
            base.to_string()
        } else {
            format!("{base}:p{page}")
        };
        let text = match ctx.get_text(&key)? {
            None => break,
            Some(t) => t,
        };
        for id in text.split(',') {
            if !id.is_empty() {
                ids.push(id.to_string());
            }
        }
        page += 1;
    }
    Ok(ids)
}

/// X-* correlation tags ride onto every fund-moving emission, plus the
/// mandatory X-Order id so a counterparty can match money to order.
fn x_tags(env: &Envelope, id: &str) -> Vec<(String, String)> {
    let mut tags = vec![("X-Order".to_string(), id.to_string())];
    for (k, v) in env.iter_tags() {
        if k.starts_with("X-") && k != "X-Order" {
            tags.push((k.to_string(), v.to_string()));
        }
    }
    tags
}

fn load_order(ctx: &mut Ctx, id: &str) -> Result<Order, String> {
    let line = ctx
        .get_text(&order_key(id))?
        .ok_or_else(|| format!("vault: unknown order {id}"))?;
    Order::parse(&line).map_err(|e| format!("vault: corrupt order {id}: {e}"))
}

fn require_escrowed_withdraw(o: &Order) -> Result<(), String> {
    if o.ty != "withdraw" || o.status != "escrowed" {
        return Err(format!(
            "vault: order {} is {} {} (escrowed withdraw required)",
            o.id, o.ty, o.status
        ));
    }
    Ok(())
}

/// Credit-Notice: the token attests mHB arrived at the vault wallet —
/// escrow it against the sender's order.
fn op_credit(ctx: &mut Ctx, env: &Envelope, qty: u128) -> Result<String, String> {
    let sender = norm_hex64(env.tag("Sender").expect("gated"))?;
    let id = notice_id(env)?;
    let key = order_key(&id);
    if ctx.get(&key).is_some() {
        return Err(format!("vault: duplicate order {id}"));
    }
    let cfg = Config::load(ctx)?;
    let fee_v = qty
        .checked_mul(cfg.fee_withdraw as u128)
        .ok_or("vault: fee overflow")?
        / 10_000;
    let fee_p = qty
        .checked_mul(cfg.fee_provider as u128)
        .ok_or("vault: fee overflow")?
        / 10_000;
    let net = qty.saturating_sub(fee_v.saturating_add(fee_p));
    let kes = net / cfg.rate;
    let held = ctx
        .get_u128("held")?
        .checked_add(qty)
        .ok_or("vault: held overflow")?;
    let order = Order {
        id: id.clone(),
        ty: "withdraw".into(),
        sender: sender.clone(),
        amount: qty,
        kes: u64::try_from(kes).unwrap_or(u64::MAX),
        status: "escrowed".into(),
        provider: String::new(),
        account: String::new(),
        reference: String::new(),
        note: String::new(),
        fee_v,
        fee_p,
        ev: env.parent_hex(),
        c: env.timestamp,
        u: env.timestamp,
    };
    ctx.put(&key, order.to_line().into_bytes());
    ctx.put("held", held.to_string().into_bytes());
    push_id(ctx, "orders", &id)?;
    push_id(ctx, &format!("ordx:{sender}"), &id)?;
    Ok(format!(
        "ok escrowed {id} {qty} mHB from {sender} (~{kes} KES)"
    ))
}

/// paid: the operator settled the withdraw off-ledger (KES left through a
/// provider) — the escrow becomes the vault's, no money moves.
fn op_paid(ctx: &mut Ctx, env: &Envelope, id: &str, ref_: &str) -> Result<String, String> {
    require_operator(ctx, env)?;
    let mut o = load_order(ctx, id)?;
    require_escrowed_withdraw(&o)?;
    if o.provider.is_empty() {
        return Err(format!("vault: order {id} has no provider (specify first)"));
    }
    let held = ctx.get_u128("held")?.checked_sub(o.amount).ok_or(
        "vault: held underflow",
    )?;
    let owned = ctx
        .get_u128("owned")?
        .checked_add(o.amount)
        .ok_or("vault: owned overflow")?;
    o.status = "paid".into();
    o.reference = ref_.to_string();
    o.u = env.timestamp;
    ctx.put(&order_key(id), o.to_line().into_bytes());
    ctx.put("held", held.to_string().into_bytes());
    ctx.put("owned", owned.to_string().into_bytes());
    Ok(format!("ok paid {id}: held -> owned {} mHB", o.amount))
}

/// failed: refund the escrow — held drops now, the refund is emitted as a
/// plain transfer to the token (node-stamped From = the vault wallet).
fn op_failed(
    ctx: &mut Ctx,
    env: &Envelope,
    id: &str,
    note: Option<&str>,
) -> Result<String, String> {
    require_operator(ctx, env)?;
    let mut o = load_order(ctx, id)?;
    require_escrowed_withdraw(&o)?;
    let held = ctx.get_u128("held")?.checked_sub(o.amount).ok_or(
        "vault: held underflow",
    )?;
    o.status = "failed".into();
    o.note = note.unwrap_or("").to_string();
    o.u = env.timestamp;
    ctx.put(&order_key(id), o.to_line().into_bytes());
    ctx.put("held", held.to_string().into_bytes());
    let data = format!("{} {}", o.sender, o.amount);
    let out = format!("ok failed {id} refunded {} mHB to {}", o.amount, o.sender);
    ctx.emissions.push(Emission {
        target: HB.to_string(),
        action: "transfer".into(),
        data,
        sync: false,
        tags: x_tags(env, id),
    });
    Ok(out)
}

/// specify: name where the KES side goes (provider code stays out of core —
/// the vault only records WHO was told to pay).
fn op_specify(
    ctx: &mut Ctx,
    env: &Envelope,
    id: &str,
    provider: &str,
    account: &str,
) -> Result<String, String> {
    require_operator(ctx, env)?;
    let mut o = load_order(ctx, id)?;
    require_escrowed_withdraw(&o)?;
    o.provider = provider.to_string();
    o.account = account.to_string();
    o.u = env.timestamp;
    ctx.put(&order_key(id), o.to_line().into_bytes());
    Ok(format!("ok specified {id}: {provider} {account}"))
}

/// deposit-paid: the operator attests KES arrived (provider-side); the
/// vault pays out from owned liquidity minus the deposit fee.
fn op_deposit(
    ctx: &mut Ctx,
    env: &Envelope,
    user: &str,
    kes: u64,
    ref_: Option<&str>,
) -> Result<String, String> {
    require_operator(ctx, env)?;
    let user = norm_hex64(user)?;
    let cfg = Config::load(ctx)?;
    let credit = (kes as u128)
        .checked_mul(cfg.rate)
        .ok_or("vault: credit overflow")?;
    let fee = credit
        .checked_mul(cfg.fee_deposit as u128)
        .ok_or("vault: fee overflow")?
        / 10_000;
    let payout = credit - fee;
    if payout == 0 {
        return Err("vault: deposit pays zero".into());
    }
    let owned = ctx.get_u128("owned")?;
    let owned2 = owned.checked_sub(payout).ok_or_else(|| {
        format!("vault: insufficient liquidity have {owned} need {payout}")
    })?;
    let id = if env.has_parent() {
        notice_id(env)?
    } else {
        content_id(env)
    };
    let key = order_key(&id);
    if ctx.get(&key).is_some() {
        return Err(format!("vault: duplicate order {id}"));
    }
    let order = Order {
        id: id.clone(),
        ty: "deposit".into(),
        sender: user.clone(),
        amount: payout,
        kes,
        status: "credited".into(),
        provider: String::new(),
        account: String::new(),
        reference: ref_.unwrap_or("").to_string(),
        note: String::new(),
        fee_v: fee,
        fee_p: 0,
        ev: env.parent_hex(),
        c: env.timestamp,
        u: env.timestamp,
    };
    ctx.put(&key, order.to_line().into_bytes());
    ctx.put("owned", owned2.to_string().into_bytes());
    push_id(ctx, "orders", &id)?;
    push_id(ctx, &format!("ordx:{user}"), &id)?;
    let out = format!("ok deposit-paid {id} {payout} mHB to {user} (~{kes} KES)");
    ctx.emissions.push(Emission {
        target: HB.to_string(),
        action: "transfer".into(),
        data: format!("{user} {payout}"),
        sync: false,
        tags: x_tags(env, &id),
    });
    Ok(out)
}

fn op_setconfig(ctx: &mut Ctx, env: &Envelope, pairs: &[(&str, u128)]) -> Result<String, String> {
    require_operator(ctx, env)?;
    let mut cfg = Config::load(ctx)?;
    for (k, v) in pairs {
        match *k {
            "rate" => cfg.rate = *v,
            "fee-withdraw" => cfg.fee_withdraw = *v as u64,
            "fee-provider" => cfg.fee_provider = *v as u64,
            "fee-deposit" => cfg.fee_deposit = *v as u64,
            "min-withdraw" => cfg.min_withdraw = *v as u64,
            _ => return Err(format!("vault: setconfig unknown key {k:?}")),
        }
    }
    let text = cfg.to_text();
    ctx.put("cfg", text.clone().into_bytes());
    Ok(format!("ok config {text}"))
}

// ─── entry points ───────────────────────────────────────────────────────────

/// Static admission check (state-free): parses the operation and applies
/// the identity/shape gates. Everything state-dependent (operator, order
/// existence, balances) is deliberately NOT checked here — it belongs to
/// execution, where the state is visible. Must never reject what execute
/// would accept at some state.
pub fn validate(env: &Envelope) -> Result<(), String> {
    let op = parse_op(env)?;
    static_gates(env, &op)
}

/// Execute one message against the state snapshot: parse → state-free
/// gates → state-aware dispatch. Any error discards the accumulated
/// context entirely (a failed op commits nothing).
pub fn execute(env: &Envelope, st: &dyn StateRead) -> ExecOut {
    let result = (|| -> Result<(String, Ctx), String> {
        let op = parse_op(env)?;
        static_gates(env, &op)?;
        let mut ctx = Ctx::new(st);
        let out = match op {
            Op::CreditNotice(qty) => op_credit(&mut ctx, env, qty)?,
            Op::DebitNotice(qty) => format!("ok debit-notice {qty} acknowledged"),
            Op::Paid(id, ref_) => op_paid(&mut ctx, env, id, ref_)?,
            Op::Failed(id, note) => op_failed(&mut ctx, env, id, note)?,
            Op::Specify(id, provider, account) => {
                op_specify(&mut ctx, env, id, provider, account)?
            }
            Op::DepositPaid(user, kes, ref_) => op_deposit(&mut ctx, env, user, kes, ref_)?,
            Op::SetOperator(new) => {
                require_operator(&mut ctx, env)?;
                ctx.put("operator", new.clone().into_bytes());
                format!("ok setoperator {new}")
            }
            Op::SetConfig(pairs) => op_setconfig(&mut ctx, env, &pairs)?,
            Op::Config => {
                let cfg = Config::load(&mut ctx)?;
                let operator = ctx.get_text("operator")?.unwrap_or_default();
                cfg.to_json(&operator)
            }
            Op::Liquidity => {
                let held = ctx.get_u128("held")?;
                let owned = ctx.get_u128("owned")?;
                format!(r#"{{"held":"{held}","owned":"{owned}"}}"#)
            }
            Op::List(sender) => {
                let base = match &sender {
                    None => "orders".to_string(),
                    Some(s) => format!("ordx:{s}"),
                };
                let ids = read_pages(&mut ctx, &base)?;
                let joined: Vec<String> = ids.iter().map(|i| format!("{i:?}")).collect();
                format!(r#"{{"orders":[{}]}}"#, joined.join(","))
            }
            Op::Order(id) => load_order(&mut ctx, &id)?.to_json(),
        };
        Ok((out, ctx))
    })();
    match result {
        Ok((outputs, ctx)) => ExecOut {
            err: None,
            outputs,
            diff: ctx.diff,
            reads: ctx.reads,
            writes: ctx.writes,
            emissions: ctx.emissions,
        },
        Err(e) => ExecOut::err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    // ── test harness ────────────────────────────────────────────────────
    #[derive(Default)]
    struct MapState(BTreeMap<String, Vec<u8>>);

    impl StateRead for MapState {
        fn get(&self, key: &str) -> Option<Vec<u8>> {
            self.0.get(key).cloned()
        }
    }

    impl MapState {
        fn set(&mut self, key: &str, val: &str) {
            self.0.insert(key.to_string(), val.as_bytes().to_vec());
        }
        fn text(&self, key: &str) -> String {
            String::from_utf8(self.0.get(key).cloned().unwrap_or_default()).unwrap_or_default()
        }
    }

    fn apply(st: &mut MapState, out: &ExecOut) {
        assert!(out.err.is_none(), "apply on failed exec: {:?}", out.err);
        for (k, v) in &out.diff {
            st.0.insert(k.clone(), v.clone());
        }
    }

    const OP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const USER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// Test wallet/parent with the marker in byte 5 — so parent_hex[..12]
    /// (the production notice-id prefix) reads `00000000000<last>`, exactly
    /// what the tests hardcode as the order id.
    fn wallet(last: u8) -> [u8; 32] {
        let mut a = [0u8; 32];
        a[5] = last;
        a
    }

    fn escrow_env(qty: &str, sender: [u8; 32], parent: u8, idx: u64) -> Envelope {
        Envelope {
            data: format!("Credit-Notice {qty}").into_bytes(),
            from: wallet(1), // the token's wallet — irrelevant, gate is FromProcess
            from_process: HB.to_string(),
            process_id: "vault".into(),
            parent_tx: wallet(parent),
            emit_index: idx,
            timestamp: 1_700_000_000,
            nonce: 0,
            tags: vec![
                ("Sender".into(), to_hex(&sender)),
                ("Quantity".into(), qty.to_string()),
            ],
        }
    }

    fn op_env(data: &str, from: [u8; 32]) -> Envelope {
        Envelope {
            data: data.as_bytes().to_vec(),
            from,
            from_process: String::new(),
            process_id: "vault".into(),
            parent_tx: [0u8; 32],
            emit_index: 0,
            timestamp: 1_700_000_001,
            nonce: 7,
            tags: vec![],
        }
    }

    fn operator_env(data: &str) -> Envelope {
        let mut e = op_env(data, wallet(9));
        e.from = {
            let mut a = [0u8; 32];
            a.copy_from_slice(&hex64(OP));
            a
        };
        e
    }

    /// decode a 64-char hex string (test-side; production only encodes).
    fn hex64(s: &str) -> [u8; 32] {
        let mut a = [0u8; 32];
        for i in 0..32 {
            a[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex");
        }
        a
    }

    fn escrow(st: &mut MapState, qty: &str, parent: u8, idx: u64) -> (String, Envelope) {
        let env = escrow_env(qty, hex64(USER), parent, idx);
        let out = execute(&env, st);
        let parent_hex = to_hex(&wallet(parent));
        let id = format!("{}:{}", &parent_hex[..12], idx);
        apply(st, &out);
        (id, env)
    }

    // ── gates ───────────────────────────────────────────────────────────

    #[test]
    fn credit_notice_gate_requires_token() {
        let mut st = MapState::default();
        let mut env = escrow_env("400000", hex64(USER), 3, 1);
        env.from_process = "evil".into();
        let out = execute(&env, &st);
        assert!(out.err.as_deref().unwrap().contains("must come from hb"));
        assert!(out.diff.is_empty(), "a gated op must commit nothing");

        let out = execute(&escrow_env("400000", hex64(USER), 3, 1), &st);
        assert!(out.err.is_none(), "hb attestation must escrow: {:?}", out.err);
        apply(&mut st, &out);
        assert_eq!(st.text("held"), "400000");
        assert!(st.text("ord:000000000003:1").contains("status=escrowed"));
        assert_eq!(st.text("orders"), "000000000003:1");
        assert!(st.text(&format!("ordx:{USER}")).contains("000000000003:1"));
    }

    #[test]
    fn operator_gates() {
        let mut st = MapState::default();
        st.set("operator", OP);
        let (id, _) = escrow(&mut st, "400000", 3, 1);

        // a non-operator cannot act
        for cmd in [
            format!("paid {id} ref1"),
            format!("failed {id}"),
            format!("specify {id} mpesa 254712"),
            format!("deposit-paid {USER} 1000"),
            format!("setoperator {USER}"),
            "setconfig rate=500".to_string(),
        ] {
            let out = execute(&op_env(&cmd, wallet(8)), &st);
            assert_eq!(
                out.err.as_deref(),
                Some("vault: operator only"),
                "cmd {cmd:?} must be operator-gated"
            );
            assert!(out.diff.is_empty());
        }

        // no operator configured at all → anyone may claim the initial
        // operator (setoperator is allowed before an operator exists);
        // reads still work.
        let bare = MapState::default();
        let out = execute(&op_env(&format!("setoperator {USER}"), wallet(9)), &bare);
        assert!(out.err.is_none(), "setoperator must be allowed with no operator: {:?}", out.err);
        assert!(execute(&op_env("liquidity", wallet(8)), &bare).err.is_none());

        // the operator itself may act
        let out = execute(&operator_env(&format!("specify {id} mpesa 25471234567")), &st);
        assert!(out.err.is_none(), "{:?}", out.err);
        apply(&mut st, &out);
        assert!(st.text(&format!("ord:{id}")).contains("provider=mpesa"));
    }

    // ── escrow lifecycle / conservation ─────────────────────────────────

    #[test]
    fn refund_flow_conserves_ledger() {
        let mut st = MapState::default();
        st.set("operator", OP);
        // wallet = the vault's hb balance; invariant held+owned == wallet.
        st.set("owned", "5000000");
        let mut wallet_bal: u128 = 5_000_000;

        let (id, _) = escrow(&mut st, "400000", 3, 1);
        wallet_bal += 400_000; // the user's transfer landed in the vault wallet
        assert_eq!(
            st.text("held").parse::<u128>().unwrap() + 5_000_000,
            wallet_bal,
            "escrow preserves held+owned == wallet"
        );

        // operator fails it → refund emission, held drops
        let out = execute(&operator_env(&format!("failed {id} insufficient-funds")), &st);
        assert!(out.err.is_none(), "{:?}", out.err);
        assert_eq!(out.emissions.len(), 1);
        let em = &out.emissions[0];
        assert_eq!(em.target, "hb");
        assert_eq!(em.action, "transfer");
        assert_eq!(em.data, format!("{USER} 400000"));
        assert!(em.tags.iter().any(|(k, v)| k == "X-Order" && v == &id));
        apply(&mut st, &out);
        wallet_bal -= 400_000; // refund transfer executes at hb
        assert_eq!(st.text("held"), "0");
        assert_eq!(st.text("owned"), "5000000");
        assert_eq!(wallet_bal, 5_000_000, "invariant restored at rest");
        assert!(st.text(&format!("ord:{id}")).contains("status=failed"));
        assert!(st.text(&format!("ord:{id}")).contains("note=insufficient-funds"));

        // a failed order cannot be failed/paid again
        for cmd in [
            format!("failed {id}"),
            format!("paid {id} r"),
            format!("specify {id} bank 1"),
        ] {
            let out = execute(&operator_env(&cmd), &st);
            assert!(out.err.is_some(), "{cmd:?} must reject a non-escrowed order");
        }
    }

    #[test]
    fn paid_moves_held_to_owned() {
        let mut st = MapState::default();
        st.set("operator", OP);
        st.set("owned", "1000000");
        let (id, _) = escrow(&mut st, "400000", 3, 1);

        // paid before specify → rejected
        let out = execute(&operator_env(&format!("paid {id} MPA12345")), &st);
        assert!(out.err.as_deref().unwrap().contains("no provider"));

        let out = execute(&operator_env(&format!("specify {id} bank ACC-9")), &st);
        assert!(out.err.is_none());
        apply(&mut st, &out);

        let out = execute(&operator_env(&format!("paid {id} MPA12345")), &st);
        assert!(out.err.is_none(), "{:?}", out.err);
        assert!(out.emissions.is_empty(), "settling moves no money");
        apply(&mut st, &out);
        assert_eq!(st.text("held"), "0");
        assert_eq!(st.text("owned"), "1400000"); // 1_000_000 + 400_000
        assert!(st.text(&format!("ord:{id}")).contains("status=paid"));
        assert!(st.text(&format!("ord:{id}")).contains("ref=MPA12345"));
    }

    #[test]
    fn duplicate_notice_rejected() {
        let mut st = MapState::default();
        escrow(&mut st, "400000", 3, 1);
        let out = execute(&escrow_env("400000", hex64(USER), 3, 1), &st);
        assert!(out.err.as_deref().unwrap().contains("duplicate order"));
        assert!(out.diff.is_empty());
    }

    #[test]
    fn debit_notice_is_ack_noop() {
        let st = MapState::default();
        let mut env = escrow_env("400000", hex64(USER), 3, 2);
        env.data = b"Debit-Notice 400000".to_vec();
        let out = execute(&env, &st);
        assert!(out.err.is_none(), "{:?}", out.err);
        assert!(out.diff.is_empty());
        assert!(out.emissions.is_empty());
        assert!(out.outputs.starts_with("ok debit-notice"));
    }

    // ── deposits ────────────────────────────────────────────────────────

    #[test]
    fn deposit_fee_math_and_payout() {
        let mut st = MapState::default();
        st.set("operator", OP);
        st.set("owned", "6000000");
        let mut wallet_bal: u128 = 6_000_000;

        // rate=1000 mHB/KES, fee-deposit=20bps: 1000 KES → 1,000,000 mHB
        // credit, fee 2000, payout 998000.
        let out = execute(
            &operator_env(&format!("deposit-paid {USER} 1000 USSDREF1")),
            &st,
        );
        assert!(out.err.is_none(), "{:?}", out.err);
        assert_eq!(out.emissions.len(), 1);
        assert_eq!(out.emissions[0].target, "hb");
        assert_eq!(out.emissions[0].data, format!("{USER} 998000"));
        apply(&mut st, &out);
        wallet_bal -= 998_000;
        assert_eq!(st.text("owned"), "5002000");
        assert_eq!(
            st.text("held").parse::<u128>().unwrap_or(0)
                + st.text("owned").parse::<u128>().unwrap(),
            wallet_bal,
            "invariant holds after deposit payout"
        );
        let order_line = st.0.keys().find(|k| k.starts_with("ord:")).cloned().unwrap();
        let line = st.text(&order_line);
        assert!(line.contains("type=deposit"), "{line}");
        assert!(line.contains("status=credited"), "{line}");
        assert!(line.contains("amount=998000"), "{line}");
        assert!(line.contains("feeV=2000"), "{line}");
        assert!(line.contains("ref=USSDREF1"), "{line}");

        // insufficient liquidity is loud and commits nothing
        st.set("owned", "100");
        let out = execute(&operator_env(&format!("deposit-paid {USER} 1000")), &st);
        assert_eq!(
            out.err.as_deref(),
            Some("vault: insufficient liquidity have 100 need 998000")
        );
        assert!(out.diff.is_empty());
    }

    #[test]
    fn deposit_rate_100_hb_per_kes() {
        // 100 KES = 10,000 HB: rate = 100 HB/KES = 1e20 base units per KES,
        // fee-deposit = 0 so the credit is exact.
        let mut st = MapState::default();
        st.set("operator", OP);
        st.set("owned", "20000000000000000000000");
        let out = execute(
            &operator_env("setconfig rate=100000000000000000000 fee-deposit=0"),
            &st,
        );
        assert!(out.err.is_none(), "{:?}", out.err);
        apply(&mut st, &out);
        let out = execute(&operator_env(&format!("deposit-paid {USER} 100 KSHDEP1")), &st);
        assert!(out.err.is_none(), "{:?}", out.err);
        assert_eq!(out.emissions.len(), 1);
        assert_eq!(out.emissions[0].data, format!("{USER} 10000000000000000000000"));
        apply(&mut st, &out);
        let line = st
            .0
            .iter()
            .find(|(k, _)| k.starts_with("ord:"))
            .map(|(_, v)| String::from_utf8_lossy(v).to_string())
            .unwrap();
        assert!(line.contains("amount=10000000000000000000000"), "{line}");
        assert!(line.contains("kes=100"), "{line}");
    }

    #[test]
    fn deposit_ids_distinguish_direct_messages() {
        let mut st = MapState::default();
        st.set("operator", OP);
        st.set("owned", "100000000");
        let out = execute(&operator_env(&format!("deposit-paid {USER} 100")), &st);
        assert!(out.err.is_none());
        apply(&mut st, &out);
        let id1 = {
            let k = st
                .0
                .keys()
                .find(|k| k.starts_with("ord:"))
                .cloned()
                .expect("order written");
            k["ord:".len()..].to_string()
        };

        // same second + same data + same nonce → same id → duplicate;
        // a different nonce yields a different id.
        let out = execute(&operator_env(&format!("deposit-paid {USER} 100")), &st);
        assert!(out.err.as_deref().unwrap().contains("duplicate order"));

        let mut e2 = operator_env(&format!("deposit-paid {USER} 100"));
        e2.nonce = 8;
        let out = execute(&e2, &st);
        assert!(out.err.is_none(), "{:?}", out.err);
        apply(&mut st, &out);
        let id2 = st
            .0
            .keys()
            .filter(|k| k.starts_with("ord:"))
            .map(|k| k["ord:".len()..].to_string())
            .find(|k| k != &id1) // BTreeMap iterates sorted, not insertion-ordered
            .expect("second order");
        assert_ne!(id1, id2);
    }

    // ── config ──────────────────────────────────────────────────────────

    #[test]
    fn setconfig_merges_and_guards() {
        let mut st = MapState::default();
        st.set("operator", OP);

        let out = execute(&operator_env("setconfig rate=500 fee-withdraw=30"), &st);
        assert!(out.err.is_none(), "{:?}", out.err);
        apply(&mut st, &out);
        assert_eq!(
            st.text("cfg"),
            "rate=500 fee-withdraw=30 fee-provider=0 fee-deposit=20 min-withdraw=10"
        );

        // config reflects the merge; operator shown
        let out = execute(&op_env("config", wallet(8)), &st);
        assert!(out.err.is_none());
        assert!(out.outputs.contains(r#""rate":500"#), "{}", out.outputs);
        assert!(out.outputs.contains(&format!(r#""operator":"{OP}""#)));

        // syntax-level guards (rejected even before state)
        for bad in [
            "setconfig rate=0",
            "setconfig fee-provider=10001",
            "setconfig bogus=1",
            "setconfig noequals",
            "setconfig",
        ] {
            let out = execute(&operator_env(bad), &st);
            assert!(out.err.is_some(), "{bad} must be rejected");
            assert!(out.diff.is_empty());
        }

        // operator rotation: old key stops working
        let out = execute(&operator_env(&format!("setoperator {USER}")), &st);
        assert!(out.err.is_none());
        apply(&mut st, &out);
        let out = execute(&operator_env("setconfig rate=700"), &st);
        assert_eq!(out.err.as_deref(), Some("vault: operator only"));
        // the NEW operator (USER) rotates back
        let mut as_new = operator_env(&format!("setoperator {OP}"));
        as_new.from = hex64(USER);
        let out = execute(&as_new, &st);
        assert!(
            out.err.is_none(),
            "new operator must be able to rotate back: {:?}",
            out.err
        );
    }

    // ── reads ───────────────────────────────────────────────────────────

    #[test]
    fn list_and_order_json() {
        let mut st = MapState::default();
        st.set("operator", OP);
        escrow(&mut st, "400000", 3, 1);
        escrow(&mut st, "50000", 4, 0);

        let out = execute(&op_env("list", wallet(8)), &st);
        assert!(out.err.is_none());
        assert!(
            out.outputs.contains("000000000003:1") && out.outputs.contains("000000000004:0"),
            "{}",
            out.outputs
        );
        assert!(out.outputs.starts_with(r#"{"orders":["#));

        let out = execute(&op_env(&format!("list {USER}"), wallet(8)), &st);
        assert!(out.err.is_none());
        assert!(out.outputs.contains("000000000003:1"), "{}", out.outputs);

        let out = execute(&op_env("list 1111111111111111111111111111111111111111111111111111111111111111", wallet(8)), &st);
        assert_eq!(out.outputs, r#"{"orders":[]}"#);

        let out = execute(&op_env("order 000000000003:1", wallet(8)), &st);
        assert!(out.err.is_none());
        assert!(out.outputs.contains(r#""type":"withdraw""#), "{}", out.outputs);
        assert!(out.outputs.contains(r#""amount":"400000""#), "{}", out.outputs);
        assert!(out.outputs.contains(r#""sender":"bb"#), "{}", out.outputs);
        assert!(
            out.outputs.contains(r#""evidence":"000000000003"#),
            "{}",
            out.outputs
        );

        let out = execute(&op_env("order 000000000003:9", wallet(8)), &st);
        assert!(out.err.as_deref().unwrap().contains("unknown order"));

        let out = execute(&op_env("liquidity", wallet(8)), &st);
        assert_eq!(out.outputs, r#"{"held":"450000","owned":"0"}"#);
    }

    #[test]
    fn index_pages_wrap() {
        let st = MapState::default();
        let mut ctx = Ctx::new(&st);
        // tiny page cap: an id fits, then it must spill to :p1.
        let id_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:1"; // 33 chars
        let id_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:2";
        push_id_cap(&mut ctx, "orders", id_a, 40).unwrap();
        push_id_cap(&mut ctx, "orders", id_b, 40).unwrap();
        assert_eq!(
            ctx.diff.iter().find(|(k, _)| k == "orders").unwrap().1.len(),
            33
        );
        let p1 = ctx
            .diff
            .iter()
            .find(|(k, _)| k == "orders:p1")
            .expect("second page written");
        assert_eq!(String::from_utf8(p1.1.clone()).unwrap(), id_b);
        // both pages are recorded as reads (the second one was probed)
        assert!(ctx.reads.iter().any(|k| k == "orders"));
        assert!(ctx.reads.iter().any(|k| k == "orders:p1"));
        let _ = st;
    }

    /// push_id with a test-only page cap (production passes MAX_PAGE).
    fn push_id_cap(ctx: &mut Ctx, base: &str, id: &str, cap: usize) -> Result<(), String> {
        let mut page = 0usize;
        let mut key = base.to_string();
        loop {
            let cur = ctx.get_text(&key)?.unwrap_or_default();
            let next = if cur.is_empty() {
                id.to_string()
            } else {
                format!("{cur},{id}")
            };
            if next.len() <= cap {
                ctx.put(&key, next.into_bytes());
                return Ok(());
            }
            page += 1;
            key = format!("{base}:p{page}");
        }
    }

    // ── static validation ───────────────────────────────────────────────

    #[test]
    fn validate_is_state_free_and_agrees_with_execute() {
        // valid shapes pass with NO state at all (including ops whose exec
        // would fail on state — that's the admission/exec boundary).
        for data in [
            format!("Credit-Notice 400000"),
            "Debit-Notice 400000".to_string(),
            format!("paid 000000000003:1 MPA123"),
            format!("failed 000000000003:1"),
            format!("failed 000000000003:1 note-here"),
            format!("specify 000000000003:1 mpesa 2547"),
            format!("deposit-paid {USER} 1000 REF1"),
            format!("setoperator {OP}"),
            "setconfig rate=500".to_string(),
            "config".to_string(),
            "liquidity".to_string(),
            format!("list {USER}"),
            "list".to_string(),
            "order 000000000003:1".to_string(),
        ] {
            let mut env = operator_env(&data);
            if data.starts_with("Credit-Notice") || data.starts_with("Debit-Notice") {
                env = escrow_env("400000", hex64(USER), 3, 1);
                if data.starts_with("Debit-Notice") {
                    env.data = data.as_bytes().to_vec();
                }
            }
            assert!(validate(&env).is_ok(), "{data:?} must validate: {:?}", validate(&env));
        }

        // rejections — shape and identity only, no state involved.
        let mut evil = escrow_env("400000", hex64(USER), 3, 1);
        evil.from_process = "evil".into();
        assert!(validate(&evil).is_err());

        let mut no_sender = escrow_env("400000", hex64(USER), 3, 1);
        no_sender.tags.clear();
        assert!(validate(&no_sender).is_err());

        let mut no_parent = escrow_env("400000", hex64(USER), 3, 1);
        no_parent.parent_tx = [0u8; 32];
        assert!(validate(&no_parent).is_err());

        for bad in [
            "",
            "warp-speed 1",
            "Credit-Notice",
            "Credit-Notice notanumber",
            "Credit-Notice 10 extra",
            "paid onlyonearg",
            "paid notanid ref",
            "paid 000000000003:1 bad\"ref",
            "specify 000000000003:1 crypto ACC",
            "specify 000000000003:1 mpesa bad'acct",
            "deposit-paid 12345 1000",
            "deposit-paid short 1000",
            &format!("deposit-paid {} 0", USER),
            "setoperator nothex",
            "setconfig rate=abc",
            "order not-a-valid-id",
        ] {
            let env = operator_env(bad);
            let v = validate(&env);
            assert!(v.is_err(), "{bad:?} must be rejected at admission");
            // and execute agrees (never admit what exec would run)
            let out = execute(&env, &MapState::default());
            assert!(out.err.is_some(), "{bad:?} must fail exec too");
        }
    }

    #[test]
    fn envelope_missing_parent_blocks_notices_at_execution() {
        let st = MapState::default();
        let mut env = escrow_env("1", hex64(USER), 3, 1);
        env.parent_tx = [0u8; 32];
        let out = execute(&env, &st);
        assert!(out.err.is_some());
        assert!(out.diff.is_empty());
    }
}
