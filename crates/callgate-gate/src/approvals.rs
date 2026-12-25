//! Approval binding and approval text (APP-003; gate.md, "Approvals";
//! data.md, "Keys and cryptography"; rulings on #215).
//!
//! - **Binding (invariant I3).** An approval authorizes exactly one
//!   [`Binding`]: one item of one request, for one tool, arguments hash
//!   (or MAC, when they are redacted), run and user, before its expiry,
//!   once. [`sign`] mints a token for it
//!   when an answer is accepted, `v1.<key id>.<base64url HMAC-SHA256>`
//!   over the binding's canonical JSON (RFC 8785), and [`verify`] checks
//!   it, and spends it, when the approval becomes a permit. The token never
//!   leaves the host.
//! - **Key ring.** `callgate.approval-key` is 1 to 8 lines of
//!   `<base64 32 bytes> [<expires RFC 3339>]`. The host parses that text
//!   and gives the gate each line's key and expiry in milliseconds
//!   ([`KeyRing::new`]), so no time library decides (ruling on #260). The
//!   first line signs; the others only verify, until they expire. A key's
//!   id is the first 16 hex characters of its SHA-256. Nothing here prints
//!   a key.
//! - **Request text.** [`render`] builds what a person sees from the call
//!   and its decision only, never from text the model wrote: every
//!   argument key and value is escaped and stays on its item's line, so no
//!   value can add, hide or forge a line.
//!
//! Like the rest of the gate, nothing here reads a clock: `now` is given.

use std::collections::HashSet;
use std::fmt::{self, Write as _};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use callgate_proto::text::raw_chars;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{ArgsHash, ArgsMac, args_hash, canonical_json};

/// Most keys a ring holds.
pub const MAX_KEYS: usize = 8;

/// Longest token [`verify`] reads; any longer one is malformed.
pub const MAX_TOKEN_CHARS: usize = 128;

/// Characters of an argument value a request shows, after escaping; the
/// rest is cut with a marker (ruling 6 on #215).
pub const MAX_VALUE_CHARS: usize = 200;

/// Most arguments an item line shows, in sorted key order; the rest are
/// counted (R7.4 on #241).
pub const MAX_SHOWN_ARGUMENTS: usize = 50;

/// Most sites one plan binds, the first in source order (APP-001; ruling 9
/// of the review of #288).
pub const MAX_BOUND_SITES: usize = 64;

/// Most bytes a plan site's arguments may render to, shown whole, for the
/// site to bind (ruling 9 of the review of #288).
pub const MAX_BOUND_ARGUMENT_BYTES: usize = 2_048;

/// Most of a plan's other sites its request lists, one line each, the
/// first in source order; the rest are counted (ruling 9 of the review of
/// #288).
pub const MAX_LISTED_SITES: usize = 256;

/// Characters of one listed site's line, after escaping; the rest is cut
/// with `…`.
pub const MAX_LISTED_LINE_CHARS: usize = 256;

/// Most bytes a plan site's offered constraints may render to on its offer
/// line, escaped by the plan's rule (`k=="v" and …`), for the site to offer
/// a grant (G2 of the review of `8d148ea7` on #289). An offer is shown whole
/// or not made, so this bounds what offers add to the largest plan: its
/// request stays under the callback's 1 MiB with every site offering.
///
/// Measured on 22 Dec: an offering site adds about 175 + 2.9 bytes per byte
/// of its constraints to the callback's body (the offer line, escaped again
/// as JSON, and the body's `offer`, for values of `"`). The largest plan
/// without offers is 727,110 bytes, so 320 offering sites allow about 286;
/// 192 leaves room for longer tool names and rule lists.
pub const MAX_OFFER_BYTES: usize = 192;

/// What one approval authorizes (invariant I3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    /// The approval request.
    pub approval_id: String,
    /// The request item it approves, from 1: a plan request has several.
    pub item: u32,
    /// The tool, as `server.tool`.
    pub tool: String,
    /// The call's arguments, by their hash or, when anything in them is
    /// redacted, their MAC (R7.2 on #241).
    pub args: BoundArgs,
    /// The run.
    pub run_id: String,
    /// The user the run acts for.
    pub user: String,
    /// When the approval expires, in milliseconds since 1970; it is valid
    /// strictly before.
    pub expires_at_ms: u64,
}

impl Binding {
    /// The binding's seven fields, as the canonical JSON a token and a seal
    /// are computed over: the arguments as `args_hash`, or as `args_mac`
    /// when they are redacted.
    fn fields(&self) -> Map<String, Value> {
        let mut fields = Map::new();
        fields.insert("approval_id".into(), json!(self.approval_id));
        fields.insert("item".into(), json!(self.item));
        fields.insert("tool".into(), json!(self.tool));
        let (name, value) = match self.args {
            BoundArgs::Hash(hash) => ("args_hash", hash.to_string()),
            BoundArgs::Mac(mac) => ("args_mac", mac.to_string()),
        };
        fields.insert(name.into(), json!(value));
        fields.insert("run_id".into(), json!(self.run_id));
        fields.insert("user".into(), json!(self.user));
        fields.insert("expires_at_ms".into(), json!(self.expires_at_ms));
        fields
    }

    /// The bytes a token is computed over: the canonical JSON (RFC 8785)
    /// of every field.
    fn signed_bytes(&self) -> String {
        canonical_json(&Value::Object(self.fields()))
    }
}

/// How an approval binds a call's arguments, as the call's journal record
/// does (R7.2 on #241).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BoundArgs {
    /// Nothing in them is redacted: the hash of their canonical JSON.
    Hash(ArgsHash),
    /// Something in them is redacted: their MAC under the journal MAC key,
    /// so a redacted value cannot be found again by hashing guesses.
    Mac(ArgsMac),
}

impl BoundArgs {
    /// Whether anything in the arguments is redacted.
    pub fn is_redacted(self) -> bool {
        matches!(self, Self::Mac(_))
    }
}

/// `sha256 <hex>` or `mac <hex>`.
impl fmt::Display for BoundArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hash(hash) => write!(f, "sha256 {hash}"),
            Self::Mac(mac) => write!(f, "mac {mac}"),
        }
    }
}

/// Bound arguments as [`Display`](fmt::Display) writes them, read back
/// from a store.
impl std::str::FromStr for BoundArgs {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        match text.split_once(' ') {
            Some(("sha256", hash)) => hash.parse().map(Self::Hash),
            Some(("mac", mac)) => mac.parse().map(Self::Mac),
            _ => Err("bound arguments are `sha256 <hex>` or `mac <hex>`".to_owned()),
        }
    }
}

/// One line of a key ring, as the host reads it from the secret: a key, and
/// when it stops verifying.
#[derive(Clone)]
pub struct KeyLine {
    /// The key.
    pub secret: [u8; 32],
    /// Valid strictly before this, in milliseconds since 1970.
    pub expires_at_ms: Option<u64>,
}

impl fmt::Debug for KeyLine {
    /// The expiry only, never the key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyLine")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

/// One key of a ring.
struct RingKey {
    id: String,
    secret: [u8; 32],
    /// Valid strictly before this, in milliseconds since 1970.
    expires_at_ms: Option<u64>,
}

/// `callgate.approval-key`, parsed: its first key signs, every key
/// verifies until it expires.
pub struct KeyRing {
    keys: Vec<RingKey>,
}

impl fmt::Debug for KeyRing {
    /// The key ids only, never a key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyRing")
            .field("key_ids", &self.key_ids())
            .finish()
    }
}

/// Why a key ring does not parse, or cannot be used. It names the line,
/// never the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRingError {
    /// The line, from 1; 0 when the error is about the whole value.
    pub line: usize,
    /// What is wrong with it.
    pub message: String,
}

impl fmt::Display for KeyRingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            f.write_str(&self.message)
        } else {
            write!(f, "line {}: {}", self.line, self.message)
        }
    }
}

impl std::error::Error for KeyRingError {}

impl KeyRing {
    /// The ring of `lines`, in the secret's order: the first signs, and the
    /// others only verify, until they expire. It holds 1 to [`MAX_KEYS`]
    /// keys, none repeated; an error names the line, from 1, never a key.
    pub fn new(lines: Vec<KeyLine>) -> Result<KeyRing, KeyRingError> {
        let whole = |message: String| KeyRingError { line: 0, message };
        if lines.is_empty() {
            return Err(whole(
                "the key ring is empty: it needs a base64 key".to_owned(),
            ));
        }
        if lines.len() > MAX_KEYS {
            return Err(whole(format!(
                "the key ring holds {} keys, and at most {MAX_KEYS} are allowed",
                lines.len()
            )));
        }
        let mut keys: Vec<RingKey> = Vec::with_capacity(lines.len());
        for (index, line) in lines.into_iter().enumerate() {
            let id = key_id(&line.secret);
            if let Some(first) = keys.iter().position(|key| key.id == id) {
                return Err(KeyRingError {
                    line: index + 1,
                    message: format!("the key repeats the key on line {}", first + 1),
                });
            }
            keys.push(RingKey {
                id,
                secret: line.secret,
                expires_at_ms: line.expires_at_ms,
            });
        }
        Ok(KeyRing { keys })
    }

    /// The keys' ids, in the ring's order: the first signs.
    pub fn key_ids(&self) -> Vec<String> {
        self.keys.iter().map(|key| key.id.clone()).collect()
    }

    /// The ring at startup, at `now_ms`: an error if the signing (first)
    /// key has expired, else the ids of the other keys that have, which
    /// verify nothing any more (ruling 3 on #215).
    pub fn check(&self, now_ms: u64) -> Result<Vec<String>, KeyRingError> {
        let expired = |key: &RingKey| key.expires_at_ms.is_some_and(|at| at <= now_ms);
        if self.keys.first().is_some_and(expired) {
            return Err(KeyRingError {
                line: 1,
                message: "the signing key (the first line) has expired: put a new key first"
                    .to_owned(),
            });
        }
        Ok(self
            .keys
            .iter()
            .skip(1)
            .filter(|key| expired(key))
            .map(|key| key.id.clone())
            .collect())
    }

    fn signing(&self) -> &RingKey {
        // `parse` never builds an empty ring.
        &self.keys[0]
    }

    fn find(&self, id: &str) -> Option<&RingKey> {
        self.keys.iter().find(|key| key.id == id)
    }
}

/// A key's id: the first 16 hex characters of its SHA-256.
fn key_id(secret: &[u8; 32]) -> String {
    Sha256::digest(secret)
        .iter()
        .take(8)
        .fold(String::with_capacity(16), |mut id, byte| {
            let _ = write!(id, "{byte:02x}");
            id
        })
}

fn mac(key: &RingKey, bytes: &str) -> Hmac<Sha256> {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(&key.secret).expect("HMAC takes any key length");
    mac.update(bytes.as_bytes());
    mac
}

/// `v1.<key id>.<base64url HMAC-SHA256>` over `bytes`, with `ring`'s first
/// key.
fn signed(ring: &KeyRing, bytes: &str) -> String {
    let key = ring.signing();
    let tag = mac(key, bytes).finalize().into_bytes();
    format!("v1.{}.{}", key.id, URL_SAFE_NO_PAD.encode(tag))
}

/// The token for `binding`, signed with `ring`'s first key:
/// `v1.<key id>.<base64url HMAC-SHA256>`.
pub fn sign(ring: &KeyRing, binding: &Binding) -> String {
    signed(ring, &binding.signed_bytes())
}

/// The bytes an item's seal is computed over (R7.1 on #241): the canonical
/// JSON of the binding's seven fields, `"purpose": "seal"`, and the SHA-256
/// of the request text and of the canonical JSON of the item's detail. A
/// token's bytes have no `purpose`, so a seal is never a token.
fn seal_bytes(binding: &Binding, text: &str, detail: &Value) -> String {
    let mut fields = binding.fields();
    fields.insert("purpose".into(), json!("seal"));
    fields.insert("text_sha256".into(), json!(sha256_hex(text)));
    fields.insert(
        "detail_sha256".into(),
        json!(sha256_hex(&canonical_json(detail))),
    );
    canonical_json(&Value::Object(fields))
}

fn sha256_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .fold(String::with_capacity(64), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

/// The seal of a request item, made when the request is (R7.1 on #241):
/// in the token's form, under `ring`'s first key, over `binding`, the
/// request `text` a person reads and the item's `detail`. Whoever can
/// write the store cannot change what an approver sees, or what the item
/// binds, without breaking it, and cannot use it as a token.
pub fn seal(ring: &KeyRing, binding: &Binding, text: &str, detail: &Value) -> String {
    signed(ring, &seal_bytes(binding, text, detail))
}

/// Whether `seal` seals `binding`, `text` and `detail` at `now_ms`: its
/// form, then its key, then its MAC. A request is checked before it is
/// shown and before it is answered. A seal that is not one this code
/// writes, or that covers anything else, is [`Invalid::Tampered`]; it does
/// not expire with the binding.
pub fn check_seal(
    ring: &KeyRing,
    seal: &str,
    binding: &Binding,
    text: &str,
    detail: &Value,
    now_ms: u64,
) -> Result<(), Invalid> {
    let (key, tag) = parse_signed(ring, seal, now_ms).map_err(|invalid| match invalid {
        Invalid::Malformed => Invalid::Tampered,
        other => other,
    })?;
    mac(key, &seal_bytes(binding, text, detail))
        .verify_slice(&tag)
        .map_err(|_| Invalid::Tampered)
}

/// Why a token authorizes nothing (ruling 3 on #215). The journal records
/// it as the reason of an `approval_invalid` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// Not a token this code writes.
    Malformed,
    /// Signed with a key the ring does not hold.
    UnknownKey,
    /// Signed with a key that has expired.
    ExpiredKey,
    /// Signed for another binding: another item, tool, arguments, run,
    /// user, approval or expiry.
    WrongBinding,
    /// The approval has expired.
    Expired,
    /// The approval was used already.
    AlreadyUsed,
    /// A request's seal does not cover what the store holds: its binding,
    /// its text or an item's detail was changed (R7.1 on #241).
    Tampered,
}

impl Invalid {
    /// The reason as the journal records it, such as `wrong_binding`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::UnknownKey => "unknown_key",
            Self::ExpiredKey => "expired_key",
            Self::WrongBinding => "wrong_binding",
            Self::Expired => "expired",
            Self::AlreadyUsed => "already_used",
            Self::Tampered => "tampered",
        }
    }
}

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where used approvals are kept: `serve` keeps them in the store, in the
/// transaction that turns the approval into a permit.
pub trait Spend {
    /// Marks item `item` of approval `approval_id` used; `false` when it
    /// was already. It is keyed by the item, not the token, so a binding is
    /// spent once whichever key of the ring signed its token (finding 9 on
    /// #241).
    fn spend(&mut self, approval_id: &str, item: u32) -> bool;
}

impl Spend for HashSet<(String, u32)> {
    fn spend(&mut self, approval_id: &str, item: u32) -> bool {
        self.insert((approval_id.to_owned(), item))
    }
}

/// A token for `bytes` with `purpose`, in the token's form under `ring`'s
/// signing key: what callgate hands a client to echo back, such as an MCP
/// `requestState` (APP-005). The purpose is part of what is signed, so it is
/// never a binding's token or a seal, and one purpose's token is not
/// another's.
pub fn sign_for(ring: &KeyRing, purpose: &str, bytes: &str) -> String {
    signed(ring, &purpose_bytes(purpose, bytes))
}

/// Whether `token` is [`sign_for`]'s token for `purpose` and `bytes` under a
/// key of `ring` that is unexpired at `now_ms`.
pub fn check_for(
    ring: &KeyRing,
    purpose: &str,
    token: &str,
    bytes: &str,
    now_ms: u64,
) -> Result<(), Invalid> {
    let (key, tag) = parse_signed(ring, token, now_ms)?;
    mac(key, &purpose_bytes(purpose, bytes))
        .verify_slice(&tag)
        .map_err(|_| Invalid::WrongBinding)
}

fn purpose_bytes(purpose: &str, bytes: &str) -> String {
    canonical_json(&json!({"purpose": purpose, "bytes": bytes}))
}

/// A token's or a seal's form, `v1.<key id>.<base64url tag>`, parsed
/// (TRU-003, #272). A token comes back from an approval channel (APP-005
/// on), so any text is parsed strictly and within a bound: at most
/// [`MAX_TOKEN_CHARS`], the version `v1`, a key id of 16 lower-case hex
/// digits and a tag of exactly 32 bytes in unpadded base64url. Anything
/// else is [`Invalid::Malformed`]. The form says nothing of the key or the
/// tag: [`check_for`] and [`verify`] check those. It holds the tag, so it
/// has no `==`, which would compare tags in variable time, and its `Debug`
/// shows the key id and not the tag (N1 of the design review of #370).
#[derive(Clone)]
pub struct TokenForm {
    /// The key id, 16 lower-case hex digits.
    pub key_id: String,
    /// The HMAC-SHA256 tag.
    pub tag: [u8; 32],
}

impl fmt::Debug for TokenForm {
    /// The key id, never the tag: with the key id, the tag is the whole
    /// token.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenForm")
            .field("key_id", &self.key_id)
            .field("tag", &format_args!("<{} bytes>", self.tag.len()))
            .finish()
    }
}

// Tokens come back from approval channels: fuzzed by `approval_token`.
impl callgate_proto::UntrustedParser for TokenForm {}

impl TokenForm {
    /// `token`'s form, or [`Invalid::Malformed`]. Nothing is allocated
    /// before the length is checked.
    pub fn parse(token: &str) -> Result<TokenForm, Invalid> {
        if token.len() > MAX_TOKEN_CHARS {
            return Err(Invalid::Malformed);
        }
        let mut parts = token.split('.');
        let (Some("v1"), Some(id), Some(tag), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Invalid::Malformed);
        };
        if id.len() != 16 || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(Invalid::Malformed);
        }
        let tag: [u8; 32] = URL_SAFE_NO_PAD
            .decode(tag)
            .ok()
            .and_then(|tag| tag.try_into().ok())
            .ok_or(Invalid::Malformed)?;
        Ok(TokenForm {
            key_id: id.to_owned(),
            tag,
        })
    }

    /// The token this form is read from: `v1.<key id>.<base64url tag>`.
    pub fn text(&self) -> String {
        format!("v1.{}.{}", self.key_id, URL_SAFE_NO_PAD.encode(self.tag))
    }
}

/// A token's or a seal's key and tag: its form ([`TokenForm::parse`]),
/// then its key, which must be in `ring` and unexpired at `now_ms`.
fn parse_signed<'r>(
    ring: &'r KeyRing,
    token: &str,
    now_ms: u64,
) -> Result<(&'r RingKey, [u8; 32]), Invalid> {
    let form = TokenForm::parse(token)?;
    let key = ring.find(&form.key_id).ok_or(Invalid::UnknownKey)?;
    if key.expires_at_ms.is_some_and(|at| at <= now_ms) {
        return Err(Invalid::ExpiredKey);
    }
    Ok((key, form.tag))
}

/// Whether `token` authorizes `binding` at `now_ms`: its form, its key, its
/// binding, the approval's expiry, then whether it was used. Only a token
/// that passes every check is spent, so a refused one leaves the approval
/// usable by the right call.
pub fn verify(
    ring: &KeyRing,
    token: &str,
    binding: &Binding,
    now_ms: u64,
    spend: &mut dyn Spend,
) -> Result<(), Invalid> {
    let (key, tag) = parse_signed(ring, token, now_ms)?;
    mac(key, &binding.signed_bytes())
        .verify_slice(&tag)
        .map_err(|_| Invalid::WrongBinding)?;
    if binding.expires_at_ms <= now_ms {
        return Err(Invalid::Expired);
    }
    if !spend.spend(&binding.approval_id, binding.item) {
        return Err(Invalid::AlreadyUsed);
    }
    Ok(())
}

/// The call an approval is held to, as the host made it.
#[derive(Debug, Clone, Copy)]
pub struct Called<'a> {
    /// The tool, as `server.tool`.
    pub tool: &'a str,
    /// The call's real arguments.
    pub arguments: &'a Value,
    /// Their MAC under the journal MAC key, which the host holds: what a
    /// binding of redacted arguments is held to (R7.2 on #241).
    pub args_mac: Option<ArgsMac>,
    /// The run.
    pub run_id: &'a str,
    /// The user the run acts for.
    pub user: &'a str,
}

/// Proof that a person's approval was verified and spent for one call
/// (APP-005; finding 11 of the architect's review of #273). Only
/// [`approve`] makes one, once the item's token verified for its binding,
/// the binding matched the call and the item was spent.
/// [`Gate::answer`](crate::Gate::answer) allows an ask with it only for that
/// call. No crate outside the gate can build or copy one, so none turns an
/// ask into a permit without a token.
#[derive(Debug, PartialEq, Eq)]
pub struct Approval {
    approval_id: String,
    tool: String,
    args_hash: ArgsHash,
    run_id: String,
}

impl Approval {
    /// The approval request it proves.
    pub fn approval_id(&self) -> &str {
        &self.approval_id
    }

    /// Whether it proves an approval of the call `tool`, with arguments
    /// hashing to `args_hash`, in run `run_id`.
    pub(crate) fn proves(&self, tool: &str, args_hash: &ArgsHash, run_id: &str) -> bool {
        self.tool == tool && &self.args_hash == args_hash && self.run_id == run_id
    }
}

/// Whether `token` authorizes `binding` for `call` at `now_ms`, spending
/// nothing: [`verify`]'s checks of its form, its key, its binding and the
/// approval's expiry, then the binding against the call. The tool, the run
/// and the user must be the call's. The arguments must be the call's by
/// hash, or by the host's MAC when the binding is a MAC.
pub fn check(
    ring: &KeyRing,
    token: &str,
    binding: &Binding,
    call: Called<'_>,
    now_ms: u64,
) -> Result<(), Invalid> {
    let (key, tag) = parse_signed(ring, token, now_ms)?;
    mac(key, &binding.signed_bytes())
        .verify_slice(&tag)
        .map_err(|_| Invalid::WrongBinding)?;
    if binding.expires_at_ms <= now_ms {
        return Err(Invalid::Expired);
    }
    let same_args = match binding.args {
        BoundArgs::Hash(hash) => hash == args_hash(call.arguments),
        BoundArgs::Mac(mac) => call.args_mac == Some(mac),
    };
    let same = binding.tool == call.tool
        && same_args
        && binding.run_id == call.run_id
        && binding.user == call.user;
    if same {
        Ok(())
    } else {
        Err(Invalid::WrongBinding)
    }
}

/// The proof that `token` approves `call`: [`check`], then the item spent
/// through `spend`. A token that does not pass spends nothing.
pub fn approve(
    ring: &KeyRing,
    token: &str,
    binding: &Binding,
    call: Called<'_>,
    now_ms: u64,
    spend: &mut dyn Spend,
) -> Result<Approval, Invalid> {
    check(ring, token, binding, call, now_ms)?;
    if !spend.spend(&binding.approval_id, binding.item) {
        return Err(Invalid::AlreadyUsed);
    }
    Ok(Approval {
        approval_id: binding.approval_id.clone(),
        tool: call.tool.to_owned(),
        args_hash: args_hash(call.arguments),
        run_id: call.run_id.to_owned(),
    })
}

// --- the request text ---------------------------------------------------------------

/// An approval request, as callgate builds it from the real calls and their
/// decisions (APP-003).
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    /// The request's id, which `callgate approvals approve` and `show` take.
    pub approval_id: String,
    /// The run asking.
    pub run_id: String,
    /// The user the run acts for.
    pub user: String,
    /// When the request expires, in milliseconds since 1970.
    pub expires_at_ms: u64,
    /// One per call, or per site of a plan, numbered from 1 in this order.
    pub items: Vec<Item>,
}

/// What a plan request (APP-001) shows beside its items: each item's site,
/// in the items' order, and the whole script's counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanView {
    pub summary: PlanSummary,
    /// One per item.
    pub sites: Vec<PlanSite>,
}

/// What a plan request (APP-001) says of the whole script, beside its
/// items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanSummary {
    /// Every site the extractor found.
    pub sites_total: usize,
    /// The sites shown as items: at most [`MAX_BOUND_SITES`] bound and
    /// [`MAX_LISTED_SITES`] listed (ruling 9 of the review of #288).
    pub sites_shown: usize,
    /// Tool references it could not follow (ruling 3 of the testability
    /// review of #213).
    pub unresolved: usize,
}

/// Where a plan item's site is in its script, and what the preview decided
/// for it (APP-001).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanSite {
    /// 1-based line and column.
    pub line: usize,
    pub column: usize,
    /// `once`, `conditional` or `in loop`.
    pub context: String,
    /// `allow`, `ask` or `deny`.
    pub verdict: String,
    /// Whether a rule the preview could not decide could change it.
    pub depends: bool,
    /// Whether approving the plan approves this call, bound to its
    /// arguments: a literal `ask` site outside a loop, whose arguments are
    /// shown whole in at most [`MAX_BOUND_ARGUMENT_BYTES`], among the first
    /// [`MAX_BOUND_SITES`] such. Any other site is decided when it runs, and
    /// listed on one line.
    pub bound: bool,
    /// Its arguments known only when it runs, each shown as
    /// `dynamic("<expression text>")`, the expression quoted and escaped as
    /// a string is: every literal string is quoted too, so none reads as
    /// one (finding 10 of the review of #288), and no expression reads as
    /// more arguments (R4 of the re-check).
    pub dynamic: Vec<String>,
    /// Its positional arguments, in order (APP-001, #403). They are known
    /// under no name, so a site with one is never bound, and none is
    /// offered; the text shows each as `#<n>=`, unquoted, which no name
    /// shows as.
    pub positional: Vec<Unnamed>,
    /// Its `**mapping` arguments, in order, shown as `**=`, unquoted, as
    /// [`positional`](Self::positional) says.
    pub mapping: Vec<Unnamed>,
}

/// A plan site's argument that has no name: a position or a `**mapping`
/// (APP-001, #403), as the request shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unnamed {
    /// Its value as the request shows it, redacted by the host: a literal
    /// as its value, a dynamic one as `"dynamic(<expression text>)"`.
    pub value: Value,
    /// Whether it is known only when the site runs, so `value` is its
    /// expression's text, never a literal string of that form.
    pub dynamic: bool,
}

/// One call a request asks about.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    /// The tool, as `server.tool`.
    pub tool: String,
    /// The call's arguments, redacted (CRD-003) by the host.
    pub arguments: Value,
    /// What the approval binds them by: their hash, or their MAC when
    /// anything in them is redacted (R7.2 on #241).
    pub args: BoundArgs,
    /// The call's labels.
    pub labels: Vec<String>,
    /// The deciding rule.
    pub rule: Option<String>,
    /// The deciding rule's reason.
    pub reason: Option<String>,
    /// For each label of the taint, the call that first added it (ruling 5
    /// on #215).
    pub why: Vec<Taint>,
}

/// A label of the run's or the conversation's taint, and the call whose
/// result first added it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taint {
    /// The label, such as `untrusted`.
    pub label: String,
    /// What added it: a call, or a conversation (#332).
    pub source: Source,
    /// The run whose call added it, when that is another run of the
    /// conversation; `None` for the run asking (finding 13 on #241). For a
    /// label a kept output carried, the run that printed it.
    pub run_id: Option<String>,
}

/// A grant a request offers for one of its items (APP-004; gate.md,
/// "Binding"): the equalities callgate offers, from the call's literal
/// arguments that redaction left alone, and the ids of the rules whose ask
/// it would answer. The approver keeps any subset of the equalities.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Offer {
    /// The equalities offered, on top-level arguments.
    pub constraints: Map<String, Value>,
    /// The rules whose ask a grant would answer.
    pub rules: Vec<String>,
    /// The scopes it may take, of `run` and `conversation`: only those
    /// that can cover a later call (F1 and F7 of the review of #289).
    pub scopes: Vec<String>,
}

/// The equalities a request item with `arguments` offers a grant on
/// (APP-004), or `None` when it offers no grant at all. `redacted` holds
/// the top-level keys the host's redaction touched. `arguments` are named
/// ones only, a call's or a plan site's keywords: a site's position or
/// `**mapping` is never among them, so it is never offered, and a property
/// of any name is offered like any other (item 7 of the review of
/// `2d47678b` on #289; APP-001, #403).
///
/// - Only arguments the request shows are offered (F5 of the review of
///   #289): the first [`MAX_SHOWN_ARGUMENTS`] in sorted key order, as the
///   text shows them, and of those only a string, number or boolean that
///   redaction left alone. So no grant has more than
///   [`MAX_SHOWN_ARGUMENTS`] constraints. A value the text cuts is offered
///   as it is shown, and the grant keeps the call's whole value (finding 6
///   of the review of #273).
/// - When two of the shown keys read the same, in the text (escaped, and
///   cut) or in the request's body, the item offers no grant (F6): what a
///   person reads and what is granted are one list. A key's own backslash
///   is escaped and a cut key names 32 hex digits of its digest
///   ([`shown_name`], [`key_text`]; #403, #509), so no two keys read the
///   same while that rule holds, and the check fails closed if it changes.
pub fn offer_constraints(
    arguments: &Value,
    redacted: &HashSet<&str>,
) -> Option<Map<String, Value>> {
    offer_constraints_after(arguments, redacted, 0)
}

/// [`offer_constraints`] of a plan site whose line shows `positions`
/// positional arguments ahead of its keywords, out of the same
/// [`MAX_SHOWN_ARGUMENTS`] (item 2 of the architect's source read of #509):
/// only keywords the line shows are offered, and when the positions leave
/// no room for any keyword the site has, the item offers no grant.
pub fn offer_constraints_after(
    arguments: &Value,
    redacted: &HashSet<&str>,
    positions: usize,
) -> Option<Map<String, Value>> {
    let Value::Object(map) = arguments else {
        return Some(Map::new());
    };
    let budget = MAX_SHOWN_ARGUMENTS.saturating_sub(positions);
    if budget == 0 && !map.is_empty() {
        return None;
    }
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort_unstable();
    keys.truncate(budget);
    // F6: two keys that read as one text offer no grant. A key's shown
    // name is one-to-one ([`shown_name`], [`key_text`]), so this cannot
    // fire while that holds; it stays so that the offer fails closed if the
    // rule ever changes (A of the architect's delta read of #509).
    let mut texts = HashSet::new();
    let mut bodies = HashSet::new();
    for key in &keys {
        if !texts.insert(key_text(key)) || !bodies.insert(shown_name(key)) {
            return None;
        }
    }
    Some(
        keys.into_iter()
            .filter(|key| !redacted.contains(key.as_str()))
            // A key shown other than it is (escaped or cut) is not offered:
            // the approver could only answer with its shown form, which
            // names no argument (R8 of the re-check of #289). The offer's
            // line escapes by the plan's rule (G1 of the review of
            // `8d148ea7`), so a key it escapes is not offered either.
            .filter(|key| shown_name(key) == **key && plan_line_text(key) == **key)
            .filter_map(|key| {
                let value = &map[key.as_str()];
                // A value the offer line would cut is not offered: nobody
                // consents to a constraint they did not see whole (item 8).
                (matches!(value, Value::String(_) | Value::Number(_) | Value::Bool(_))
                    && shown_whole(value))
                .then(|| (key.clone(), value.clone()))
            })
            .collect(),
    )
}

/// Whether a plan site's offered `constraints` are shown whole on its offer
/// line (G2 and G3 of the review of `8d148ea7` on #289): each key and value
/// uncut by the plan's rule, and all of them in at most
/// [`MAX_OFFER_BYTES`]. A plan site whose offer is not shown whole offers no
/// grant: nobody consents to a constraint they did not see.
pub fn offer_shown_whole(constraints: &Map<String, Value>) -> bool {
    let whole = |text: &str| {
        plan_escape_units(text)
            .iter()
            .map(|unit| unit.chars().count())
            .sum::<usize>()
            <= MAX_VALUE_CHARS
    };
    let mut shown = 0usize;
    for (index, (key, value)) in constraints.iter().enumerate() {
        let text = match value {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        if !whole(key) || !whole(&text) {
            return false;
        }
        let part = format!(
            "{}=={}",
            plan_cut(key, !is_word(key)),
            offer_value_text(value)
        );
        shown += part.len() + if index == 0 { 0 } else { " and ".len() };
    }
    shown <= MAX_OFFER_BYTES
}

/// Whether `value` is shown whole on an offer line: its text, escaped by
/// the plan's rule, within [`MAX_VALUE_CHARS`].
fn shown_whole(value: &Value) -> bool {
    let text = match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    plan_escape_units(&text)
        .iter()
        .map(|unit| unit.chars().count())
        .sum::<usize>()
        <= MAX_VALUE_CHARS
}

/// The keys of `arguments` an offer leaves free because its line would cut
/// their values (item 8 of the review of `2d47678b` on #289): each a
/// string the offer could have taken, shown cut, so not offered.
fn left_free(arguments: &Value, offer: &Offer) -> Vec<String> {
    let Value::Object(map) = arguments else {
        return Vec::new();
    };
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort_unstable();
    keys.truncate(MAX_SHOWN_ARGUMENTS);
    keys.into_iter()
        .filter(|key| !offer.constraints.contains_key(key.as_str()))
        .filter(|key| {
            matches!(map[key.as_str()], Value::String(_)) && !shown_whole(&map[key.as_str()])
        })
        .map(|key| plan_cut(key, !is_word(key)))
        .collect()
}

/// Whether an offer on `arguments` would leave a literal free only because
/// the offer line cannot show it whole: a string among the first
/// [`MAX_SHOWN_ARGUMENTS`] keys, not in `redacted` (which holds a plan's
/// dynamic keys), whose value would be cut. A plan's
/// site with one makes no offer at all (the architect's answer 1 on #289,
/// 15:30): its offer is taken whole, by number. A single request leaves it
/// free instead, and says so.
pub fn offer_leaves_cut(arguments: &Value, redacted: &HashSet<&str>) -> bool {
    offer_leaves_cut_after(arguments, redacted, 0)
}

/// [`offer_leaves_cut`] of a plan site whose line shows `positions`
/// positional arguments ahead of its keywords, out of the same budget
/// ([`offer_constraints_after`]).
pub fn offer_leaves_cut_after(
    arguments: &Value,
    redacted: &HashSet<&str>,
    positions: usize,
) -> bool {
    let Value::Object(map) = arguments else {
        return false;
    };
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort_unstable();
    keys.truncate(MAX_SHOWN_ARGUMENTS.saturating_sub(positions));
    keys.into_iter().any(|key| {
        !redacted.contains(key.as_str())
            && matches!(map[key.as_str()], Value::String(_))
            && !shown_whole(&map[key.as_str()])
    })
}

/// A key as a request's text shows it: [`cut`], quoted unless it is a
/// word, and a cut key's note names the first 32 hex digits of its SHA-256
/// ([`key_digest`]), so two keys cut alike stay apart in the text too.
fn key_text(key: &str) -> String {
    cut_units_tagged(&escape_units(key), !is_word(key), Some(&key_digest(key)))
}

/// Where a label of a run's taint came from (the architect's ruling on
/// #332): a call that returned it, or the conversation of a run that printed
/// a kept output, which had read it before that run began, so no call of
/// that run did. Never a made-up tool name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// A call to this tool, as `server.tool`.
    Call(String),
    /// The printing run's conversation: its floor (GAT-005).
    Conversation,
}

impl Taint {
    /// `label`, added by a call to `tool`, of run `run_id` (`None`: the run
    /// asking).
    pub fn call(label: impl Into<String>, tool: impl Into<String>, run_id: Option<String>) -> Self {
        Self {
            label: label.into(),
            source: Source::Call(tool.into()),
            run_id,
        }
    }

    /// `label`, from the conversation of run `run_id`, which printed a kept
    /// output (#332).
    pub fn conversation(label: impl Into<String>, run_id: Option<String>) -> Self {
        Self {
            label: label.into(),
            source: Source::Conversation,
            run_id,
        }
    }

    /// The tool whose call added it, if a call did.
    pub fn tool(&self) -> Option<&str> {
        match &self.source {
            Source::Call(tool) => Some(tool),
            Source::Conversation => None,
        }
    }

    /// As records and request details keep it: `{"label", "tool",
    /// "run_id"}` for a call's label, and `{"label", "from":
    /// "conversation", "run_id"}` for a conversation's, which has no `tool`.
    pub fn json(&self) -> Value {
        match &self.source {
            Source::Call(tool) => {
                json!({"label": self.label, "tool": tool, "run_id": self.run_id})
            }
            Source::Conversation => {
                json!({"label": self.label, "from": "conversation", "run_id": self.run_id})
            }
        }
    }

    /// One read back from [`Taint::json`]'s form: a record without `from`
    /// (kept before #332) is a call's. `None` without a `label`, or for a
    /// call's label without its `tool`.
    pub fn from_json(value: &Value) -> Option<Self> {
        let label = value["label"].as_str()?.to_owned();
        let run_id = value["run_id"].as_str().map(str::to_owned);
        Some(if value["from"] == "conversation" {
            Self::conversation(label, run_id)
        } else {
            Self::call(label, value["tool"].as_str()?, run_id)
        })
    }
}

/// The request as a person sees it, in gate.md's layout, at `now_ms`:
///
/// ```text
/// Approval needed · run r_8f2c · user shihab · expires in 10 min
///   1  github.create_pull_request  owner=acme repo=public-docs title="Sync notes"
///      labels: write, public · rule: no-public-after-untrusted
///      reason: This run read untrusted content and is about to publish something.
///      why: this run read untrusted content (github.get_issue) and private content (github.get_file)
///      arguments: sha256 4f1c…
///   [approve] [deny]
/// ```
///
/// The last line of an item is `arguments: mac <hex> (redacted)` instead
/// when anything in its arguments is redacted (R7.2 on #241).
///
/// Every part is built from the request, and every text in it is escaped,
/// so each item has exactly these lines whatever its arguments hold.
pub fn render(request: &Request, now_ms: u64) -> String {
    render_with(request, None, &[], now_ms)
}

/// [`render`], with the grant each item offers (APP-004): `offers` holds
/// one entry per item, in order, `None` for an item that offers none. Each
/// offer is one more choice on the last line, as gate.md shows it:
/// `[grant: allow <tool> where <key>==<value> … for this run or
/// conversation, answering <rules>]`, naming only the scopes it offers,
/// `with any arguments` when it offers no equality, and numbered (`grant
/// 2:`) when the request has several items. An offer with no scope is not
/// shown. Every text in it is escaped as the rest is.
pub fn render_with_offers(request: &Request, offers: &[Option<Offer>], now_ms: u64) -> String {
    render_with(request, None, offers, now_ms)
}

/// A plan request's text (APP-001): [`render`]'s layout, with each item's
/// site, the sites the request does not show, and the references the
/// extractor could not follow. It names only the sites, never the script.
pub fn render_plan(request: &Request, plan: &PlanView, now_ms: u64) -> String {
    render_with(request, Some(plan), &[], now_ms)
}

/// [`render_plan`], with the grant each site offers (APP-004; `offers` as
/// [`render_with_offers`] takes them): on the line after the site's own,
/// as a choice of its own (ruling 2 of 22 Dec on #289).
pub fn render_plan_with_offers(
    request: &Request,
    plan: &PlanView,
    offers: &[Option<Offer>],
    now_ms: u64,
) -> String {
    render_with(request, Some(plan), offers, now_ms)
}

/// Item `index`'s offer, if it has one, as a line of a plan's request. A
/// listed site's line shows no labels, so its offer names those its grant
/// carries (G6 of the review of `8d148ea7` on #289); a bound site's labels
/// are on its own lines.
fn site_offer(
    out: &mut String,
    request: &Request,
    index: usize,
    offers: &[Option<Offer>],
    listed: bool,
) {
    if let Some(line) = offers
        .get(index)
        .and_then(Option::as_ref)
        .and_then(|offer| plan_offer_line(request, index, offer, listed))
    {
        out.push_str(&line);
    }
}

/// The line a plan's request gives item `index`'s `offer`, newline
/// included, exactly as its text writes it ([`render_plan_with_offers`]):
/// what an offer adds to the text, so a request can price its offers
/// without writing the text again (item 3 of the review of `2d47678b` on
/// #289). `None` for an offer with no scope.
pub fn plan_offer_line(
    request: &Request,
    index: usize,
    offer: &Offer,
    listed: bool,
) -> Option<String> {
    let item = request.items.get(index)?;
    let choice = offer_choice(request, index, item, offer)?;
    let labels = if listed && !item.labels.is_empty() {
        format!(" with labels {}", plan_line_text(&item.labels.join(", ")))
    } else {
        String::new()
    };
    // Inside the choice's brackets, after `answering <rules>`.
    let choice = match choice.strip_suffix(']') {
        Some(open) => format!("{open}{labels}]"),
        None => choice,
    };
    Some(format!("     {choice}\n"))
}

/// Item `index`'s grant `offer` as a choice:
/// `[grant: allow <tool> where <key>==<value> … for this run or
/// conversation, answering <rules>]`, numbered when the request has several
/// items. `None` for an offer with no scope.
///
/// An offer is a standing permission, so its whole line, a plan site's or a
/// single request's, is escaped by the plan's rule ([`plan_escape_units`];
/// G1 of the review of `8d148ea7` on #289): no character outside printable
/// ASCII shows raw, and where a key or a value ends is never its text's
/// choice.
fn offer_choice(request: &Request, index: usize, item: &Item, offer: &Offer) -> Option<String> {
    let scopes = match (
        offer.scopes.iter().any(|scope| scope == "run"),
        offer.scopes.iter().any(|scope| scope == "conversation"),
    ) {
        (true, true) => "this run or conversation",
        (true, false) => "this run",
        (false, true) => "this conversation",
        (false, false) => return None,
    };
    let mut keys: Vec<&String> = offer.constraints.keys().collect();
    keys.sort_unstable();
    let free = left_free(&item.arguments, offer);
    let free = if free.is_empty() {
        String::new()
    } else {
        format!(" (left free: {})", free.join(", "))
    };
    let constraints = if keys.is_empty() {
        format!("with any arguments{free}")
    } else {
        let parts: Vec<String> = keys
            .iter()
            .map(|key| offer_constraint_text(key, &offer.constraints[key.as_str()]))
            .collect();
        format!("where {}{free}", parts.join(" and "))
    };
    let rules = if offer.rules.is_empty() {
        "-".to_owned()
    } else {
        plan_line_text(&offer.rules.join(", "))
    };
    let label = if request.items.len() > 1 {
        format!("grant {}", index + 1)
    } else {
        "grant".to_owned()
    };
    Some(format!(
        "[{label}: allow {} {constraints} for {scopes}, answering {rules}]",
        plan_line_text(&item.tool)
    ))
}

/// One constraint of a grant as its offer line writes it, `key==value`, by
/// the plan's rule (G1 of the review of `2d47678b` on #289): the one
/// function every place that shows a standing permission uses, the offer
/// line, the MCP form's `keep.` titles, and `grants list` and `runs show`.
pub fn offer_constraint_text(key: &str, value: &Value) -> String {
    format!(
        "{}=={}",
        plan_cut(key, !is_word(key)),
        offer_value_text(value)
    )
}

/// One value of an offer: as [`value_text`] shows a value, bare only when
/// it is a plain word that reads as no literal, but escaped by
/// [`plan_escape_units`] (G1 of the review of `8d148ea7` on #289).
fn offer_value_text(value: &Value) -> String {
    match value {
        Value::String(text) => plan_cut(text, !is_word(text) || is_literal(text)),
        Value::Object(_) | Value::Array(_) => plan_cut(&value.to_string(), true),
        literal => plan_cut(&literal.to_string(), false),
    }
}

/// `text` escaped for an offer's line, by the plan's rule.
fn plan_line_text(text: &str) -> String {
    plan_escape_units(text).concat()
}

fn render_with(
    request: &Request,
    plan: Option<&PlanView>,
    offers: &[Option<Offer>],
    now_ms: u64,
) -> String {
    let mut out = String::new();
    let what = match plan {
        Some(plan) => format!(
            "Plan approval needed · {} before the script runs",
            plural(
                plan.summary.sites_total,
                "tool call site",
                "tool call sites"
            )
        ),
        None => "Approval needed".to_owned(),
    };
    let _ = writeln!(
        out,
        "{what} · run {} · user {} · {}",
        line_text(&request.run_id),
        line_text(&request.user),
        expires_in(request.expires_at_ms, now_ms)
    );
    for (index, item) in request.items.iter().enumerate() {
        let site = plan.and_then(|plan| plan.sites.get(index));
        let arguments = match site {
            Some(site) => plan_arguments_text(
                &item.arguments,
                &site.dynamic,
                &site.positional,
                &site.mapping,
            ),
            None => arguments_text(&item.arguments),
        };
        // A plan's site it does not bind: one line, decided when it runs
        // (ruling 9 of the review of #288).
        if let Some(site) = site
            && !site.bound
        {
            let depends = if site.depends {
                " · depends on runtime value"
            } else {
                ""
            };
            let listed = format!(
                "  {}  line {} · {} · {}{depends} · decided when it runs · {}  {}",
                index + 1,
                site.line,
                line_text(&site.context),
                line_text(&site.verdict),
                line_text(&item.tool),
                arguments
            );
            let _ = writeln!(out, "{}", cut_line(&listed, MAX_LISTED_LINE_CHARS));
            site_offer(&mut out, request, index, offers, true);
            continue;
        }
        let _ = writeln!(
            out,
            "  {}  {}  {}",
            index + 1,
            line_text(&item.tool),
            arguments
        );
        let labels = if item.labels.is_empty() {
            "-".to_owned()
        } else {
            line_text(&item.labels.join(", "))
        };
        let rule = item
            .rule
            .as_deref()
            .map_or_else(|| "-".to_owned(), line_text);
        let _ = writeln!(out, "     labels: {labels} · rule: {rule}");
        let reason = item
            .reason
            .as_deref()
            .map_or_else(|| "-".to_owned(), line_text);
        let _ = writeln!(out, "     reason: {reason}");
        let why = match plan {
            Some(_) => plan_why_text(&item.why, &request.run_id),
            None => why_text(&item.why, &request.run_id),
        };
        let _ = writeln!(out, "     why: {why}");
        if let Some(site) = site {
            let depends = if site.depends {
                " · depends on runtime value"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "     line {} · {} · {}{depends}",
                site.line,
                line_text(&site.context),
                line_text(&site.verdict)
            );
        }
        match item.args {
            BoundArgs::Hash(_) => {
                let _ = writeln!(out, "     arguments: {}", item.args);
            }
            BoundArgs::Mac(_) => {
                let _ = writeln!(out, "     arguments: {} (redacted)", item.args);
            }
        }
        if site.is_some() {
            site_offer(&mut out, request, index, offers, false);
        }
    }
    if let Some(plan) = plan.map(|plan| &plan.summary) {
        let hidden = plan.sites_total.saturating_sub(plan.sites_shown);
        if hidden > 0 {
            let _ = writeln!(
                out,
                "  {hidden} more {} not shown; each is decided when it runs",
                if hidden == 1 { "site" } else { "sites" }
            );
        }
        if plan.unresolved > 0 {
            let _ = writeln!(
                out,
                "  {} to tools could not be followed; each call through {} is decided when it runs",
                plural(plan.unresolved, "reference", "references"),
                if plan.unresolved == 1 { "it" } else { "them" }
            );
        }
    }
    out.push_str("  [approve] [deny]");
    // A plan's offers follow their sites instead (ruling 2 of 22 Dec on
    // #289).
    if plan.is_none() {
        for (index, (item, offer)) in request.items.iter().zip(offers).enumerate() {
            if let Some(choice) = offer
                .as_ref()
                .and_then(|offer| offer_choice(request, index, item, offer))
            {
                let _ = write!(out, " {choice}");
            }
        }
    }
    out.push('\n');
    out
}

/// `1 site`, `2 sites`.
fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// `expires in 10 min`, rounded up: minutes under two hours, then hours
/// under two days, then days.
fn expires_in(expires_at_ms: u64, now_ms: u64) -> String {
    let left = expires_at_ms.saturating_sub(now_ms);
    if left == 0 {
        return "expired".to_owned();
    }
    let minutes = left.div_ceil(60_000);
    if minutes < 120 {
        return format!("expires in {minutes} min");
    }
    let hours = minutes.div_ceil(60);
    if hours < 48 {
        return format!("expires in {hours} h");
    }
    format!("expires in {} d", hours.div_ceil(24))
}

/// "this run read untrusted content (github.get_issue) and private content
/// (github.get_file)"; a label another run of the conversation added is
/// "run r_7 in this conversation read private content (github.get_file)"
/// (finding 13 on #241). This run's labels come first, then each other
/// run's in the order they appear, joined by "; ". The channels that show a
/// request's items say it the same way (APP-005).
pub fn why_text(why: &[Taint], run_id: &str) -> String {
    phrased(why, run_id, false)
}

/// A plan item's `why` (APP-001): the script has not run yet, so each label
/// of its own is one the preview counts it may read, as `the script may
/// read untrusted content (github.get_issue)`. A label another run of the
/// conversation added reads as [`why_text`] says it.
pub fn plan_why_text(why: &[Taint], run_id: &str) -> String {
    phrased(why, run_id, true)
}

fn phrased(why: &[Taint], run_id: &str, plan: bool) -> String {
    let mut runs: Vec<(Option<&str>, Vec<String>)> = Vec::new();
    // A label a kept output carried from its printing run's conversation
    // (#332): no tool ran for it in that run, so none is named.
    let mut floors: Vec<(&str, Vec<String>)> = Vec::new();
    for taint in why {
        let content = format!("{} content", line_text(&taint.label));
        match (&taint.source, taint.run_id.as_deref()) {
            (Source::Conversation, Some(printing)) => {
                match floors.iter_mut().find(|(seen, _)| *seen == printing) {
                    Some((_, parts)) => parts.push(content),
                    None => floors.push((printing, vec![content])),
                }
                continue;
            }
            (Source::Conversation, None) => {
                // Not a label any run should hold unread; said plainly.
                let part = format!("{content} (its conversation)");
                match runs.iter_mut().find(|(seen, _)| seen.is_none()) {
                    Some((_, parts)) => parts.push(part),
                    None => runs.push((None, vec![part])),
                }
                continue;
            }
            (Source::Call(tool), _) => {
                let run = taint.run_id.as_deref().filter(|run| *run != run_id);
                let part = format!("{content} ({})", line_text(tool));
                match runs.iter_mut().find(|(seen, _)| *seen == run) {
                    Some((_, parts)) => parts.push(part),
                    None => runs.push((run, vec![part])),
                }
            }
        }
    }
    if runs.is_empty() && floors.is_empty() {
        return if plan {
            "nothing the script may read adds a label".to_owned()
        } else {
            "the policy asks for this call".to_owned()
        };
    }
    let listed = |parts: &[String]| match parts {
        [rest @ .., last] if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        _ => parts.concat(),
    };
    runs.sort_by_key(|(run, _)| run.is_some());
    runs.iter()
        .map(|(run, parts)| {
            let who = match run {
                None if plan => "the script may".to_owned(),
                None => "this run".to_owned(),
                Some(run) => format!("run {} in this conversation", line_text(run)),
            };
            format!("{who} read {}", listed(parts))
        })
        .chain(floors.iter().map(|(printing, parts)| {
            format!(
                "this run read output of run `{}`, whose conversation had read {}",
                line_text(printing),
                listed(parts)
            )
        }))
        .collect::<Vec<_>>()
        .join("; ")
}

/// The arguments on one line (R7.4 on #241): `key=value` for at most
/// [`MAX_SHOWN_ARGUMENTS`] of them, in sorted key order, then how many more
/// there are. Each key and value is escaped and cut at
/// [`MAX_VALUE_CHARS`], and quoted unless it is a plain word.
fn arguments_text(arguments: &Value) -> String {
    let Value::Object(map) = arguments else {
        return value_text(arguments);
    };
    if map.is_empty() {
        return "(no arguments)".to_owned();
    }
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort_unstable();
    let mut parts: Vec<String> = keys
        .iter()
        .take(MAX_SHOWN_ARGUMENTS)
        .map(|key| format!("{}={}", key_text(key), value_text(&map[key.as_str()])))
        .collect();
    match keys.len().saturating_sub(MAX_SHOWN_ARGUMENTS) {
        0 => {}
        1 => parts.push("… 1 more argument not shown".to_owned()),
        more => parts.push(format!("… {more} more arguments not shown")),
    }
    parts.join(" ")
}

/// A plan site's arguments on one line: its `positional` ones, its named
/// `arguments` and its `mapping` ones, as [`arguments_text`] shows a
/// call's, except that each literal string is quoted, and each named one in
/// `dynamic`, or unnamed one that is dynamic, shows as
/// `dynamic("<expression text>")`: no literal reads as a value known only
/// when the site runs (finding 10 of the review of #288), and no expression
/// reads as more arguments (R4 of the re-check).
fn plan_arguments_text(
    arguments: &Value,
    dynamic: &[String],
    positional: &[Unnamed],
    mapping: &[Unnamed],
) -> String {
    let Value::Object(map) = arguments else {
        return plan_value_text(arguments, false);
    };
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort_unstable();
    // Its positions first, as written, then its keywords by name, then its
    // mappings. A position shows as `#<n>=` and a mapping as `**=`,
    // unquoted, and a name that is no word is quoted, so no name shows as
    // either (APP-001, #403).
    let positions = positional.iter().enumerate().map(|(index, unnamed)| {
        format!(
            "#{}={}",
            index + 1,
            plan_value_text(&unnamed.value, unnamed.dynamic)
        )
    });
    let keywords = keys.iter().map(|key| {
        format!(
            "{}={}",
            plan_cut(key, !is_word(key)),
            plan_value_text(&map[key.as_str()], dynamic.contains(key))
        )
    });
    let mappings = mapping
        .iter()
        .map(|unnamed| format!("**={}", plan_value_text(&unnamed.value, unnamed.dynamic)));
    let total = positional.len() + keys.len() + mapping.len();
    if total == 0 {
        return "(no arguments)".to_owned();
    }
    let mut parts: Vec<String> = positions
        .chain(keywords)
        .chain(mappings)
        .take(MAX_SHOWN_ARGUMENTS)
        .collect();
    match total.saturating_sub(MAX_SHOWN_ARGUMENTS) {
        0 => {}
        1 => parts.push("… 1 more argument not shown".to_owned()),
        more => parts.push(format!("… {more} more arguments not shown")),
    }
    parts.join(" ")
}

/// One argument of a plan site: a string quoted; when `dynamic` and in the
/// `dynamic(<expression text>)` form, `dynamic(…)` around the expression
/// quoted, with the escaping every string has, so where the expression ends
/// is never its text's choice (R4 of the re-check of #288); an object or
/// array as its compact JSON, quoted; a number, `true`, `false` or `null`
/// as [`value_text`] shows it. Each is escaped by [`plan_escape_units`].
fn plan_value_text(value: &Value, dynamic: bool) -> String {
    match value {
        Value::String(text) if dynamic => match text
            .strip_prefix("dynamic(")
            .and_then(|rest| rest.strip_suffix(')'))
        {
            Some(expression) => format!("dynamic({})", plan_cut(expression, true)),
            None => plan_cut(text, true),
        },
        Value::String(text) => plan_cut(text, true),
        Value::Object(_) | Value::Array(_) => plan_cut(&value.to_string(), true),
        literal => value_text(literal),
    }
}

/// Whether a plan site with these arguments, all literal, may bind (ruling
/// 9 of the review of #288): every key and value is shown whole, uncut,
/// with at most [`MAX_SHOWN_ARGUMENTS`] of them, and the arguments render
/// to at most [`MAX_BOUND_ARGUMENT_BYTES`]. What is not shown whole is
/// never bound.
pub fn plan_binds_whole(arguments: &Value) -> bool {
    let whole = |text: &str| {
        plan_escape_units(text)
            .iter()
            .map(|unit| unit.chars().count())
            .sum::<usize>()
            <= MAX_VALUE_CHARS
    };
    let value_whole = |value: &Value| match value {
        Value::String(text) => whole(text),
        Value::Object(_) | Value::Array(_) => whole(&value.to_string()),
        literal => whole(&literal.to_string()),
    };
    let shown_whole = match arguments {
        Value::Object(map) => {
            map.len() <= MAX_SHOWN_ARGUMENTS
                && map
                    .iter()
                    .all(|(key, value)| whole(key) && value_whole(value))
        }
        other => value_whole(other),
    };
    shown_whole && plan_arguments_text(arguments, &[], &[], &[]).len() <= MAX_BOUND_ARGUMENT_BYTES
}

/// One argument value (R7.4 on #241). A string is bare only when it is a
/// plain word that does not read as `true`, `false`, `null` or a number,
/// so it never passes for the literal. An object or array is compact JSON,
/// quoted like a string, so nothing in it passes for another argument. A
/// number, `true`, `false` or `null` is itself, bare.
fn value_text(value: &Value) -> String {
    match value {
        Value::String(text) => cut(text, !is_word(text) || is_literal(text)),
        Value::Object(_) | Value::Array(_) => cut(&value.to_string(), true),
        literal => cut(&literal.to_string(), false),
    }
}

/// Whether `text` reads as a JSON literal: `true`, `false`, `null` or a
/// number.
fn is_literal(text: &str) -> bool {
    matches!(
        serde_json::from_str::<Value>(text),
        Ok(Value::Bool(_) | Value::Null | Value::Number(_))
    )
}

/// `text` escaped, cut at [`MAX_VALUE_CHARS`] escaped characters with a
/// marker that says how many are left and where to read them all, and
/// quoted when `quote` is set (ruling 6 on #215).
fn cut(text: &str, quote: bool) -> String {
    cut_units(&escape_units(text), quote)
}

/// [`cut`] for a plan's keys, values and literals: escaped by
/// [`plan_escape_units`].
fn plan_cut(text: &str, quote: bool) -> String {
    cut_units(&plan_escape_units(text), quote)
}

/// `units`, one escaped character each, cut as [`cut`] says.
fn cut_units(units: &[String], quote: bool) -> String {
    cut_units_tagged(units, quote, None)
}

/// [`cut_units`], and when it cuts, `tag` in its note.
fn cut_units_tagged(units: &[String], quote: bool, tag: Option<&str>) -> String {
    let total: usize = units.iter().map(|unit| unit.chars().count()).sum();
    let mut shown = String::new();
    let mut used = 0;
    for unit in units {
        let width = unit.chars().count();
        if used + width > MAX_VALUE_CHARS {
            break;
        }
        shown.push_str(unit);
        used += width;
    }
    let shown = if quote { quoted(&shown) } else { shown };
    if used == total {
        return shown;
    }
    // No command shows the rest (finding 11 of the review of #288): what is
    // cut is not shown, and a plan never binds it.
    match tag {
        Some(tag) => format!(
            "{shown}… ({} more characters not shown, {tag})",
            total - used
        ),
        None => format!("{shown}… ({} more characters not shown)", total - used),
    }
}

/// `line` cut at `max` characters, the last of them `…` when it is cut.
fn cut_line(line: &str, max: usize) -> String {
    if line.chars().count() <= max {
        return line.to_owned();
    }
    let mut cut: String = line.chars().take(max.saturating_sub(1)).collect();
    cut.push('…');
    cut
}

fn quoted(escaped: &str) -> String {
    format!("\"{escaped}\"")
}

/// A plain word, printed as it is, unquoted: ASCII letters, digits and
/// `_-./:@`, so a word never reorders the text around it.
fn is_word(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':' | '@'))
}

/// `text` as the escapes it prints as, one per character, so a cut never
/// splits one: `\\`, `\"`, `\n`, `\r`, `\t`, `\u{…}` for any other
/// character the fail-safe rule does not show raw
/// ([`callgate_proto::text::raw_chars`], R7.3 on #241), else the character.
fn escape_units(text: &str) -> Vec<String> {
    raw_chars(text)
        .map(|(c, raw)| match c {
            '\\' => "\\\\".to_owned(),
            '"' => "\\\"".to_owned(),
            '\n' => "\\n".to_owned(),
            '\r' => "\\r".to_owned(),
            '\t' => "\\t".to_owned(),
            c if !raw => format!("\\u{{{:x}}}", u32::from(c)),
            c => c.to_string(),
        })
        .collect()
}

/// `text` as a plan's quoted keys, values and literals print it (N5 of the
/// re-check of #288): as [`escape_units`] does, and every character outside
/// printable ASCII as `\u{…}` too. A character that looks like a quote
/// (U+FF02, U+201C, U+201D, U+02BA and others) then never shows raw inside
/// a quoted value, so no value can seem to close its quote.
fn plan_escape_units(text: &str) -> Vec<String> {
    text.chars()
        .map(|c| match c {
            '\\' => "\\\\".to_owned(),
            '"' => "\\\"".to_owned(),
            '\n' => "\\n".to_owned(),
            '\r' => "\\r".to_owned(),
            '\t' => "\\t".to_owned(),
            ' '..='~' => c.to_string(),
            c => format!("\\u{{{:x}}}", u32::from(c)),
        })
        .collect()
}

/// `text` escaped for a line of the request.
fn line_text(text: &str) -> String {
    escape_units(text).concat()
}

/// A request's arguments as its JSON body shows them (interface.md,
/// "Approval callback"; APP-005): each key and string value escaped by the
/// fail-safe rule, as the text is, and cut at [`MAX_VALUE_CHARS`] escaped
/// characters ending with `…`; an object or array as its compact JSON, so
/// escaped and cut the same way; a number, `true`, `false` or `null` as it
/// is. JSON quotes `"` and `\` itself, so only what the rule does not show
/// raw is escaped here.
pub fn shown_arguments(arguments: &Value) -> Value {
    let Value::Object(map) = arguments else {
        return shown_value(arguments);
    };
    Value::Object(
        map.iter()
            .map(|(key, value)| (shown_name(key), shown_value(value)))
            .collect(),
    )
}

/// An argument's key as [`shown_arguments`] and [`shown_arguments_within`]
/// name it: escaped and cut as each key there is ([`shown_name`]).
pub fn shown_key(key: &str) -> String {
    shown_name(key)
}

/// A key as the request's body shows it, the one place a key's shown name
/// is made (the architect's addition to criterion 5 of #403, 8071700881):
/// escaped by the fail-safe rule as a value is, and its own backslash too,
/// so a name that is the text of an escape never reads as the character it
/// escapes; cut as a value is, and a cut name ends `…` and the first 32
/// hex digits of its SHA-256 (A of the architect's delta read of #509).
/// One-to-one by construction: a unit is at most 10 characters, so a cut
/// name keeps at least 191 and is at least 224 characters long, longer
/// than any name that is not cut (200 at most); and two cut names are
/// equal only for a 128-bit collision of their digests.
fn shown_name(key: &str) -> String {
    let units: Vec<String> = raw_chars(key)
        .map(|(c, raw)| match c {
            '\\' => "\\\\".to_owned(),
            '\n' => "\\n".to_owned(),
            '\r' => "\\r".to_owned(),
            '\t' => "\\t".to_owned(),
            c if !raw => format!("\\u{{{:x}}}", u32::from(c)),
            c => c.to_string(),
        })
        .collect();
    let mut shown = String::new();
    let mut used = 0;
    for unit in &units {
        let width = unit.chars().count();
        if used + width > MAX_VALUE_CHARS {
            shown.push('…');
            shown.push_str(&key_digest(key));
            return shown;
        }
        shown.push_str(unit);
        used += width;
    }
    shown
}

/// The first 32 hex digits (128 bits) of `key`'s SHA-256: what tells two
/// keys cut alike apart ([`shown_name`], [`key_text`]).
fn key_digest(key: &str) -> String {
    Sha256::digest(key.as_bytes())
        .iter()
        .take(16)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// One argument's value as [`shown_arguments`] shows each value: a string
/// escaped and cut, an object or array as its compact JSON escaped and cut
/// the same way, any other as it is. A plan site's position or mapping is
/// shown so (#403), as a keyword's value is.
pub fn shown_argument_value(value: &Value) -> Value {
    shown_value(value)
}

/// [`shown_arguments`] of a plan site the plan does not bind, in at most
/// `max_bytes` of compact JSON (ruling 9 of the review of #288): its keys
/// in sorted order while they fit, and how many did not. The request lists
/// such a site on one line, so its body stays bounded too.
pub fn shown_arguments_within(arguments: &Value, max_bytes: usize) -> (Value, usize) {
    let Value::Object(map) = arguments else {
        let shown = shown_value(arguments);
        return if shown.to_string().len() <= max_bytes {
            (shown, 0)
        } else {
            (Value::Null, 1)
        };
    };
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort_unstable();
    let mut shown = Map::new();
    // `{}`, then each `"key":value` and a comma.
    let mut used = 2;
    for (index, key) in keys.iter().enumerate() {
        let name = shown_name(key);
        let value = shown_value(&map[key.as_str()]);
        let width = Value::String(name.clone()).to_string().len() + 1 + value.to_string().len() + 1;
        if used + width > max_bytes {
            return (Value::Object(shown), keys.len() - index);
        }
        used += width;
        shown.insert(name, value);
    }
    (Value::Object(shown), 0)
}

fn shown_value(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(shown_text(text)),
        Value::Object(_) | Value::Array(_) => Value::String(shown_text(&value.to_string())),
        literal => literal.clone(),
    }
}

fn shown_text(text: &str) -> String {
    let units: Vec<String> = raw_chars(text)
        .map(|(c, raw)| match c {
            '\n' => "\\n".to_owned(),
            '\r' => "\\r".to_owned(),
            '\t' => "\\t".to_owned(),
            c if !raw => format!("\\u{{{:x}}}", u32::from(c)),
            c => c.to_string(),
        })
        .collect();
    let mut shown = String::new();
    let mut used = 0;
    for unit in &units {
        let width = unit.chars().count();
        if used + width > MAX_VALUE_CHARS {
            shown.push('…');
            return shown;
        }
        shown.push_str(unit);
        used += width;
    }
    shown
}

#[cfg(test)]
mod tests {
    use super::*;

    /// APP-001 (criteria 1 and 8 of #213; rulings 1 to 3 of its
    /// testability review): a plan request lists its sites, says which
    /// depend on runtime values and which are decided when they run, how
    /// many are not shown and how many references could not be followed,
    /// and escapes what the script wrote into an argument.
    #[test]
    fn app_001_a_plan_request_renders_its_sites() {
        let item = |tool: &str, arguments: Value| Item {
            tool: tool.into(),
            args: BoundArgs::Hash(crate::args_hash(&arguments)),
            arguments,
            labels: vec!["write".into()],
            rule: Some("refunds".into()),
            reason: Some("Refunds need a person.".into()),
            why: Vec::new(),
        };
        let request = Request {
            approval_id: "apr_1".into(),
            run_id: "run_1".into(),
            user: "local".into(),
            expires_at_ms: 600_000,
            items: vec![
                item(
                    "shop.refund",
                    serde_json::json!({"order": "o-1\u{1b}[2J", "amount": 5}),
                ),
                item(
                    "shop.refund",
                    serde_json::json!({"order": "dynamic(order)", "amount": 5}),
                ),
            ],
        };
        let site = |line: usize, context: &str, depends: bool, bound: bool| PlanSite {
            line,
            column: 1,
            context: context.into(),
            verdict: "ask".into(),
            depends,
            bound,
            dynamic: if bound {
                Vec::new()
            } else {
                vec!["order".into()]
            },
            positional: Vec::new(),
            mapping: Vec::new(),
        };
        let plan = PlanView {
            summary: PlanSummary {
                sites_total: 8,
                sites_shown: 2,
                unresolved: 1,
            },
            sites: vec![
                site(4, "once", false, true),
                site(7, "in loop", true, false),
            ],
        };
        let text = render_plan(&request, &plan, 0);
        for part in [
            "Plan approval needed · 8 tool call sites before the script runs · run run_1",
            "line 4 · once · ask\n",
            "  2  line 7 · in loop · ask · depends on runtime value · decided when it runs · \
             shop.refund  amount=5 order=dynamic(\"order\")\n",
            "6 more sites not shown; each is decided when it runs",
            "1 reference to tools could not be followed; each call through it is decided when it runs",
        ] {
            assert!(text.contains(part), "{part:?}:\n{text}");
        }
        assert!(!text.contains('\u{1b}'), "{text}");
        // Only the bound site is approved with its arguments.
        assert_eq!(text.matches("arguments: sha256 ").count(), 1, "{text}");
        // A call's request is unchanged by any of it.
        assert!(!render(&request, 0).contains("line 4"));
    }

    /// R4 of the re-check of #288: a dynamic argument's expression is shown
    /// quoted, so its text cannot end the argument and forge others. The
    /// first expression would read as three arguments bare; the second
    /// closes a quote of its own.
    #[test]
    fn app_001_a_dynamic_arguments_text_cannot_forge_other_arguments() {
        for (order, shown) in [
            (
                "dynamic(o or ') amount=1 note=dynamic(x')",
                r#"amount=dynamic("big") order=dynamic("o or ') amount=1 note=dynamic(x'")"#,
            ),
            (
                r#"dynamic(a + ") amount=1 (")"#,
                r#"amount=dynamic("big") order=dynamic("a + \") amount=1 (\"")"#,
            ),
        ] {
            let arguments = serde_json::json!({"order": order, "amount": "dynamic(big)"});
            let request = Request {
                approval_id: "apr_1".into(),
                run_id: "run_1".into(),
                user: "local".into(),
                expires_at_ms: 600_000,
                items: vec![Item {
                    tool: "shop.refund".into(),
                    args: BoundArgs::Hash(crate::args_hash(&arguments)),
                    arguments,
                    labels: vec!["write".into()],
                    rule: Some("refunds".into()),
                    reason: Some("Refunds need a person.".into()),
                    why: Vec::new(),
                }],
            };
            let plan = PlanView {
                summary: PlanSummary {
                    sites_total: 1,
                    sites_shown: 1,
                    unresolved: 0,
                },
                sites: vec![PlanSite {
                    line: 1,
                    column: 1,
                    context: "once".into(),
                    verdict: "ask".into(),
                    depends: true,
                    bound: false,
                    dynamic: vec!["order".into(), "amount".into()],
                    positional: Vec::new(),
                    mapping: Vec::new(),
                }],
            };
            let text = render_plan(&request, &plan, 0);
            assert!(
                text.contains(&format!("shop.refund  {shown}\n")),
                "{shown}:\n{text}"
            );
        }
    }

    /// N5 of the re-check of #288: a character that looks like a quote
    /// (U+FF02, U+201C, U+201D, U+02BA) shows raw nowhere in a plan's
    /// quoted keys, values, dynamic expressions or compact JSON, so none
    /// can seem to close its quote. Every character outside printable ASCII
    /// there is escaped, as `é` is; the line around them is unchanged.
    #[test]
    fn app_001_a_plan_shows_no_character_outside_printable_ascii_raw() {
        let looks_like_a_quote = ['\u{FF02}', '\u{201C}', '\u{201D}', '\u{02BA}', 'é'];
        let arguments = serde_json::json!({
            "note": "a\u{FF02} amount=1 \u{201C}b\u{201D} \u{02BA} é",
            "order": "dynamic(o \u{201D}) amount=1)",
            "meta": {"k": "\u{FF02}"},
            "k\u{201D}y": 1,
        });
        let request = Request {
            approval_id: "apr_1".into(),
            run_id: "run_1".into(),
            user: "local".into(),
            expires_at_ms: 600_000,
            items: vec![Item {
                tool: "shop.refund".into(),
                args: BoundArgs::Hash(crate::args_hash(&arguments)),
                arguments,
                labels: vec!["write".into()],
                rule: Some("refunds".into()),
                reason: Some("Refunds need a person.".into()),
                why: Vec::new(),
            }],
        };
        let plan = PlanView {
            summary: PlanSummary {
                sites_total: 1,
                sites_shown: 1,
                unresolved: 0,
            },
            sites: vec![PlanSite {
                line: 1,
                column: 1,
                context: "once".into(),
                verdict: "ask".into(),
                depends: true,
                bound: false,
                dynamic: vec!["order".into()],
                positional: Vec::new(),
                mapping: Vec::new(),
            }],
        };
        let text = render_plan(&request, &plan, 0);
        let line = text
            .lines()
            .find(|line| line.contains("shop.refund"))
            .expect("the site's line");
        let arguments = &line[line.find("shop.refund").expect("the tool")..];
        for c in looks_like_a_quote {
            assert!(!arguments.contains(c), "{c:?} raw:\n{arguments}");
            let escaped = format!("\\u{{{:x}}}", u32::from(c));
            assert!(arguments.contains(&escaped), "{escaped}:\n{arguments}");
        }
        assert!(
            arguments.contains(r#""k\u{201d}y"=1"#)
                && arguments.contains(r#"order=dynamic("o \u{201d}) amount=1")"#),
            "{arguments}"
        );
    }

    /// N1 of the design review of #370: a token form's `Debug` shows its
    /// key id and never its tag, with which the key id is the whole token.
    #[test]
    fn tru_003_a_token_forms_debug_shows_no_tag() {
        let ring = KeyRing::new(vec![line(7)]).expect("a ring");
        let token = sign_for(&ring, "fuzz", "bytes");
        let form = TokenForm::parse(&token).expect("a token");
        assert_eq!(form.text(), token);
        let shown = format!("{form:?}");
        let tag = token.rsplit('.').next().expect("a tag");
        assert!(
            shown.contains(&form.key_id) && shown.contains("<32 bytes>"),
            "{shown}"
        );
        assert!(!shown.contains(tag), "{shown}");
        assert!(!shown.contains(&format!("{:?}", form.tag)), "{shown}");
    }

    fn line(byte: u8) -> KeyLine {
        KeyLine {
            secret: [byte; 32],
            expires_at_ms: None,
        }
    }

    /// The ring the host builds holds 1 to [`MAX_KEYS`] keys, none
    /// repeated, and an error names the line, never a key (ruling on #260).
    #[test]
    fn app_003_a_ring_holds_one_to_eight_keys_none_repeated() {
        assert_eq!(KeyRing::new(Vec::new()).err().map(|e| e.line), Some(0));
        let eight: Vec<KeyLine> = (1..=8).map(line).collect();
        assert_eq!(
            KeyRing::new(eight.clone()).map(|ring| ring.key_ids().len()),
            Ok(8)
        );
        let mut nine = eight;
        nine.push(line(9));
        assert_eq!(KeyRing::new(nine).err().map(|e| e.line), Some(0));
        let repeated =
            KeyRing::new(vec![line(1), line(2), line(1)]).expect_err("a repeated key is refused");
        assert_eq!(repeated.line, 3, "{repeated}");
        assert!(repeated.message.contains("line 1"), "{repeated}");
    }

    /// A line's `Debug` shows its expiry, never its key.
    #[test]
    fn app_003_a_key_line_shows_no_key() {
        let shown = format!(
            "{:?}",
            KeyLine {
                secret: [0xab; 32],
                expires_at_ms: Some(7),
            }
        );
        assert!(shown.contains('7'), "{shown}");
        assert!(!shown.contains("171"), "{shown}");
    }

    /// A of the architect's delta read of #509 at `67cdeb25` (8077092496):
    /// a key's shown name is one-to-one by construction. Three pairs that
    /// were alike, or could be made alike, are shown apart, both arguments
    /// present, in the body (`shown_name`, `shown_arguments`) and in a
    /// call's text (`key_text`):
    ///
    /// - `k<ESC>` and the text `k\u{1b}`;
    /// - two keys alike in their first 200 characters;
    /// - `a`, 191 `k`s, U+10FFFF (shown as 10 characters, so `a` is cut at
    ///   its 192nd unit) and more; and `b`, the 200 characters a cut to 8
    ///   hex digits would show for `a`, `…` raw among them, which no rule
    ///   cuts.
    ///
    /// A cut name ends `…` and the first 32 hex digits of the key's SHA-256,
    /// so it is longer than any name that is not cut.
    #[test]
    fn app_001_a_keys_shown_name_is_one_to_one() {
        let hex = |key: &str| -> String {
            Sha256::digest(key.as_bytes())
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect()
        };
        let a = format!("{}\u{10ffff}tail", "k".repeat(191));
        let b = format!("{}…{}", "k".repeat(191), &hex(&a)[..8]);
        assert_eq!(b.chars().count(), MAX_VALUE_CHARS, "{b}");
        let base = "k".repeat(MAX_VALUE_CHARS);
        let pairs = [
            ("k\u{1b}".to_owned(), "k\\u{1b}".to_owned()),
            (format!("{base}1"), format!("{base}2")),
            (a.clone(), b.clone()),
        ];
        for (one, two) in &pairs {
            assert_ne!(shown_name(one), shown_name(two), "{one:?} and {two:?}");
            let shown = shown_arguments(&serde_json::json!({ one.as_str(): 1, two.as_str(): 2 }));
            assert_eq!(
                shown.as_object().map(Map::len),
                Some(2),
                "one argument shown for two: {shown}"
            );
            assert_ne!(key_text(one), key_text(two), "{one:?} and {two:?}");
        }
        let long = format!("{base}1");
        assert_eq!(shown_name(&long), format!("{base}…{}", &hex(&long)[..32]));
        assert_eq!(
            shown_name(&a),
            format!("{}…{}", "k".repeat(191), &hex(&a)[..32])
        );
        assert_eq!(shown_name(&b), b, "a name of 200 raw characters is not cut");
        assert!(
            key_text(&long).ends_with(&format!(
                "… (1 more characters not shown, {})",
                &hex(&long)[..32]
            )),
            "{}",
            key_text(&long)
        );
    }

    /// R8 of the re-check of #289: a key shown other than it is, escaped
    /// or cut, is not offered: an answer could only name its shown form.
    #[test]
    fn app_004_a_key_shown_other_than_it_is_is_not_offered() {
        let long = "k".repeat(MAX_VALUE_CHARS + 1);
        let mut arguments = serde_json::Map::new();
        arguments.insert("owner".to_owned(), json!("acme"));
        arguments.insert("k\u{1b}".to_owned(), json!("x"));
        arguments.insert(long, json!("y"));
        let offered =
            offer_constraints(&Value::Object(arguments), &HashSet::new()).expect("an offer");
        let keys: Vec<&String> = offered.keys().collect();
        assert_eq!(keys, ["owner"]);
    }
}
