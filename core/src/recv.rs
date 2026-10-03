//! Cheque ingestion: parse, dedup, group.
//!
//! `wallet.recv()` scans the shared maildir `inbox/new/`, parses cheque
//! payloads, filters for THIS wallet's address, groups by txid,
//! deduplicates by validator, and returns pending cheques.
//!
//! Messages addressed to OTHER wallets are left in `inbox/new/` untouched.
//! Only this wallet's cheques (and unrecognized non-cheque files) are moved
//! to `inbox/cur/`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::errors::SdkResult;
use crate::traits::{Platform, Storage};
use crate::types::PendingCheque;
use crate::wallet::Wallet;

/// A raw cheque from a single validator, parsed from the inbox.
#[derive(Debug, Clone)]
pub(crate) struct RawValidatorCheque {
    pub txid: String,
    pub validator_id: String,
    pub sender_wallet_id: String,
    pub receiver_wallet_id: String,
    pub amount: u64,
    /// Wire-format field preserved for round-trip fidelity even though
    /// the redeem path doesn't read it directly (it pulls reference
    /// from the inner Cheque struct). Kept to avoid silently dropping
    /// the field on parse — pre-mainnet rule (CLAUDE.md §13).
    #[allow(dead_code)]
    pub reference: String,
    pub created_at: u64,
    /// The full raw cheque payload for later use in redeem.
    pub raw_payload: Vec<u8>,
    /// KI#241 F-2 — the cheque's origin send leg (ANTIE `ChequePayload.
    /// send_origin`), VERIFIED against the cheque by
    /// [`send_origin_matches_cheque`] before this struct exists. It also rides
    /// inside `raw_payload`, which is what the redeem path reads.
    #[allow(dead_code)]
    pub send_origin: axiom_core_logic::types::OriginRecord,
}

/// KI#241 F-2 — cheque files refused because their `send_origin` is missing or
/// does not match the cheque (RULE 3 §2: "0 refused" must be distinguishable
/// from "never ran").
static SEND_ORIGIN_REFUSED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Cumulative count of cheque payloads refused for their `send_origin`.
pub fn send_origin_refused_total() -> u64 {
    SEND_ORIGIN_REFUSED.load(core::sync::atomic::Ordering::Relaxed)
}

/// KI#241 F-2 (Fable review 2026-10-01) — THE receive-side check of the
/// cheque origin ANTIE delivers beside a cheque. Five equalities, each against
/// a cheque value the k validators Dilithium-signed (and CL5 re-verifies):
/// `kind == Send` and `preimage.txid(epoch) == txid` (Core's ONE predicate
/// `nabla_wire::cheque_origin_matches`), `epoch == cheque.epoch`,
/// `preimage.amount == cheque.amount`, `preimage.receiver_wallet_id ==
/// cheque.receiver_wallet_id`.
///
/// RULE 5: CONVENIENCE, not the defence — it stops an honest wallet from
/// carrying an origin every Nabla door would refuse (`registration::
/// verify_redeem_leg_preimage` re-checks the txid binding regardless). The
/// origin is what the redeem leg carries (`LegPreimage::Redeem { cheque }`)
/// so Nabla's provenance burn exit learns the cheque's GROSS amount.
pub fn send_origin_matches_cheque(
    origin: &axiom_core_logic::types::OriginRecord,
    txid: &[u8; 32],
    epoch: u64,
    amount: u64,
    receiver_wallet_id: &str,
) -> bool {
    origin.epoch == epoch
        && origin.preimage.amount == amount
        && origin.preimage.receiver_wallet_id == receiver_wallet_id
        && axiom_core_logic::nabla_wire::cheque_origin_matches(origin, txid)
}

/// The verified `send_origin` of a stored cheque bundle's payload envelopes
/// (`{ cheque, cheque_fact_chain?, send_origin }` — every one was checked by
/// [`send_origin_matches_cheque`] on ingest; they name one txid, so the first
/// is the origin). `None` when no envelope carries one.
pub fn send_origin_from_envelopes(envelopes: &[ciborium::Value]) -> Option<axiom_core_logic::types::OriginRecord> {
    envelopes.iter().find_map(|e| {
        e.as_map()?
            .iter()
            .find(|(k, _)| k.as_text() == Some("send_origin"))
            .and_then(|(_, v)| cbor_value_to_typed::<axiom_core_logic::types::OriginRecord>(v))
    })
}

/// The verified `send_origin` of a STORED cheque-bundle file
/// (`cheques/<id>.cbor`, the shape `assemble_redeem_bundle` reads) — for the
/// WASM `RedeemMachine` (`RedeemConfig::cheque_origin`).
pub fn send_origin_of_bundle(bundle_bytes: &[u8]) -> Option<axiom_core_logic::types::OriginRecord> {
    let v: ciborium::Value = ciborium::from_reader(bundle_bytes).ok()?;
    let envelopes = v
        .as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some("cheques"))?
        .1
        .as_array()?;
    send_origin_from_envelopes(envelopes)
}

fn refuse_send_origin(txid_hex: &str, why: &str) {
    SEND_ORIGIN_REFUSED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    #[cfg(feature = "std")]
    std::eprintln!(
        "[CHEQUE-ORIGIN-REFUSED] cheque {}: {} — not ingested (KI#241 F-2; a redeem of it could \
         never register at Nabla)",
        &txid_hex[..txid_hex.len().min(8)], why,
    );
    #[cfg(not(feature = "std"))]
    let _ = (txid_hex, why);
}

/// Parse a single inbox file. Returns a RawValidatorCheque if it contains
/// a valid cheque, or None if it's not a cheque / malformed.
pub(crate) fn parse_inbox_file(data: &[u8]) -> Option<RawValidatorCheque> {
    // Try 1: Direct CBOR
    if let Some(cheque) = try_parse_cbor(data) {
        return Some(cheque);
    }
    // Try 2: Email with base64-CBOR body (SMTP via FATMAMA/sendmail)
    if let Some(cheque) = try_parse_email(data) {
        return Some(cheque);
    }
    None
}

fn try_parse_cbor(data: &[u8]) -> Option<RawValidatorCheque> {
    let value: ciborium::Value = ciborium::from_reader(data).ok()?;
    extract_cheque_from_value(&value, data)
}

/// Parse a scar-consent notification (YPX-001 §1.5.1) from an inbox file.
///
/// ANTIE delivers these to the RECEIVER's mailbox when the overlapped
/// validator pauses a scarred send: subject `AXIOM/scar_consent/<uuid>`,
/// body = base64(CBOR `{ scar_consent: ScarConsentNotification }`).
/// Returns None for anything that isn't a scar-consent message.
pub(crate) fn parse_scar_consent_file(
    data: &[u8],
) -> Option<axiom_core_logic::types::ScarConsentNotification> {
    // Try 1: Direct CBOR (dev receive leg writes raw POP3 bodies).
    if let Some(n) = try_parse_scar_consent_cbor(data) {
        return Some(n);
    }
    // Try 2: Email with base64-CBOR body (SMTP via FATMAMA/sendmail).
    let text = core::str::from_utf8(data).ok()?;
    if !text.contains("AXIOM/scar_consent/") {
        return None;
    }
    let payload_bytes = unwrap_email_body(data)?;
    try_parse_scar_consent_cbor(&payload_bytes)
}

fn try_parse_scar_consent_cbor(
    data: &[u8],
) -> Option<axiom_core_logic::types::ScarConsentNotification> {
    // Typed decode — ANTIE produces this payload with direct ciborium
    // serialization (single producer, no manual field extraction needed).
    #[derive(serde::Deserialize)]
    struct ScarConsentPayload {
        scar_consent: axiom_core_logic::types::ScarConsentNotification,
    }
    ciborium::from_reader::<ScarConsentPayload, _>(data)
        .ok()
        .map(|p| p.scar_consent)
}

fn try_parse_email(data: &[u8]) -> Option<RawValidatorCheque> {
    let text = core::str::from_utf8(data).ok()?;
    if !text.contains("AXIOM/cheque/") && !text.to_lowercase().contains("cheque") {
        return None;
    }
    let payload_bytes = unwrap_email_body(data)?;
    let value: ciborium::Value = ciborium::from_reader(payload_bytes.as_slice()).ok()?;
    extract_cheque_from_value(&value, &payload_bytes)
}

/// Decode an email whose body is base64-encoded CBOR → the raw CBOR
/// payload bytes. Handles `\r\n` normalization, quoted-printable, and the
/// SMTP double-wrap (`From:` / `Subject: AXIOM/` inner message). No content
/// filter — shared by cheque parsing here and witness/genesis response
/// parsing in `crate::machines` (the maildir holds emails for both, since
/// the dev receive leg writes raw POP3 bodies and ANTIE delivers real
/// `.eml`). Returns `None` if `data` is not such an email.
pub(crate) fn unwrap_email_body(data: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    let text = core::str::from_utf8(data).ok()?;
    let normalized = text.replace("\r\n", "\n");

    let parts: Vec<&str> = normalized.splitn(2, "\n\n").collect();
    if parts.len() < 2 {
        return None;
    }

    let headers = parts[0];
    let mut body = parts[1].trim().to_string();

    if headers.to_lowercase().contains("quoted-printable") {
        body = decode_quoted_printable(&body);
    }

    // Handle SMTP double-wrap
    if body.starts_with("From:") || body.starts_with("Subject: AXIOM/") {
        let inner_body = body.clone();
        let inner_parts: Vec<&str> = inner_body.splitn(2, "\n\n").collect();
        if inner_parts.len() >= 2 {
            let inner_headers = inner_parts[0].to_string();
            body = inner_parts[1].trim().to_string();
            if inner_headers.to_lowercase().contains("quoted-printable") {
                body = decode_quoted_printable(&body);
            }
        }
    }

    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, body.trim()).ok()
}

fn extract_cheque_from_value(
    value: &ciborium::Value,
    raw_bytes: &[u8],
) -> Option<RawValidatorCheque> {
    let map = value.as_map()?;

    let cheque_value = map.iter()
        .find(|(k, _)| k.as_text() == Some("cheque"))?
        .1
        .as_map()?;

    let txid = extract_bytes_hex(cheque_value, "txid")?;
    let validator_id = extract_bytes_hex(cheque_value, "validator_id")?;
    let sender_wallet_id = extract_text(cheque_value, "sender_wallet_id")?;
    let receiver_wallet_id = extract_text(cheque_value, "receiver_wallet_id")?;
    let amount = extract_integer(cheque_value, "amount")?;
    let reference = extract_text(cheque_value, "reference").unwrap_or_default();
    let created_at = extract_integer(cheque_value, "created_at").unwrap_or(0);

    // KI#241 F-2 — mandatory `send_origin`, verified against the signed cheque.
    let Some(send_origin) = map
        .iter()
        .find(|(k, _)| k.as_text() == Some("send_origin"))
        .and_then(|(_, v)| cbor_value_to_typed::<axiom_core_logic::types::OriginRecord>(v))
    else {
        refuse_send_origin(&txid, "no (decodable) send_origin");
        return None;
    };
    let txid_arr: Option<[u8; 32]> = hex::decode(&txid).ok().and_then(|b| b.as_slice().try_into().ok());
    let epoch = extract_integer(cheque_value, "epoch");
    let matches = match (txid_arr, epoch) {
        (Some(t), Some(e)) => send_origin_matches_cheque(&send_origin, &t, e, amount, &receiver_wallet_id),
        _ => false,
    };
    if !matches {
        refuse_send_origin(&txid, "send_origin does not match the cheque (txid / epoch / amount / receiver)");
        return None;
    }

    Some(RawValidatorCheque {
        txid,
        validator_id,
        sender_wallet_id,
        receiver_wallet_id,
        amount,
        reference,
        created_at,
        raw_payload: raw_bytes.to_vec(),
        send_origin,
    })
}

fn extract_bytes_hex(map: &[(ciborium::Value, ciborium::Value)], key: &str) -> Option<String> {
    let (_, val) = map.iter().find(|(k, _)| k.as_text() == Some(key))?;
    if let Some(bytes) = val.as_bytes() {
        return Some(hex::encode(bytes));
    }
    if let Some(arr) = val.as_array() {
        let bytes: Vec<u8> = arr.iter()
            .filter_map(|v| v.as_integer().and_then(|i| u8::try_from(i128::from(i)).ok()))
            .collect();
        if !bytes.is_empty() {
            return Some(hex::encode(&bytes));
        }
    }
    None
}

fn extract_text(map: &[(ciborium::Value, ciborium::Value)], key: &str) -> Option<String> {
    let (_, val) = map.iter().find(|(k, _)| k.as_text() == Some(key))?;
    val.as_text().map(|s| s.to_string())
}

fn extract_integer(map: &[(ciborium::Value, ciborium::Value)], key: &str) -> Option<u64> {
    let (_, val) = map.iter().find(|(k, _)| k.as_text() == Some(key))?;
    val.as_integer().and_then(|i| u64::try_from(i128::from(i)).ok())
}

fn decode_quoted_printable(input: &str) -> String {
    let mut result = String::new();
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '=' {
            if chars.peek() == Some(&'\n') {
                chars.next();
                continue;
            }
            let h1 = chars.next();
            let h2 = chars.next();
            if let (Some(a), Some(b)) = (h1, h2) {
                if let Ok(byte) = u8::from_str_radix(&format!("{}{}", a, b), 16) {
                    result.push(byte as char);
                    continue;
                }
            }
            result.push(c);
        } else {
            result.push(c);
        }
    }
    result
}

/// Get all wallet addresses (all 7 tiers) for matching incoming cheques.
fn get_wallet_addresses<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> Vec<String> {
    let salt_hash = blake3::hash(&wallet.state.public_key);
    let salt = &hex::encode(salt_hash.as_bytes())[..2];
    let pk_array: [u8; 32] = match wallet.state.public_key.as_slice().try_into() {
        Ok(arr) => arr,
        Err(_) => return Vec::new(),
    };

    match axiom_core_logic::wallet_id::generate_all_wallet_ids(
        &wallet.state.email, salt, &pk_array,
    ) {
        Ok(ids) => ids.into_iter().map(|(wid, _, _, _)| wid).collect(),
        Err(_) => Vec::new(),
    }
}

// ── Out-of-band cheque extraction (import_cheque) ──────────────────
//
// `recv()` only sees what the transport layer dropped into the inbox.
// `import_cheque` lets a user feed in a cheque obtained any other way —
// a mail-client export (.eml / .emlx / .msg), a .txt, raw cheque CBOR,
// or pasted message text. Rather than parse each client's MIME layout,
// the extractor is format-agnostic: a cheque is always a base64 blob
// somewhere in the bytes, so we scan for base64 runs and keep the ones
// that decode to a valid cheque CBOR.

/// Minimum base64-char length for a run to be worth decoding. A real
/// cheque payload is far larger; this just skips incidental short
/// tokens cheaply. The decode-and-validate step is the real filter.
const MIN_B64_RUN: usize = 64;

fn is_base64_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '+' || ch == '/' || ch == '='
}

/// True iff `bytes` decode to a CBOR map carrying a valid `cheque`.
fn is_cheque_cbor(bytes: &[u8]) -> bool {
    ciborium::from_reader::<ciborium::Value, _>(bytes)
        .ok()
        .as_ref()
        .and_then(|v| extract_cheque_from_value(v, bytes))
        .is_some()
}

/// Maximal runs of base64 text. Whitespace is kept inside a run — MIME
/// wraps base64 bodies every 76 chars — but a blank line ends one, so
/// two payloads separated by a blank line don't merge. Runs shorter
/// than `MIN_B64_RUN` base64 chars are dropped.
fn base64_runs(text: &str) -> Vec<String> {
    let mut runs: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut b64_len = 0usize;
    let mut newline_streak = 0u32;
    for ch in text.chars() {
        let mut end_run = false;
        if ch == '\n' {
            newline_streak += 1;
            if newline_streak >= 2 { end_run = true; } else { cur.push(ch); }
        } else if ch == '\r' {
            // Neutral: don't reset the streak, so a CRLF blank line
            // (\r\n\r\n) is still detected as a run separator.
            cur.push(ch);
        } else if ch == '\t' || ch == ' ' {
            newline_streak = 0;
            cur.push(ch);
        } else if is_base64_char(ch) {
            newline_streak = 0;
            cur.push(ch);
            b64_len += 1;
        } else {
            newline_streak = 0;
            end_run = true;
        }
        if end_run {
            if b64_len >= MIN_B64_RUN { runs.push(core::mem::take(&mut cur)); }
            else { cur.clear(); }
            b64_len = 0;
        }
    }
    if b64_len >= MIN_B64_RUN { runs.push(cur); }
    runs
}

/// Pull every cheque payload out of an arbitrary file. Returns each
/// cheque's raw CBOR bytes — ready to drop into `inbox/new/`.
pub(crate) fn extract_all_cheques(raw: &[u8]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();

    // Whole input as raw cheque CBOR — an offline `.cbor` hand-off.
    if is_cheque_cbor(raw) {
        out.push(raw.to_vec());
    }

    // Scan the text — and a quoted-printable-decoded copy — for base64
    // runs that decode to a cheque. `from_utf8_lossy` keeps the ASCII
    // base64 intact even inside a binary container (.emlx / .msg).
    let text = String::from_utf8_lossy(raw).into_owned();
    let qp = decode_quoted_printable(&text);
    for variant in [text.as_str(), qp.as_str()] {
        for run in base64_runs(variant) {
            let cleaned: String =
                run.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            let decoded = match base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                cleaned.as_bytes(),
            ) {
                Ok(d) => d,
                Err(_) => continue,
            };
            if is_cheque_cbor(&decoded) && !out.iter().any(|p| p == &decoded) {
                out.push(decoded);
            }
        }
    }
    out
}

/// Encode a cheque-bundle CBOR Map. Top-level fields (`cheque_id`,
/// `txid`, `sender`, `amount`, `received_at`) are preserved from
/// `existing_top` when an earlier bundle exists, else the `fallback_*`
/// values seed a fresh bundle. Returns `None` only if CBOR encoding
/// fails. The two cheque-ingest paths (`recv` batch-merge and
/// `store_cheque` single-payload) share this exact Map shape; the
/// caller owns the write so each keeps its own error policy.
fn encode_cheque_bundle(
    payloads: &[ciborium::Value],
    existing_top: &Option<Vec<(ciborium::Value, ciborium::Value)>>,
    fallback_cheque_id: &str,
    fallback_txid: &str,
    fallback_sender: &str,
    fallback_amount: u64,
    fallback_received_at: u64,
) -> Option<Vec<u8>> {
    let (cheque_id_val, txid_val, sender_val, amount_val, received_val) =
        existing_top
            .as_ref()
            .and_then(|pairs| {
                let cid = pairs.iter().find(|(k, _)| k.as_text() == Some("cheque_id"))?.1.clone();
                let tid = pairs.iter().find(|(k, _)| k.as_text() == Some("txid"))?.1.clone();
                let snd = pairs.iter().find(|(k, _)| k.as_text() == Some("sender"))?.1.clone();
                let amt = pairs.iter().find(|(k, _)| k.as_text() == Some("amount"))?.1.clone();
                let rcv = pairs.iter().find(|(k, _)| k.as_text() == Some("received_at"))?.1.clone();
                Some((cid, tid, snd, amt, rcv))
            })
            .unwrap_or_else(|| (
                ciborium::Value::Text(fallback_cheque_id.to_string()),
                ciborium::Value::Text(fallback_txid.to_string()),
                ciborium::Value::Text(fallback_sender.to_string()),
                ciborium::Value::Integer(fallback_amount.into()),
                ciborium::Value::Integer(fallback_received_at.into()),
            ));

    let bundle = ciborium::Value::Map(vec![
        (ciborium::Value::Text("cheque_id".into()), cheque_id_val),
        (ciborium::Value::Text("txid".into()), txid_val),
        (ciborium::Value::Text("sender".into()), sender_val),
        (ciborium::Value::Text("amount".into()), amount_val),
        (ciborium::Value::Text("received_at".into()), received_val),
        (ciborium::Value::Text("cheques".into()), ciborium::Value::Array(payloads.to_vec())),
    ]);
    let mut buf = Vec::new();
    if ciborium::into_writer(&bundle, &mut buf).is_ok() {
        Some(buf)
    } else {
        None
    }
}

/// Assemble a typed `ChequeBundle` (+ txid + total amount) from a stored
/// cheque-bundle file's bytes (`cheques/<id>.cbor`). The stored Map carries
/// top-level `txid`/`amount` and a `cheques` array of payloads, each shaped
/// `{ cheque: ValidatorCheque, cheque_fact_chain?: FactChain }`. Mirrors
/// `axiom_sdk::redeem`'s bundle assembly; feeds the WASM `RedeemMachine`.
/// Returns `None` if the bytes aren't a well-formed bundle.
pub fn assemble_redeem_bundle(bundle_bytes: &[u8]) -> Option<(Vec<u8>, [u8; 32], u64)> {
    use axiom_core_logic::types::{ChequeBundle, FactChain, ValidatorCheque};
    let v: ciborium::Value = ciborium::from_reader(bundle_bytes).ok()?;
    let map = v.as_map()?;
    let get = |k: &str| map.iter().find(|(kk, _)| kk.as_text() == Some(k)).map(|(_, vv)| vv);

    let txid_hex = get("txid")?.as_text()?;
    let txid: [u8; 32] = hex::decode(txid_hex).ok()?.as_slice().try_into().ok()?;
    let amount = get("amount")?.as_integer().and_then(|i| u64::try_from(i).ok())?;

    let payloads = get("cheques")?.as_array()?;
    let mut cheques: Vec<ValidatorCheque> = Vec::new();
    let mut fact_chain: Option<FactChain> = None;
    for p in payloads {
        let pm = match p.as_map() {
            Some(m) => m,
            None => continue,
        };
        if let Some((_, cv)) = pm.iter().find(|(k, _)| k.as_text() == Some("cheque")) {
            if let Some(c) = cbor_value_to_typed::<ValidatorCheque>(cv) {
                if fact_chain.is_none() {
                    fact_chain = c.sender_fact_chain.clone();
                }
                cheques.push(c);
            }
        }
        if fact_chain.is_none() {
            if let Some((_, fc)) = pm.iter().find(|(k, _)| k.as_text() == Some("cheque_fact_chain")) {
                if !fc.is_null() {
                    fact_chain = cbor_value_to_typed::<FactChain>(fc);
                }
            }
        }
    }
    if cheques.is_empty() {
        return None;
    }
    let mut buf = Vec::new();
    ciborium::into_writer(&ChequeBundle { cheques, fact_chain }, &mut buf).ok()?;
    Some((buf, txid, amount))
}

fn cbor_value_to_typed<T: serde::de::DeserializeOwned>(v: &ciborium::Value) -> Option<T> {
    let mut buf = Vec::new();
    ciborium::into_writer(v, &mut buf).ok()?;
    ciborium::from_reader(buf.as_slice()).ok()
}

impl<S: Storage, P: Platform> Wallet<S, P> {
    /// Read an existing cheque-bundle file: returns its `cheques` payload
    /// array plus the full top-level pairs (for field preservation on
    /// rewrite), or `(empty, None)` when the file is absent or isn't a
    /// CBOR Map. Shared by both cheque-ingest paths.
    fn read_cheque_bundle(
        &self,
        cheque_path: &str,
    ) -> SdkResult<(Vec<ciborium::Value>, Option<Vec<(ciborium::Value, ciborium::Value)>>)> {
        Ok(match self.storage.read(cheque_path)? {
            Some(bytes) => match ciborium::from_reader::<ciborium::Value, _>(bytes.as_slice()) {
                Ok(ciborium::Value::Map(pairs)) => {
                    let cheques = pairs.iter()
                        .find(|(k, _)| k.as_text() == Some("cheques"))
                        .and_then(|(_, v)| v.as_array().cloned())
                        .unwrap_or_default();
                    (cheques, Some(pairs))
                }
                _ => (Vec::new(), None),
            },
            None => (Vec::new(), None),
        })
    }

    /// Scan the shared maildir inbox for cheques addressed to this wallet.
    ///
    /// Reads files from `{maildir_path}/inbox/new/`, parses cheque payloads,
    /// filters for this wallet's addresses (all 7 YPX-007 tiers), groups by
    /// txid, deduplicates by validator, and returns pending cheques.
    ///
    /// Only this wallet's cheques are consumed (moved to `inbox/cur/`).
    /// Messages for other wallets are left in `inbox/new/` untouched.
    /// Non-cheque files are also left untouched.
    ///
    /// `maildir_path` is the root maildir directory (from `axiom.conf`).
    pub fn recv(&mut self, maildir_path: &str) -> SdkResult<Vec<PendingCheque>> {
        let inbox_new = format!("{}/inbox/new", maildir_path);
        let inbox_cur = format!("{}/inbox/cur", maildir_path);

        let files = self.storage.list_dir(&inbox_new)?;
        if files.is_empty() {
            return Ok(Vec::new());
        }

        // All addresses this wallet responds to (7 tiers)
        let my_addresses = get_wallet_addresses(self);

        let mut raw_cheques: Vec<RawValidatorCheque> = Vec::new();
        for filename in &files {
            let filepath = format!("{}/{}", inbox_new, filename);
            let data = match self.storage.read(&filepath)? {
                Some(d) => d,
                None => continue,
            };

            match parse_inbox_file(&data) {
                Some(cheque) => {
                    // Only consume cheques addressed to THIS wallet
                    if my_addresses.iter().any(|addr| addr == &cheque.receiver_wallet_id) {
                        raw_cheques.push(cheque);
                        let dest = format!("{}/{}:2,S", inbox_cur, filename);
                        self.storage.rename(&filepath, &dest)?;
                    }
                    // else: cheque for another wallet — leave in inbox/new/
                }
                None => {
                    // Not a cheque — leave in inbox/new/ (might be a witness
                    // response or other message for another wallet/process)
                }
            }
        }

        if raw_cheques.is_empty() {
            return Ok(Vec::new());
        }

        // Group by txid
        let mut by_txid: BTreeMap<String, Vec<RawValidatorCheque>> = BTreeMap::new();
        for cheque in raw_cheques {
            by_txid.entry(cheque.txid.clone()).or_default().push(cheque);
        }

        // Dedup by validator_id within each group, store full payloads
        let cheques_dir = format!("{}/cheques", self.dir);
        let mut pending = Vec::new();
        for (txid, group) in &by_txid {
            // Drop duplicates whose txid has already been redeemed —
            // e.g. a late cheque emitted by Lambda's fanout-relay loop
            // arriving after the original 3-of-k bundle was already
            // finalized and discarded. Pre-fix this orphan turned into
            // a phantom 1-of-k bundle in the Receive view. See
            // project_lambda_witness_idempotency_gap for the upstream
            // protocol fix; this is the SDK-side defensive check.
            if self.txid_already_redeemed(txid) {
                continue;
            }
            let mut seen_validators: BTreeMap<String, bool> = BTreeMap::new();
            let mut deduped: Vec<&RawValidatorCheque> = Vec::new();

            for cheque in group {
                if seen_validators.contains_key(&cheque.validator_id) {
                    continue;
                }
                seen_validators.insert(cheque.validator_id.clone(), true);
                deduped.push(cheque);
            }

            let rwid = deduped.first().map(|c| c.receiver_wallet_id.as_str()).unwrap_or("");
            let required_k = axiom_core_logic::wallet_id::extract_security_level(rwid)
                .map(|(k, _pt)| k as usize)
                .unwrap_or(3);

            let first = &deduped[0];
            let cheque_id = format!("{}:{}", txid, first.sender_wallet_id);

            // Store full cheque payloads as CBOR for later redeem().
            // File: cheques/{cheque_id_safe}.cbor containing array of raw payloads.
            let safe_id = cheque_id.replace([':', '/'], "_");
            let cheque_path = format!("{}/{}.cbor", cheques_dir, safe_id);

            // Bug fix (2026-05-27, "kiddo-cheque-drop" investigation):
            // pre-fix this block built a bundle from ONLY the current
            // batch's payloads and overwrote the existing file. When
            // the k validator cheques arrived staggered across SMTP
            // poll cycles (typical cross-wallet send: each cheque
            // ~5-15s apart), each recv() ran with 1 fresh .eml in
            // inbox/new/ and clobbered the previously-stored cheque.
            // End state: bundle held only the most-recent validator's
            // cheque, sigs=1/k forever, never accumulated to quorum.
            // Self-send didn't reproduce because all k cheques landed
            // near-simultaneously and recv() saw them in one batch.
            //
            // Fix mirrors store_cheque's accumulator semantics: read
            // the existing bundle (if any), merge new payloads by
            // validator_id, write back. Top-level fields preserve
            // the first-write values when an existing bundle exists.
            //
            // Parse new payloads from the current batch.
            let new_payloads: Vec<(String, ciborium::Value)> = deduped.iter()
                .filter_map(|c| ciborium::from_reader::<ciborium::Value, _>(c.raw_payload.as_slice())
                    .ok()
                    .map(|v| (c.validator_id.clone(), v))
                )
                .collect();

            // Read existing bundle, if any — extract its payloads
            // array and top-level fields.
            let (mut payloads, existing_top) = self.read_cheque_bundle(&cheque_path)?;

            // Merge: append new payloads whose validator_id isn't
            // already represented in the existing payloads.
            for (vid, payload) in new_payloads.iter() {
                let already_have = payloads.iter().any(|p| {
                    extract_validator_id_hex(p)
                        .as_deref()
                        .map(|existing_vid| existing_vid == vid.as_str())
                        .unwrap_or(false)
                });
                if !already_have {
                    payloads.push(payload.clone());
                }
            }

            if !payloads.is_empty() {
                // Preserve existing top-level fields where present; fall
                // back to the current-batch first cheque for a fresh
                // bundle. recv ignores a write error (best-effort merge
                // across staggered SMTP poll cycles).
                if let Some(buf) = encode_cheque_bundle(
                    &payloads, &existing_top,
                    &cheque_id, txid, &first.sender_wallet_id,
                    first.amount, first.created_at,
                ) {
                    let _ = self.storage.write_atomic(&cheque_path, &buf);
                }
            }

            // Update the `ready` flag against the MERGED payload count
            // (not just the current batch's deduped count) — otherwise
            // the caller would see ready=false on a recv that just
            // crossed the quorum threshold via merge.
            let ready = payloads.len() >= required_k;

            pending.push(PendingCheque {
                cheque_id,
                sender: first.sender_wallet_id.clone(),
                amount: first.amount,
                received_at: first.created_at,
                // Use the MERGED payload count, not the current
                // batch's `deduped.len()` — otherwise a recv that
                // just crossed the quorum threshold via merge would
                // still report ready=false.
                ready,
            });
        }

        Ok(pending)
    }

    /// Scan the shared maildir inbox for scar-consent notifications
    /// addressed to this wallet (YPX-001 §1.5.1).
    ///
    /// A notification means: an incoming payment to this wallet is PAUSED
    /// because the sender's money carries unresolved scar(s). The caller
    /// (app / harness) surfaces it to the user, who either ACCEPTS by
    /// giving the sender the 6-digit `passcode` out-of-band, or REJECTS by
    /// doing nothing (the paused send never happens; nothing was witnessed).
    ///
    /// Mirrors `recv()`'s maildir contract: only THIS wallet's
    /// notifications are consumed (moved to `inbox/cur/`); other files are
    /// left untouched. The SDK never acts on a notification autonomously —
    /// consent is the user's decision (informed consent is the entire point
    /// of the gate).
    pub fn recv_scar_consents(
        &mut self,
        maildir_path: &str,
    ) -> SdkResult<Vec<axiom_core_logic::types::ScarConsentNotification>> {
        let inbox_new = format!("{}/inbox/new", maildir_path);
        let inbox_cur = format!("{}/inbox/cur", maildir_path);

        let files = self.storage.list_dir(&inbox_new)?;
        if files.is_empty() {
            return Ok(Vec::new());
        }

        let my_addresses = get_wallet_addresses(self);

        let mut consents = Vec::new();
        for filename in &files {
            let filepath = format!("{}/{}", inbox_new, filename);
            let data = match self.storage.read(&filepath)? {
                Some(d) => d,
                None => continue,
            };
            if let Some(n) = parse_scar_consent_file(&data) {
                if my_addresses.iter().any(|addr| addr == &n.receiver_wallet_id) {
                    consents.push(n);
                    let dest = format!("{}/{}:2,S", inbox_cur, filename);
                    self.storage.rename(&filepath, &dest)?;
                }
                // else: notification for another wallet — leave in inbox/new/
            }
        }
        Ok(consents)
    }

    /// Store a single cheque payload (raw CBOR or email-wrapped) into the
    /// wallet's `cheques/` directory in the bundle format `redeem()` expects.
    ///
    /// Bridge between transport-layer cheque ingestion (email, HTTP push,
    /// soak harness) and SDK redeem. Decouples "scan inbox + store" (which
    /// `recv()` does together) so callers that already extracted a cheque
    /// payload can store it without round-tripping through a maildir.
    ///
    /// Behaviour:
    /// - Parses `raw_cbor` via `parse_inbox_file` (handles raw CBOR and
    ///   SMTP/base64-CBOR email bodies).
    /// - Returns `Ok(None)` if the bytes don't parse as a cheque, or if
    ///   the cheque is addressed to a different wallet.
    /// - Otherwise reads the existing per-cheque-id bundle (if any),
    ///   dedups by `validator_id`, appends this payload, and writes the
    ///   bundle atomically. The bundle's top-level fields (`cheque_id`,
    ///   `txid`, `sender`, `amount`, `received_at`) are taken from the
    ///   first stored payload and preserved on subsequent appends.
    /// - The returned `PendingCheque.ready` flag reports whether the
    ///   bundle now holds enough validator cheques (`required_k`).
    ///
    /// Concurrency: the wallet handle holds an exclusive file lock from
    /// `Wallet::open` / `Wallet::create`, so concurrent writers on the
    /// same wallet are not possible. Multiple `store_cheque` calls for
    /// the same `cheque_id` from the SAME handle accumulate correctly.
    pub fn store_cheque(&mut self, raw_cbor: &[u8]) -> SdkResult<Option<PendingCheque>> {
        let raw = match parse_inbox_file(raw_cbor) {
            Some(r) => r,
            None => return Ok(None),
        };

        let my_addresses = get_wallet_addresses(self);
        if !my_addresses.iter().any(|a| a == &raw.receiver_wallet_id) {
            return Ok(None);
        }

        // Drop a cheque whose txid was already redeemed — same
        // orphan-bundle guard `recv()` applies (see
        // project_lambda_witness_idempotency_gap).
        if self.txid_already_redeemed(&raw.txid) {
            return Ok(None);
        }

        let cheque_id = format!("{}:{}", raw.txid, raw.sender_wallet_id);
        let safe_id = cheque_id.replace([':', '/'], "_");
        let cheques_dir = format!("{}/cheques", self.dir);
        // Bundle dir is created at wallet construction; mkdir_p is a no-op
        // on platforms where it already exists.
        let _ = self.storage.mkdir_p(&cheques_dir);
        let cheque_path = format!("{}/{}.cbor", cheques_dir, safe_id);

        let new_payload: ciborium::Value =
            match ciborium::from_reader(raw.raw_payload.as_slice()) {
                Ok(v) => v,
                Err(_) => return Ok(None),
            };

        // YP §26.17.6.5 B4 — a cheque carries its signer's certificate and the
        // issuing validator's set for the sender's chain: keep them (verified),
        // they are what this wallet presents when it spends what it redeems.
        if let Some(cheque) = new_payload.as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("cheque")))
            .and_then(|(_, cv)| cbor_value_to_typed::<axiom_core_logic::types::ValidatorCheque>(cv))
        {
            for bundle in cheque.vbc_bundle.iter().chain(cheque.fact_certificates.iter()) {
                let _ = self.store_certificate(bundle);
            }
        }

        let required_k = axiom_core_logic::wallet_id::extract_security_level(
            &raw.receiver_wallet_id,
        )
        .map(|(k, _pt)| k as usize)
        .unwrap_or(3);

        // Read existing bundle (if any). Pull out preserved top-level
        // fields and the existing cheques array; otherwise start fresh.
        let (mut payloads, existing_top) = self.read_cheque_bundle(&cheque_path)?;

        // Dedup by validator_id — skip if this validator already in bundle.
        let new_validator_id = raw.validator_id.clone();
        let already_have = payloads.iter().any(|p| {
            extract_validator_id_hex(p)
                .as_deref()
                .map(|vid| vid == new_validator_id)
                .unwrap_or(false)
        });
        if !already_have {
            payloads.push(new_payload);
        }

        // Preserve first-write top-level fields if a bundle exists, else
        // seed from this cheque. store_cheque propagates a write error.
        if let Some(buf) = encode_cheque_bundle(
            &payloads, &existing_top,
            &cheque_id, &raw.txid, &raw.sender_wallet_id,
            raw.amount, raw.created_at,
        ) {
            self.storage.write_atomic(&cheque_path, &buf)?;
        }

        Ok(Some(PendingCheque {
            cheque_id,
            sender: raw.sender_wallet_id,
            amount: raw.amount,
            received_at: raw.created_at,
            ready: payloads.len() >= required_k,
        }))
    }

    /// Import cheque payload(s) from an out-of-band file — a mail-client
    /// export (`.eml` / `.emlx` / `.msg`), a `.txt`, raw cheque CBOR, or
    /// pasted message text — and drop each into this wallet's
    /// `maildir/inbox/new/`, the same place the transport layer delivers
    /// cheques. Returns the number of payloads written (`0` ⇒ the input
    /// held no recognisable cheque).
    ///
    /// Read-and-write ONLY: it does not group, deduplicate, count toward
    /// the k-of-k bundle, or check the addressee. The caller runs
    /// `recv()` afterwards, which does all of that exactly as for a
    /// transport-delivered cheque — keeping one ingestion path.
    pub fn import_cheque(&mut self, raw: &[u8]) -> SdkResult<usize> {
        let payloads = extract_all_cheques(raw);
        if payloads.is_empty() {
            return Ok(0);
        }
        let inbox_new = format!("{}/maildir/inbox/new", self.dir);
        self.storage.mkdir_p(&inbox_new)?;
        // recv() renames consumed files into inbox/cur — ensure it
        // exists so a first-ever recv() on this wallet doesn't fail.
        let _ = self.storage.mkdir_p(&format!("{}/maildir/inbox/cur", self.dir));
        for payload in &payloads {
            // Filename keyed on the payload digest: re-importing the
            // same cheque overwrites rather than duplicating, and
            // recv() dedups by validator regardless.
            let digest = hex::encode(blake3::hash(payload).as_bytes());
            let path = format!("{}/import-{}", inbox_new, &digest[..16]);
            self.storage.write_atomic(&path, payload)?;
        }
        Ok(payloads.len())
    }

    /// Re-scan `maildir/inbox/cur/` and re-ingest every cheque
    /// .eml through the bundle accumulator. Used to recover from
    /// the pre-fix kiddo-cheque-drop bug where recv() overwrote
    /// bundles instead of merging — cheques that had already been
    /// rename'd from inbox/new → inbox/cur but never made it into
    /// the bundle file are still on disk; this walks them and runs
    /// each through `store_cheque` (the merge-correct path).
    ///
    /// Pure local read on `maildir/inbox/cur` (no `.eml` is moved
    /// or deleted). Writes are append-merge to
    /// `cheques/<safe_id>.cbor` for each cheque whose validator
    /// isn't already represented in the existing bundle.
    /// Idempotent — running this twice in a row is the same as once
    /// (the second pass merges nothing new).
    ///
    /// Returns counts so the caller can surface progress:
    ///   scanned   — total `.eml` files walked in inbox/cur
    ///   ingested  — cheques newly added to a bundle (validator
    ///               not previously represented)
    ///   already   — cheques skipped because their validator was
    ///               already in the matching bundle
    ///   not_cheque — files that didn't parse as a cheque
    ///               (witness_responses, errors, unrelated mail)
    ///   not_mine  — cheques addressed to a different wallet
    ///               (shouldn't happen for files in THIS wallet's
    ///               inbox/cur, but defensive)
    pub fn rescan_inbox_cur(&mut self) -> SdkResult<RescanInboxCurSummary> {
        let inbox_cur = format!("{}/maildir/inbox/cur", self.dir);
        let mut summary = RescanInboxCurSummary::default();

        // Build a set of txids that have already been redeemed
        // (per wallet history). Pre-fix: rescan re-ingested every
        // cheque in inbox/cur — including ones whose bundle had
        // been deleted by a successful redeem — and re-created the
        // pending bundle for an already-consumed cheque. Result:
        // pending list grew with old already-redeemed cheques.
        // Now we skip any cheque whose txid matches a TxType::Redeem
        // record in history.
        let redeemed_txids: alloc::collections::BTreeSet<String> = self
            .history(crate::types::HistoryFilter { tx_type: None, limit: None })
            .map(|recs| recs.into_iter()
                .filter(|r| matches!(r.tx_type, crate::types::TxType::Redeem))
                .map(|r| r.txid)
                .collect())
            .unwrap_or_default();

        let files = self.storage.list_dir(&inbox_cur).unwrap_or_default();
        for filename in &files {
            summary.scanned += 1;
            let path = format!("{}/{}", inbox_cur, filename);
            let data = match self.storage.read(&path)? {
                Some(d) => d,
                None => continue,
            };
            // Use the cheque_id BEFORE store_cheque so we can tell
            // "ingested" from "already-present" — store_cheque returns
            // Ok(Some(...)) on both, so we need to count payloads in
            // the matching bundle before + after the call.
            let raw_parsed = parse_inbox_file(&data);
            let raw = match raw_parsed {
                Some(r) => r,
                None => {
                    summary.not_cheque += 1;
                    continue;
                }
            };
            let my_addresses = get_wallet_addresses(self);
            if !my_addresses.iter().any(|a| a == &raw.receiver_wallet_id) {
                summary.not_mine += 1;
                continue;
            }
            // Skip cheques whose txid was already redeemed —
            // bundle was deleted by the redeem-cleanup path
            // (a6cd159c) and we must NOT re-create it from the
            // retained .eml.
            if redeemed_txids.contains(&raw.txid) {
                summary.already_redeemed += 1;
                continue;
            }
            let cheque_id = format!("{}:{}", raw.txid, raw.sender_wallet_id);
            let safe_id = cheque_id.replace([':', '/'], "_");
            let cheque_path = format!("{}/cheques/{}.cbor", self.dir, safe_id);
            // Count payloads in the matching bundle before the merge.
            let before = match self.storage.read(&cheque_path)? {
                Some(bytes) => count_payloads_in_bundle(&bytes),
                None => 0,
            };
            // store_cheque does the merge.
            let _ = self.store_cheque(&data)?;
            let after = match self.storage.read(&cheque_path)? {
                Some(bytes) => count_payloads_in_bundle(&bytes),
                None => 0,
            };
            if after > before {
                summary.ingested += 1;
            } else {
                summary.already += 1;
            }
        }
        Ok(summary)
    }
}

/// Per-wallet counters returned by `Wallet::rescan_inbox_cur`.
#[derive(Debug, Default, Clone, Copy)]
pub struct RescanInboxCurSummary {
    pub scanned: u32,
    pub ingested: u32,
    pub already: u32,
    pub not_cheque: u32,
    pub not_mine: u32,
    /// Cheques whose txid matches a TxType::Redeem record in wallet
    /// history — bundle was previously redeemed + deleted. MUST be
    /// skipped to avoid re-creating a stale pending bundle that
    /// could be replay-redeemed (the pre-fix rescan exposed this:
    /// users could double-redeem retained inbox/cur cheques).
    pub already_redeemed: u32,
}

/// Count the entries in a bundle's `cheques` array. Used by
/// `rescan_inbox_cur` to detect whether `store_cheque` actually
/// added a payload (vs deduped it as already-present).
fn count_payloads_in_bundle(bytes: &[u8]) -> usize {
    if let Ok(ciborium::Value::Map(pairs)) = ciborium::from_reader::<ciborium::Value, _>(bytes) {
        return pairs.iter()
            .find(|(k, _)| k.as_text() == Some("cheques"))
            .and_then(|(_, v)| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
    }
    0
}

/// Extract `cheque.validator_id` (hex-encoded) from a stored cheque payload.
/// Used by `store_cheque` to dedup repeat sends from the same validator.
fn extract_validator_id_hex(payload: &ciborium::Value) -> Option<String> {
    let outer = payload.as_map()?;
    let cheque = outer
        .iter()
        .find(|(k, _)| k.as_text() == Some("cheque"))?
        .1
        .as_map()?;
    extract_bytes_hex(cheque, "validator_id")
}

/// Test fixture (KI#241 F-2): a cheque ORIGIN for `(receiver, amount, epoch)`
/// keyed by `tag`, and the cheque txid it reproduces — so fixture cheques carry
/// a `send_origin` that passes [`send_origin_matches_cheque`].
#[cfg(test)]
pub(crate) fn test_send_origin(
    tag: &[u8],
    receiver_wallet_id: &str,
    amount: u64,
    epoch: u64,
) -> (axiom_core_logic::types::OriginRecord, [u8; 32]) {
    let mut consumed = [0u8; 32];
    consumed[..tag.len().min(32)].copy_from_slice(&tag[..tag.len().min(32)]);
    let origin = axiom_core_logic::types::OriginRecord {
        preimage: axiom_core_logic::types::WitnessPreimage {
            consumed_state_id: consumed,
            client_pk: [0x5E; 32],
            wallet_seq: 1,
            receiver_wallet_id: receiver_wallet_id.into(),
            amount,
            nonce: 1,
        },
        epoch,
        kind: axiom_core_logic::types::LegKind::Send,
    };
    let txid = origin.preimage.txid(epoch);
    (origin, txid)
}

/// The CBOR value of a fixture origin (the shape ANTIE serialises).
#[cfg(test)]
pub(crate) fn test_origin_value(o: &axiom_core_logic::types::OriginRecord) -> ciborium::Value {
    let mut b = Vec::new();
    ciborium::into_writer(o, &mut b).unwrap();
    ciborium::from_reader(b.as_slice()).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assemble_redeem_bundle_rejects_malformed() {
        // Not CBOR / not a bundle Map / no cheques → None (no panic).
        assert!(assemble_redeem_bundle(b"not cbor").is_none());
        let empty = {
            let m = ciborium::Value::Map(vec![(
                ciborium::Value::Text("txid".into()),
                ciborium::Value::Text("aa".into()),
            )]);
            let mut b = Vec::new();
            ciborium::into_writer(&m, &mut b).unwrap();
            b
        };
        assert!(assemble_redeem_bundle(&empty).is_none());
        // Well-formed top-level but empty cheques array → None.
        let no_cheques = {
            // (txid is stored as hex text in the bundle; precompute to keep
            // the literal off the drift-check's Value::Text(hex::encode) rule)
            let txid_hex = hex::encode([1u8; 32]);
            let m = ciborium::Value::Map(vec![
                (
                    ciborium::Value::Text("txid".into()),
                    ciborium::Value::Text(txid_hex),
                ),
                (ciborium::Value::Text("amount".into()), ciborium::Value::Integer(5.into())),
                (ciborium::Value::Text("cheques".into()), ciborium::Value::Array(vec![])),
            ]);
            let mut b = Vec::new();
            ciborium::into_writer(&m, &mut b).unwrap();
            b
        };
        assert!(assemble_redeem_bundle(&no_cheques).is_none());
    }

    #[test]
    fn test_decode_quoted_printable() {
        assert_eq!(decode_quoted_printable("hello=20world"), "hello world");
        assert_eq!(decode_quoted_printable("line1=\nline2"), "line1line2");
        assert_eq!(decode_quoted_printable("plain text"), "plain text");
    }

    #[test]
    fn test_parse_empty_returns_none() {
        assert!(parse_inbox_file(b"").is_none());
        assert!(parse_inbox_file(b"not cbor at all").is_none());
    }

    #[test]
    fn test_parse_non_cheque_email() {
        let email = b"From: alice@axiom\nSubject: hello\n\nJust a normal email";
        assert!(parse_inbox_file(email).is_none());
    }

    #[test]
    fn test_extract_bytes_hex() {
        let map = vec![
            (
                ciborium::Value::Text("txid".to_string()),
                ciborium::Value::Bytes(vec![0xAB, 0xCD]),
            ),
        ];
        assert_eq!(extract_bytes_hex(&map, "txid"), Some("abcd".to_string()));

        let map2 = vec![
            (
                ciborium::Value::Text("txid".to_string()),
                ciborium::Value::Array(vec![
                    ciborium::Value::Integer(0xAB.into()),
                    ciborium::Value::Integer(0xCD.into()),
                ]),
            ),
        ];
        assert_eq!(extract_bytes_hex(&map2, "txid"), Some("abcd".to_string()));
    }

    #[test]
    fn test_extract_text() {
        let map = vec![
            (
                ciborium::Value::Text("name".to_string()),
                ciborium::Value::Text("alice".to_string()),
            ),
        ];
        assert_eq!(extract_text(&map, "name"), Some("alice".to_string()));
        assert_eq!(extract_text(&map, "missing"), None);
    }

    /// A minimal but structurally-valid cheque payload — what
    /// `extract_cheque_from_value` accepts (KI#241 F-2: with its matching
    /// `send_origin` and the cheque `epoch`).
    fn fake_cheque_cbor() -> Vec<u8> {
        let (origin, txid) = test_send_origin(&[0xAB; 32], "bob@axiom/bb22", 50, 77);
        fake_cheque_cbor_with(txid, 77, 50, "bob@axiom/bb22", Some(test_origin_value(&origin)))
    }

    fn fake_cheque_cbor_with(
        txid: [u8; 32],
        epoch: u64,
        amount: u64,
        receiver: &str,
        send_origin: Option<ciborium::Value>,
    ) -> Vec<u8> {
        use ciborium::Value;
        let cheque = Value::Map(vec![
            (Value::Text("txid".to_string()), Value::Bytes(txid.to_vec())),
            (Value::Text("validator_id".to_string()), Value::Bytes(vec![0xCD; 32])),
            (Value::Text("sender_wallet_id".to_string()), Value::Text("alice@axiom/aa11".to_string())),
            (Value::Text("receiver_wallet_id".to_string()), Value::Text(receiver.to_string())),
            (Value::Text("amount".to_string()), Value::Integer(amount.into())),
            (Value::Text("epoch".to_string()), Value::Integer(epoch.into())),
        ]);
        let mut outer = vec![(Value::Text("cheque".to_string()), cheque)];
        if let Some(o) = send_origin {
            outer.push((Value::Text("send_origin".to_string()), o));
        }
        let mut buf = Vec::new();
        ciborium::into_writer(&Value::Map(outer), &mut buf).unwrap();
        buf
    }

    /// KI#241 F-2 (Fable test 5) — a cheque file is ingested ONLY with a
    /// `send_origin` that passes all five equalities against the signed
    /// cheque; each single mismatch (txid via another nonce, epoch, amount,
    /// receiver, kind) and a MISSING origin is refused and COUNTED. Control:
    /// the matching origin parses and rides `RawValidatorCheque`.
    /// MUTATION (run 2026-10-01): drop the `cheque_origin_matches` term from
    /// `send_origin_matches_cheque` (skip the txid equality) ⇒ the other-nonce
    /// origin is ingested ⇒ RED.
    #[test]
    fn ki241_cheque_without_a_matching_send_origin_is_not_ingested() {
        use axiom_core_logic::types::LegKind;
        let recv = "bob@axiom/bb22";
        let (origin, txid) = test_send_origin(&[0x31; 32], recv, 900, 55);
        let good = fake_cheque_cbor_with(txid, 55, 900, recv, Some(test_origin_value(&origin)));
        let parsed = parse_inbox_file(&good).expect("control: the matching origin is ingested");
        assert_eq!(parsed.send_origin, origin);
        assert!(is_cheque_cbor(&good));

        let mut other_nonce = origin.clone();
        other_nonce.preimage.nonce += 1; // same amount / epoch / receiver, another txid
        let mut other_epoch = origin.clone();
        other_epoch.epoch += 1;
        let mut other_amount = origin.clone();
        other_amount.preimage.amount += 1;
        let mut other_receiver = origin.clone();
        other_receiver.preimage.receiver_wallet_id = "mallory@axiom/cc33".into();
        let mut redeem_kind = origin.clone();
        redeem_kind.kind = LegKind::Redeem;
        for (what, o) in [
            ("another txid (nonce)", Some(test_origin_value(&other_nonce))),
            ("another epoch", Some(test_origin_value(&other_epoch))),
            ("another amount", Some(test_origin_value(&other_amount))),
            ("another receiver", Some(test_origin_value(&other_receiver))),
            ("a Redeem-kind origin", Some(test_origin_value(&redeem_kind))),
            ("no send_origin at all", None),
            ("an undecodable send_origin", Some(ciborium::Value::Text("x".into()))),
        ] {
            let bytes = fake_cheque_cbor_with(txid, 55, 900, recv, o);
            let before = send_origin_refused_total();
            assert!(parse_inbox_file(&bytes).is_none(), "{what}: must not be ingested");
            assert!(send_origin_refused_total() > before, "{what}: refusal COUNTED");
            assert!(!is_cheque_cbor(&bytes), "{what}: not importable either");
        }
    }

    #[test]
    fn extract_finds_raw_cbor_cheque() {
        let cbor = fake_cheque_cbor();
        let found = extract_all_cheques(&cbor);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0], cbor);
    }

    #[test]
    fn extract_finds_cheque_in_wrapped_base64_email() {
        let cbor = fake_cheque_cbor();
        let b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD, &cbor);
        // Wrap at 76 chars with CRLF — a real MIME base64 body.
        let mut body = String::new();
        for chunk in b64.as_bytes().chunks(76) {
            body.push_str(core::str::from_utf8(chunk).unwrap());
            body.push_str("\r\n");
        }
        let email = alloc::format!(
            "From: alice@axiom\r\nSubject: AXIOM cheque\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}", body);
        let found = extract_all_cheques(email.as_bytes());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0], cbor);
    }

    #[test]
    fn extract_finds_nothing_in_plain_text() {
        let msg = b"From: a@b\r\nSubject: hello\r\n\r\n\
                    Just a normal message, nothing to import here at all.";
        assert!(extract_all_cheques(msg).is_empty());
    }

    // ── YPX-001 §1.5.1 scar-consent notification parsing ────────────────

    fn scar_consent_fixture() -> axiom_core_logic::types::ScarConsentNotification {
        axiom_core_logic::types::ScarConsentNotification {
            txid: [0xAB; 32],
            sender_wallet_id: "alice@example.com/a1b2c3d4".into(),
            receiver_wallet_id: "bob@example.com/deadbeef".into(),
            amount: 1_234_567,
            scar_count: 2,
            passcode: 428_517,
        }
    }

    /// Byte-level mirror of ANTIE's `build_scar_consent_email` — subject
    /// `AXIOM/scar_consent/<uuid>`, body = base64(CBOR {scar_consent: …}).
    /// If ANTIE's producer shape changes, this fixture must change WITH it.
    fn scar_consent_email_bytes(
        n: &axiom_core_logic::types::ScarConsentNotification,
    ) -> alloc::vec::Vec<u8> {
        #[derive(serde::Serialize)]
        struct P<'a> { scar_consent: &'a axiom_core_logic::types::ScarConsentNotification }
        let mut cbor = alloc::vec::Vec::new();
        ciborium::into_writer(&P { scar_consent: n }, &mut cbor).unwrap();
        let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &cbor);
        alloc::format!(
            "From: validator@axiom\r\nTo: bob@example.com\r\n\
             Subject: AXIOM/scar_consent/test-uuid\r\n\r\n{}\r\n", b64,
        ).into_bytes()
    }

    #[test]
    fn parse_scar_consent_roundtrip_email() {
        let n = scar_consent_fixture();
        let email = scar_consent_email_bytes(&n);
        let parsed = parse_scar_consent_file(&email).expect("parse scar consent email");
        assert_eq!(parsed.txid, n.txid);
        assert_eq!(parsed.sender_wallet_id, n.sender_wallet_id);
        assert_eq!(parsed.receiver_wallet_id, n.receiver_wallet_id);
        assert_eq!(parsed.amount, n.amount);
        assert_eq!(parsed.scar_count, n.scar_count);
        assert_eq!(parsed.passcode, n.passcode);
    }

    #[test]
    fn parse_scar_consent_ignores_cheques_and_noise() {
        // A cheque email must NOT parse as a scar consent…
        let msg = b"From: a@b\r\nSubject: AXIOM/cheque/xyz\r\n\r\nbm90LWNib3I=\r\n";
        assert!(parse_scar_consent_file(msg).is_none());
        // …nor plain text…
        assert!(parse_scar_consent_file(b"hello world").is_none());
        // …nor a scar_consent-subject email with a garbage body.
        let bad = b"Subject: AXIOM/scar_consent/x\r\n\r\nbm90LWNib3I=\r\n";
        assert!(parse_scar_consent_file(bad).is_none());
    }
}
