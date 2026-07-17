//! Runtime cache of validator hints learned from responses.
//!
//! Lambda's VSP (`validator_status`) and most other response payloads
//! carry a `validator_hints` array (YP §27.5 organic discovery). The SDK
//! merges those into a persistent cache so the UI can show the live
//! carrier set per validator without the wallet having to re-poll
//! every launch.
//!
//! Storage: CBOR file at `<wallet.dir()>/cache/validator_hints.vsp`.
//! Best-effort — load failures return an empty cache rather than an
//! error (the cache is an enrichment layer, not authoritative state).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::errors::SdkResult;
use crate::traits::Storage;

/// Hard prune horizon — entries observed longer ago than this are
/// dropped on save. 7 days. UI may consider entries older than 24h as
/// "stale" but they remain in the cache until the hard horizon.
pub const HARD_TTL_SECS: u64 = 7 * 24 * 60 * 60;

/// Soft staleness horizon — UI hint. 24h.
pub const SOFT_TTL_SECS: u64 = 24 * 60 * 60;

/// Maximum cached entries. When exceeded, oldest-`observed_at` entries
/// are evicted on save until size <= cap.
pub const CACHE_CAP: usize = 200;

/// One cached validator hint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedHint {
    /// Hex-encoded validator_id (BLAKE3(sphincs_pk)), lowercase.
    pub validator_id: String,
    /// Validator display name (operator-chosen, free-form).
    pub name: String,
    /// The validator's Ed25519 identity pubkey — the UMP transport-seal
    /// key (Ed25519 → X25519). `None` if the emitting validator's hint
    /// omitted it (Plain-envelope fallback, mirrors validators.list).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_pk: Option<[u8; 32]>,
    /// Carrier URIs in YP §26.9.3 form, ordered by preference.
    pub carriers: Vec<String>,
    /// Optional proof capability tag ("zkp" / "dmap" / "ark").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_cap: Option<String>,
    /// Validator-reported last_seen tick (per the YP hint shape).
    #[serde(default)]
    pub last_seen: u64,
    /// Unix seconds at which this client observed the hint. Used for
    /// prune decisions (oldest-`observed_at` eviction). NOT the
    /// UI "last seen" — being listed in a peer's `validator_hints`
    /// array is mere discovery, not contact.
    pub observed_at: u64,
    /// Unix seconds of the last successful witness round this
    /// validator took part in (returned a witness signature). 0 =
    /// never. This is the UI's "last seen": only a validator the
    /// wallet actually transacted with counts as seen — a hint
    /// merely discovered through gossip does not.
    #[serde(default)]
    pub last_witnessed_at: u64,
    /// Operator's encryption public key (PGP/GPG armoured block, or
    /// base64), carried alongside the carrier URIs so a freshly
    /// discovered validator can be encrypted-to without a separate
    /// VSP round. Empty = no encryption advertised.
    #[serde(default)]
    pub encryption_public_key: String,
    /// Encryption scheme tag ("PGP" / "GPG" / "none" / …) matching the
    /// operator's `supported_encryption`. Empty = unknown.
    #[serde(default)]
    pub supported_encryption: String,
}

impl CachedHint {
    /// The `host:port` of this validator's TOT intake, if it advertises a
    /// `tot:` carrier. The WASM client reaches every validator through TOT
    /// (`/intake` + `/nabla/<n>` tunnel) — see
    /// `docs/AXIOM_DESIGN_WasmClient.md` §3.
    pub fn tot_endpoint(&self) -> Option<String> {
        self.carriers
            .iter()
            .find_map(|u| carrier_value(u, "tot"))
            .map(|s| s.to_string())
    }

    /// True iff this validator advertises a `tot:` carrier.
    pub fn has_tot(&self) -> bool {
        has_tot_carrier(&self.carriers)
    }
}

/// Persistent cache of validator hints keyed by lowercase hex
/// validator_id.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ValidatorHintsCache {
    #[serde(default)]
    pub entries: BTreeMap<String, CachedHint>,
}

impl ValidatorHintsCache {
    /// Load the cache from disk. Returns an empty cache if the file is
    /// missing or unreadable — the cache is best-effort. Pre-existing
    /// entries with non-hex keys (email-shaped from the validators
    /// whose TOML wasn't yet emitting a real `validator_id`) are left
    /// in place so the UI still surfaces them; they'll age out via
    /// TTL and any fresh observation from the same validator goes
    /// through the strict-id `merge` / `parse_one_hint` path with the
    /// proper hex key. The security barrier is at the WRITE boundary,
    /// not the read.
    pub fn load<S: Storage>(storage: &S, path: &str) -> Self {
        let bytes = match storage.read(path) {
            Ok(Some(b)) => b,
            _ => return Self::default(),
        };
        ciborium::from_reader(bytes.as_slice()).unwrap_or_default()
    }

    /// Save the cache to disk, pruning expired entries and capping size
    /// first. Atomic via `Storage::write_atomic`.
    pub fn save<S: Storage>(&mut self, storage: &S, path: &str, now: u64) -> SdkResult<()> {
        self.prune_and_cap(now);
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf).map_err(|e| {
            crate::errors::SdkError::fatal(
                crate::errors::ErrorCode::InternalError,
                alloc::format!("validator hints cache serialize: {}", e),
            )
        })?;
        storage.write_atomic(path, &buf)?;
        Ok(())
    }

    /// Insert or refresh a hint. `observed_at` is set to `now`.
    ///
    /// **Strict id-keying**: a hint with a `validator_id` that isn't a
    /// 64-char lowercase hex string is silently dropped. Per Yellow Paper
    /// §27.5 + `core/logic/src/crypto.rs::compute_validator_id`, the
    /// field IS `blake3(sphincs_pk)` — historical entries keyed by email
    /// (e.g. `"alpha@axiom"`) were the result of mirror-struct drift in
    /// the wire `axiom_core_logic::types::ValidatorHint` docstring; they
    /// must not pollute the cache and should never survive a save/load
    /// cycle.
    pub fn merge(&mut self, hint: CachedHint, now: u64) {
        let mut h = hint;
        h.observed_at = now;
        h.validator_id = h.validator_id.to_ascii_lowercase();
        if !is_hex32(&h.validator_id) {
            // Drop non-hex keys at the boundary instead of letting them
            // shadow the legitimate hex entry. The fix for the source
            // (Lambda emitting "name@host/hex" strings as validator_id)
            // is a separate Core/Lambda commit; here we just refuse to
            // store the malformed shape.
            return;
        }
        // Carry forward our successful-contact timestamp: a freshly
        // discovered hint arrives with `last_witnessed_at: 0` and
        // must not erase a real prior witness contact.
        //
        // Same no-clobber-on-empty rule for the encryption fields,
        // mirroring Lambda's `storage::add_hint` (CASE WHEN empty THEN
        // existing): a relayed hint may carry them blank because the
        // relaying wallet never captured them — that must not erase a
        // key we already learned from the validator directly.
        if let Some(existing) = self.entries.get(&h.validator_id) {
            h.last_witnessed_at = h.last_witnessed_at.max(existing.last_witnessed_at);
            if h.encryption_public_key.is_empty() {
                h.encryption_public_key = existing.encryption_public_key.clone();
            }
            if h.supported_encryption.is_empty() {
                h.supported_encryption = existing.supported_encryption.clone();
            }
        }
        self.entries.insert(h.validator_id.clone(), h);
    }

    /// Record a successful witness contact with the validator identified
    /// by `validator_id` (`blake3(sphincs_pk)`) — stamps
    /// `last_witnessed_at = now`. Returns `true` if a matching entry was
    /// found and updated. Entries are looked up by hex-encoded id
    /// (the wire-format `axiom_core_logic::types::ValidatorHint.validator_id`
    /// is currently a `String`; once Linux retypes it to `[u8;32]` this
    /// can become a direct compare).
    pub fn note_witnessed(&mut self, validator_id: &[u8; 32], now: u64) -> bool {
        let id_hex = hex::encode(validator_id).to_string();
        for h in self.entries.values_mut() {
            if h.validator_id.eq_ignore_ascii_case(&id_hex) {
                h.last_witnessed_at = now;
                return true;
            }
        }
        false
    }

    /// Drop entries older than `HARD_TTL_SECS`, then cap to `CACHE_CAP`
    /// by evicting oldest `observed_at` entries.
    pub fn prune_and_cap(&mut self, now: u64) {
        let cutoff = now.saturating_sub(HARD_TTL_SECS);
        self.entries.retain(|_, h| h.observed_at >= cutoff);
        if self.entries.len() > CACHE_CAP {
            let mut by_age: Vec<(String, u64)> = self
                .entries
                .iter()
                .map(|(k, h)| (k.clone(), h.observed_at))
                .collect();
            by_age.sort_by_key(|(_, ts)| *ts);
            let drop_n = self.entries.len() - CACHE_CAP;
            for (id, _) in by_age.iter().take(drop_n) {
                self.entries.remove(id);
            }
        }
    }

    /// All cached validators that advertise a TOT carrier, sorted by name
    /// for stable selection. **The WASM client picks ONLY from this set**:
    /// the browser cannot speak SMTP or open raw TCP, so a validator that
    /// does not advertise `tot:` is never a candidate and there is NO email
    /// fallback (`docs/AXIOM_DESIGN_WasmClient.md` §3.1). Callers that can't
    /// assemble their required k from this list must fail loudly rather
    /// than degrade to email.
    pub fn tot_validators(&self) -> Vec<CachedHint> {
        let mut out: Vec<CachedHint> = self
            .entries
            .values()
            .filter(|h| h.has_tot())
            .cloned()
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Render the cache as a vector sorted by name for stable UI
    /// display.
    pub fn snapshot(&self) -> Vec<CachedHint> {
        let mut out: Vec<CachedHint> = self.entries.values().cloned().collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Lookup by case-insensitive name match. First match wins.
    pub fn find_by_name(&self, name: &str) -> Option<&CachedHint> {
        let needle = name.to_ascii_lowercase();
        self.entries
            .values()
            .find(|h| h.name.to_ascii_lowercase() == needle)
    }

    /// Parse `validator_hints` out of a CBOR response and merge each
    /// well-formed entry. Malformed entries are skipped silently —
    /// this is an enrichment layer, not a protocol gate. Returns the
    /// number of entries that were merged.
    pub fn ingest_from_response(&mut self, response: &ciborium::Value, now: u64) -> usize {
        let map = match response {
            ciborium::Value::Map(pairs) => pairs,
            _ => return 0,
        };
        let hints_array = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("validator_hints"))
            .and_then(|(_, v)| match v {
                ciborium::Value::Array(items) => Some(items),
                _ => None,
            });
        let Some(items) = hints_array else {
            return 0;
        };
        let mut merged = 0usize;
        for entry in items {
            if let Some(hint) = parse_one_hint(entry) {
                self.merge(hint, now);
                merged += 1;
            }
        }
        merged
    }

    /// Cross-check the discovery `ed25519_pk` of cached validators
    /// against the authoritative key in Core-verified VBCs.
    ///
    /// `prev_receipts` are CBOR-encoded `Receipt`s that have ALREADY
    /// passed Core's RULE FACT-1b — they were shipped as `prev_receipts`
    /// on a transaction Core accepted, so their witness `vbc_bundle`s
    /// are Core-verified. A freshly-minted receipt's vbc_bundles are
    /// NOT yet verified — never pass one here.
    ///
    /// For each witness signature carrying a VBC, the VBC's
    /// `subject_pubkey_ed25519` is the validator's authoritative
    /// transport key. For the matching `CachedHint`: adopt it when the
    /// discovery key was absent, or replace it (and report it) when the
    /// discovery key disagrees — a stale or hostile discovery entry.
    ///
    /// No cryptography is performed here — the VBC was already verified
    /// by Core; this is a plain byte-equality reconcile. Validators with
    /// no `CachedHint` are left untouched (this enriches existing
    /// discovery entries, it does not mint them).
    pub fn cross_check_vbc_keys(&mut self, prev_receipts: &[Vec<u8>]) -> VbcCrossCheckResult {
        self.apply_vbc_keys(&harvest_vbc_keys(prev_receipts))
    }

    /// Reconcile harvested `(validator_id_hex, ed25519_pk)` pairs into
    /// the cache — the byte-equality half of `cross_check_vbc_keys`,
    /// split out so it is testable without building a `Receipt`.
    pub fn apply_vbc_keys(&mut self, keys: &[(String, [u8; 32])]) -> VbcCrossCheckResult {
        let mut result = VbcCrossCheckResult::default();
        for (vid, vbc_key) in keys {
            let Some(hint) = self.entries.get_mut(vid) else { continue };
            match hint.ed25519_pk {
                None => {
                    hint.ed25519_pk = Some(*vbc_key);
                    result.adopted.push(vid.clone());
                }
                Some(existing) if existing != *vbc_key => {
                    hint.ed25519_pk = Some(*vbc_key);
                    result.replaced.push(vid.clone());
                }
                Some(_) => {}
            }
        }
        result
    }
}

/// Outcome of `ValidatorHintsCache::cross_check_vbc_keys`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VbcCrossCheckResult {
    /// validator_ids (hex) whose discovery key was absent and adopted
    /// the Core-verified VBC key.
    pub adopted: Vec<String>,
    /// validator_ids (hex) whose discovery key DISAGREED with the
    /// Core-verified VBC and was replaced — a stale/hostile entry.
    pub replaced: Vec<String>,
}

/// Decode CBOR `prev_receipts` and harvest `(validator_id_hex,
/// subject_pubkey_ed25519)` from every witness signature carrying a
/// `vbc_bundle`. Best-effort: an undecodable receipt, or a VBC subject
/// key that is not 32 bytes, is skipped — this is a hardening pass, not
/// a protocol gate.
fn harvest_vbc_keys(prev_receipts: &[Vec<u8>]) -> Vec<(String, [u8; 32])> {
    let mut out = Vec::new();
    for bytes in prev_receipts {
        let receipt: axiom_core_logic::types::Receipt =
            match ciborium::from_reader(bytes.as_slice()) {
                Ok(r) => r,
                Err(_) => continue,
            };
        for ws in &receipt.witness_sigs {
            let Some(bundle) = &ws.vbc_bundle else { continue };
            let subject = bundle.target_vbc.subject_pubkey_ed25519.as_slice();
            if let Ok(key) = <[u8; 32]>::try_from(subject) {
                out.push((hex_lower(&ws.validator_id), key));
            }
        }
    }
    out
}

/// Lowercase-hex encode — matches the `validator_id` key format used
/// by `CachedHint` ("hex-encoded validator_id, lowercase").
fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        s.push(char::from_digit((b & 0x0f) as u32, 16).unwrap());
    }
    s
}

/// Strict 64-char-lowercase-hex check. The cache key is
/// `hex(blake3(sphincs_pk))` per YP §27.5 + `crypto::compute_validator_id`.
/// Any other shape (email, "name@host/hex", uppercase, padded) is treated
/// as malformed and dropped at load/merge time.
fn is_hex32(s: &str) -> bool {
    s.len() == 64
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Pull one CachedHint out of a CBOR Map. Returns None on any missing
/// or wrong-typed required field, or if the carrier list lacks an
/// `email:`/`mailto:` entry. `proof_cap` and `last_seen` are optional.
///
/// **Email carrier is mandatory.** Per protocol, every validator MUST
/// be reachable via email (the default carrier) — a hint that
/// advertises only `tcp:`, `fatmama:`, or similar is malformed and
/// dropped at ingest so the cache never surfaces it to the UI. This is
/// not UX gating; it's enforcement of the protocol rule that email is
/// the floor for validator reachability.
fn parse_one_hint(value: &ciborium::Value) -> Option<CachedHint> {
    let pairs = match value {
        ciborium::Value::Map(p) => p,
        _ => return None,
    };
    let mut validator_id: Option<String> = None;
    let mut name: Option<String> = None;
    let mut ed25519_pk: Option<[u8; 32]> = None;
    let mut carriers: Option<Vec<String>> = None;
    let mut proof_cap: Option<String> = None;
    let mut last_seen: Option<u64> = None;
    let mut encryption_public_key: Option<String> = None;
    let mut supported_encryption: Option<String> = None;
    for (k, v) in pairs {
        let key = match k.as_text() {
            Some(s) => s,
            None => continue,
        };
        match key {
            "validator_id" => {
                if let ciborium::Value::Text(s) = v {
                    validator_id = Some(s.clone());
                }
            }
            "name" => {
                if let ciborium::Value::Text(s) = v {
                    name = Some(s.clone());
                }
            }
            "carriers" => {
                if let ciborium::Value::Array(items) = v {
                    let mut out = Vec::with_capacity(items.len());
                    for item in items {
                        if let ciborium::Value::Text(s) = item {
                            out.push(s.clone());
                        }
                    }
                    carriers = Some(out);
                }
            }
            "ed25519_pk" => {
                // Optional — a hint may omit it (Plain-envelope path).
                if let ciborium::Value::Bytes(b) = v {
                    if let Ok(arr) = <[u8; 32]>::try_from(b.as_slice()) {
                        ed25519_pk = Some(arr);
                    }
                }
            }
            "proof_cap" => {
                if let ciborium::Value::Text(s) = v {
                    proof_cap = Some(s.clone());
                }
            }
            "last_seen" => {
                if let ciborium::Value::Integer(i) = v {
                    // CBOR integer; reject if negative or out of u64 range.
                    if let Ok(n) = u64::try_from(*i) {
                        last_seen = Some(n);
                    }
                }
            }
            "encryption_public_key" => {
                if let ciborium::Value::Text(s) = v {
                    encryption_public_key = Some(s.clone());
                }
            }
            "supported_encryption" => {
                if let ciborium::Value::Text(s) = v {
                    supported_encryption = Some(s.clone());
                }
            }
            _ => {}
        }
    }
    let carriers = carriers.unwrap_or_default();
    // Strict acceptance — drop a hint at ingest if it can't pass the
    // security floor below, so nothing wrong-shaped ever reaches disk
    // or the UI. Each gate is a YP-mandated invariant; an incoming
    // hint that fails any of them is either malformed (wire-encoder
    // bug) or hostile (peer relaying a poisoned entry).
    //
    // - `validator_id` must be 64-char lowercase hex
    //   (`hex(blake3(sphincs_pk))` per YP §27.5 +
    //   `crypto::compute_validator_id`). Email-shaped or arbitrary
    //   strings would key the cache under whatever the relay sent,
    //   letting a peer overwrite a legitimate entry with malformed
    //   data. Reject up-front so the merge path never sees it.
    // - `name` must be present and non-empty (UI floor).
    // - `carriers` must include an `email:` URI (YP reachability
    //   floor — every validator is reachable via email by definition).
    let validator_id = validator_id?.to_ascii_lowercase();
    if !is_hex32(&validator_id) {
        return None;
    }
    let name = name?;
    if name.is_empty() {
        return None;
    }
    if !has_email_carrier(&carriers) {
        return None;
    }
    Some(CachedHint {
        validator_id,
        name,
        ed25519_pk,
        carriers,
        proof_cap,
        last_seen: last_seen.unwrap_or(0),
        observed_at: 0,
        last_witnessed_at: 0,
        encryption_public_key: encryption_public_key.unwrap_or_default(),
        supported_encryption: supported_encryption.unwrap_or_default(),
    })
}

/// True iff `carriers` contains at least one URI with the `email:`
/// scheme. YP §26.9.3 also lists `mailto:` as an alias, but this SDK
/// deliberately rejects it — `email:` is the only accepted form so
/// no code path can branch on / accidentally consume a mailto URL.
/// (If the YP ever clarifies that mailto: callers exist in
/// production, this gate widens — until then, single form.)
fn has_email_carrier(carriers: &[String]) -> bool {
    carriers.iter().any(|uri| uri.starts_with("email:"))
}

/// Extract the value of a `scheme:` carrier URI, case-insensitive on the
/// scheme and tolerant of surrounding whitespace (seed lists are
/// comma-space joined). `carrier_value("tot:host:7400", "tot")` →
/// `Some("host:7400")`.
fn carrier_value<'a>(uri: &'a str, scheme: &str) -> Option<&'a str> {
    let (s, rest) = uri.trim().split_once(':')?;
    if s.eq_ignore_ascii_case(scheme) {
        Some(rest.trim())
    } else {
        None
    }
}

/// True iff `carriers` advertises a `tot:` carrier. The WASM client's
/// reachability floor (it has no email/SMTP or raw-TCP path) — see
/// `docs/AXIOM_DESIGN_WasmClient.md` §3.1.
pub fn has_tot_carrier(carriers: &[String]) -> bool {
    carriers.iter().any(|u| carrier_value(u, "tot").is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::RefCell;

    struct MemStorage {
        files: RefCell<BTreeMap<String, Vec<u8>>>,
    }
    impl MemStorage {
        fn new() -> Self { Self { files: RefCell::new(BTreeMap::new()) } }
    }
    impl Storage for MemStorage {
        fn read(&self, path: &str) -> SdkResult<Option<Vec<u8>>> {
            Ok(self.files.borrow().get(path).cloned())
        }
        fn write_atomic(&self, path: &str, data: &[u8]) -> SdkResult<()> {
            self.files.borrow_mut().insert(path.to_string(), data.to_vec());
            Ok(())
        }
        fn list_dir(&self, _: &str) -> SdkResult<Vec<String>> { Ok(Vec::new()) }
        fn rename(&self, _: &str, _: &str) -> SdkResult<()> { Ok(()) }
        fn mkdir_p(&self, _: &str) -> SdkResult<()> { Ok(()) }
        fn remove(&self, _: &str) -> SdkResult<()> { Ok(()) }
    }

    /// Test helper: expand a short hex stub (e.g. "aa", "11") into a
    /// 64-char lowercase hex string by right-padding with '0'. Lets
    /// fixtures keep their compact identifiers while still satisfying
    /// the strict `is_hex32` gate the runtime enforces.
    fn hex64(stub: &str) -> String {
        let lower = stub.to_ascii_lowercase();
        let mut out = String::with_capacity(64);
        out.push_str(&lower);
        while out.len() < 64 {
            out.push('0');
        }
        out
    }

    fn mk_hint(id: &str, name: &str, observed_at: u64) -> CachedHint {
        CachedHint {
            validator_id: hex64(id),
            name: name.to_string(),
            ed25519_pk: None,
            carriers: alloc::vec!["email:alpha@axiom".to_string()],
            proof_cap: Some("dmap".to_string()),
            last_seen: 1,
            observed_at,
            last_witnessed_at: 0,
            encryption_public_key: String::new(),
            supported_encryption: String::new(),
        }
    }

    #[test]
    fn merge_inserts_and_replaces() {
        let mut c = ValidatorHintsCache::default();
        c.merge(mk_hint("AA", "alpha", 100), 100);
        assert_eq!(c.entries.len(), 1);
        assert!(c.entries.contains_key(&hex64("aa")));
        // Replace with newer observation
        c.merge(mk_hint("AA", "alpha-renamed", 200), 200);
        assert_eq!(c.entries.len(), 1);
        assert_eq!(c.entries[&hex64("aa")].name, "alpha-renamed");
    }

    #[test]
    fn save_load_roundtrip() {
        let storage = MemStorage::new();
        let mut c = ValidatorHintsCache::default();
        c.merge(mk_hint("11", "alpha", 100), 100);
        c.merge(mk_hint("22", "beta", 100), 100);
        c.save(&storage, "/cache/h.cbor", 100).unwrap();
        let loaded = ValidatorHintsCache::load(&storage, "/cache/h.cbor");
        assert_eq!(loaded.entries.len(), 2);
        assert_eq!(loaded.entries[&hex64("11")].name, "alpha");
    }

    #[test]
    fn load_missing_returns_empty() {
        let storage = MemStorage::new();
        let loaded = ValidatorHintsCache::load(&storage, "/missing.cbor");
        assert!(loaded.entries.is_empty());
    }

    #[test]
    fn load_corrupt_returns_empty() {
        let storage = MemStorage::new();
        storage.write_atomic("/cache/h.cbor", b"not cbor at all").unwrap();
        let loaded = ValidatorHintsCache::load(&storage, "/cache/h.cbor");
        assert!(loaded.entries.is_empty());
    }

    #[test]
    fn prune_drops_old_entries() {
        let mut c = ValidatorHintsCache::default();
        let now = 10_000_000;
        // Recent: kept
        c.merge(mk_hint("11", "alpha", now - 60), now - 60);
        // Older than HARD_TTL: dropped
        c.merge(mk_hint("22", "beta", now - HARD_TTL_SECS - 1), now - HARD_TTL_SECS - 1);
        c.prune_and_cap(now);
        assert_eq!(c.entries.len(), 1);
        assert!(c.entries.contains_key(&hex64("11")));
    }

    #[test]
    fn cap_evicts_oldest_when_over_limit() {
        let mut c = ValidatorHintsCache::default();
        let now = 10_000_000;
        for i in 0..(CACHE_CAP + 5) {
            let id = alloc::format!("{:02x}", i);
            let obs = now - (CACHE_CAP + 5 - i) as u64;
            c.merge(mk_hint(&id, &alloc::format!("v{}", i), obs), obs);
        }
        c.prune_and_cap(now);
        assert_eq!(c.entries.len(), CACHE_CAP);
        // The 5 oldest should be gone — they were inserted first with the
        // lowest observed_at values.
        assert!(!c.entries.contains_key(&hex64("00")));
        assert!(!c.entries.contains_key(&hex64("04")));
        assert!(c.entries.contains_key(&hex64("05")));
    }

    #[test]
    fn snapshot_sorts_by_name() {
        let mut c = ValidatorHintsCache::default();
        c.merge(mk_hint("11", "zeta", 100), 100);
        c.merge(mk_hint("22", "alpha", 100), 100);
        c.merge(mk_hint("33", "beta", 100), 100);
        let snap = c.snapshot();
        let names: Vec<&str> = snap.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(names, alloc::vec!["alpha", "beta", "zeta"]);
    }

    #[test]
    fn find_by_name_is_case_insensitive() {
        let mut c = ValidatorHintsCache::default();
        c.merge(mk_hint("11", "Alpha", 100), 100);
        assert!(c.find_by_name("alpha").is_some());
        assert!(c.find_by_name("ALPHA").is_some());
        assert!(c.find_by_name("beta").is_none());
    }

    #[test]
    fn apply_vbc_keys_adopts_replaces_and_ignores() {
        let mk = |id: &str, pk: Option<[u8; 32]>| CachedHint {
            validator_id: hex64(id),
            name: id.to_string(),
            ed25519_pk: pk,
            carriers: Vec::new(),
            proof_cap: None,
            last_seen: 0,
            observed_at: 0,
            last_witnessed_at: 0,
            encryption_public_key: String::new(),
            supported_encryption: String::new(),
        };
        let mut c = ValidatorHintsCache::default();
        c.entries.insert(hex64("aa"), mk("aa", None));            // adopt
        c.entries.insert(hex64("bb"), mk("bb", Some([1u8; 32]))); // replace
        c.entries.insert(hex64("cc"), mk("cc", Some([9u8; 32]))); // unchanged

        let res = c.apply_vbc_keys(&[
            (hex64("aa"), [7u8; 32]),
            (hex64("bb"), [8u8; 32]),
            (hex64("cc"), [9u8; 32]),
            (hex64("ff"), [0u8; 32]), // no such cache entry — ignored
        ]);

        assert_eq!(c.entries[&hex64("aa")].ed25519_pk, Some([7u8; 32]));
        assert_eq!(c.entries[&hex64("bb")].ed25519_pk, Some([8u8; 32]));
        assert_eq!(c.entries[&hex64("cc")].ed25519_pk, Some([9u8; 32]));
        assert_eq!(res.adopted, alloc::vec![hex64("aa")]);
        assert_eq!(res.replaced, alloc::vec![hex64("bb")]);
    }

    #[test]
    fn harvest_vbc_keys_skips_undecodable_receipts() {
        // Garbage bytes are not a valid Receipt — harvest skips, no panic.
        let out = harvest_vbc_keys(&[alloc::vec![0xffu8, 0x00, 0x42]]);
        assert!(out.is_empty());
    }

    #[test]
    fn hex_lower_encodes_lowercase() {
        assert_eq!(hex_lower(&[0x00u8, 0xab, 0xff]), "00abff");
    }

    fn build_cbor_response_with_hints() -> ciborium::Value {
        use ciborium::Value;
        let hint1 = Value::Map(alloc::vec![
            (Value::Text("validator_id".into()), Value::Text(hex64("aa"))),
            (Value::Text("name".into()), Value::Text("alpha".into())),
            (Value::Text("carriers".into()), Value::Array(alloc::vec![
                Value::Text("email:alpha@axiom".into()),
                Value::Text("tcp:axiom-dev.mooo.com:9001".into()),
            ])),
            (Value::Text("proof_cap".into()), Value::Text("dmap".into())),
            (Value::Text("last_seen".into()), Value::Integer(1234567890u64.into())),
        ]);
        let hint2 = Value::Map(alloc::vec![
            (Value::Text("validator_id".into()), Value::Text(hex64("bb"))),
            (Value::Text("name".into()), Value::Text("beta".into())),
            (Value::Text("carriers".into()), Value::Array(alloc::vec![
                Value::Text("email:beta@axiom".into()),
            ])),
        ]);
        Value::Map(alloc::vec![
            (Value::Text("success".into()), Value::Bool(true)),
            (Value::Text("validator_hints".into()), Value::Array(alloc::vec![hint1, hint2])),
        ])
    }

    #[test]
    fn ingest_from_response_merges_well_formed_entries() {
        let mut c = ValidatorHintsCache::default();
        let resp = build_cbor_response_with_hints();
        let n = c.ingest_from_response(&resp, 500);
        assert_eq!(n, 2);
        assert_eq!(c.entries.len(), 2);
        let alpha = c.find_by_name("alpha").unwrap();
        assert_eq!(alpha.carriers, alloc::vec![
            "email:alpha@axiom".to_string(),
            "tcp:axiom-dev.mooo.com:9001".to_string(),
        ]);
        assert_eq!(alpha.proof_cap.as_deref(), Some("dmap"));
        assert_eq!(alpha.last_seen, 1234567890);
        assert_eq!(alpha.observed_at, 500);
        // beta has no proof_cap, no last_seen — defaults
        let beta = c.find_by_name("beta").unwrap();
        assert!(beta.proof_cap.is_none());
        assert_eq!(beta.last_seen, 0);
    }

    #[test]
    fn ingest_captures_encryption_fields() {
        use ciborium::Value;
        let mut c = ValidatorHintsCache::default();
        let resp = Value::Map(alloc::vec![
            (Value::Text("validator_hints".into()), Value::Array(alloc::vec![
                Value::Map(alloc::vec![
                    (Value::Text("validator_id".into()), Value::Text(hex64("cc"))),
                    (Value::Text("name".into()), Value::Text("gamma".into())),
                    (Value::Text("carriers".into()), Value::Array(alloc::vec![
                        Value::Text("email:gamma@axiom".into()),
                    ])),
                    (Value::Text("encryption_public_key".into()),
                     Value::Text("-----BEGIN PGP PUBLIC KEY-----".into())),
                    (Value::Text("supported_encryption".into()), Value::Text("PGP".into())),
                ]),
            ])),
        ]);
        assert_eq!(c.ingest_from_response(&resp, 100), 1);
        let g = c.find_by_name("gamma").unwrap();
        assert_eq!(g.encryption_public_key, "-----BEGIN PGP PUBLIC KEY-----");
        assert_eq!(g.supported_encryption, "PGP");
    }

    #[test]
    fn merge_does_not_clobber_encryption_key_with_empty() {
        let mut c = ValidatorHintsCache::default();
        // A hint observed directly from the validator carries the key.
        let mut keyed = mk_hint("dd", "delta", 100);
        keyed.encryption_public_key = "PGPKEYDATA".to_string();
        keyed.supported_encryption = "PGP".to_string();
        c.merge(keyed, 100);
        // A later relayed hint for the same validator carries it blank
        // (the relaying wallet never captured it) — must not clobber.
        c.merge(mk_hint("dd", "delta", 200), 200);
        let d = c.find_by_name("delta").unwrap();
        assert_eq!(d.encryption_public_key, "PGPKEYDATA");
        assert_eq!(d.supported_encryption, "PGP");
    }

    #[test]
    fn ingest_skips_malformed_entries() {
        use ciborium::Value;
        let mut c = ValidatorHintsCache::default();
        let resp = Value::Map(alloc::vec![
            (Value::Text("validator_hints".into()), Value::Array(alloc::vec![
                // Missing validator_id → skipped
                Value::Map(alloc::vec![
                    (Value::Text("name".into()), Value::Text("nameless".into())),
                ]),
                // Missing name → skipped (even with a valid hex id).
                Value::Map(alloc::vec![
                    (Value::Text("validator_id".into()), Value::Text(hex64("11"))),
                ]),
                // Bad-format validator_id ("xx" isn't hex) → skipped.
                Value::Map(alloc::vec![
                    (Value::Text("validator_id".into()), Value::Text("xx".into())),
                    (Value::Text("name".into()), Value::Text("badid".into())),
                    (Value::Text("carriers".into()), Value::Array(alloc::vec![
                        Value::Text("email:badid@axiom".into()),
                    ])),
                ]),
                // Valid — hex id, name, email carrier all present.
                Value::Map(alloc::vec![
                    (Value::Text("validator_id".into()), Value::Text(hex64("22"))),
                    (Value::Text("name".into()), Value::Text("good".into())),
                    (Value::Text("carriers".into()), Value::Array(alloc::vec![
                        Value::Text("email:good@axiom".into()),
                    ])),
                ]),
            ])),
        ]);
        let n = c.ingest_from_response(&resp, 100);
        assert_eq!(n, 1);
        assert_eq!(c.entries.len(), 1);
        assert!(c.find_by_name("good").is_some());
    }

    #[test]
    fn ingest_rejects_hint_without_email_carrier() {
        use ciborium::Value;
        let mut c = ValidatorHintsCache::default();
        let resp = Value::Map(alloc::vec![
            (Value::Text("validator_hints".into()), Value::Array(alloc::vec![
                // No carriers at all — rejected (protocol requires email).
                Value::Map(alloc::vec![
                    (Value::Text("validator_id".into()), Value::Text(hex64("aa"))),
                    (Value::Text("name".into()), Value::Text("nocarriers".into())),
                ]),
                // Has carriers but no email — rejected.
                Value::Map(alloc::vec![
                    (Value::Text("validator_id".into()), Value::Text(hex64("bb"))),
                    (Value::Text("name".into()), Value::Text("tcp-only".into())),
                    (Value::Text("carriers".into()), Value::Array(alloc::vec![
                        Value::Text("tcp:1.2.3.4:9001".into()),
                        Value::Text("fatmama:1.2.3.4:9100".into()),
                    ])),
                ]),
                // mailto: rejected — only `email:` is accepted (SDK
                // deliberately narrower than YP §26.9.3 to keep one
                // unambiguous form).
                Value::Map(alloc::vec![
                    (Value::Text("validator_id".into()), Value::Text(hex64("cc"))),
                    (Value::Text("name".into()), Value::Text("mailto-form".into())),
                    (Value::Text("carriers".into()), Value::Array(alloc::vec![
                        Value::Text("mailto:m@axiom".into()),
                    ])),
                ]),
                // Has email — accepted.
                Value::Map(alloc::vec![
                    (Value::Text("validator_id".into()), Value::Text(hex64("dd"))),
                    (Value::Text("name".into()), Value::Text("good".into())),
                    (Value::Text("carriers".into()), Value::Array(alloc::vec![
                        Value::Text("email:good@axiom".into()),
                        Value::Text("fatmama:1.2.3.4:9100".into()),
                    ])),
                ]),
            ])),
        ]);
        let n = c.ingest_from_response(&resp, 100);
        assert_eq!(n, 1);
        assert!(c.find_by_name("nocarriers").is_none());
        assert!(c.find_by_name("tcp-only").is_none());
        assert!(c.find_by_name("mailto-form").is_none());
        assert!(c.find_by_name("good").is_some());
    }

    #[test]
    fn ingest_handles_response_without_hints_field() {
        let mut c = ValidatorHintsCache::default();
        let resp = ciborium::Value::Map(alloc::vec![
            (ciborium::Value::Text("success".into()), ciborium::Value::Bool(true)),
        ]);
        let n = c.ingest_from_response(&resp, 100);
        assert_eq!(n, 0);
        assert!(c.entries.is_empty());
    }

    fn mk_hint_carriers(id: &str, name: &str, carriers: &[&str]) -> CachedHint {
        let mut h = mk_hint(id, name, 100);
        h.carriers = carriers.iter().map(|s| s.to_string()).collect();
        h
    }

    #[test]
    fn has_tot_carrier_detects_scheme() {
        // Real seed shape: email + fatmama + tot, comma-space joined → split.
        assert!(has_tot_carrier(&[
            "email:alpha@axiom".to_string(),
            "tot:axiom-dev.mooo.com:7400".to_string(),
        ]));
        // Whitespace + uppercase scheme tolerated.
        assert!(has_tot_carrier(&[" TOT:host:7401 ".to_string()]));
        // No TOT carrier → false (email + fatmama only).
        assert!(!has_tot_carrier(&[
            "email:beta@axiom".to_string(),
            "fatmama:host:2525".to_string(),
        ]));
        assert!(!has_tot_carrier(&[]));
    }

    #[test]
    fn tot_endpoint_parses_host_port() {
        let h = mk_hint_carriers("aa", "alpha", &["email:a@axiom", "tot:host.example:7400"]);
        assert_eq!(h.tot_endpoint().as_deref(), Some("host.example:7400"));
        assert!(h.has_tot());
        let no = mk_hint_carriers("bb", "beta", &["email:b@axiom"]);
        assert_eq!(no.tot_endpoint(), None);
        assert!(!no.has_tot());
    }

    #[test]
    fn tot_validators_filters_and_sorts() {
        let mut c = ValidatorHintsCache::default();
        // zeta + alpha advertise TOT; beta does not.
        c.merge(mk_hint_carriers("11", "zeta", &["email:z@axiom", "tot:h:7405"]), 100);
        c.merge(mk_hint_carriers("22", "beta", &["email:b@axiom"]), 100);
        c.merge(mk_hint_carriers("33", "alpha", &["email:a@axiom", "tot:h:7400"]), 100);
        let tot = c.tot_validators();
        let names: Vec<&str> = tot.iter().map(|h| h.name.as_str()).collect();
        // Only TOT-advertisers, sorted by name — beta excluded entirely.
        assert_eq!(names, alloc::vec!["alpha", "zeta"]);
    }
}
