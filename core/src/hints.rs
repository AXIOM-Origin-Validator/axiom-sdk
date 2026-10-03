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

use axiom_core_logic::types::ValidatorHint;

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

/// One cached validator hint: Core's wire `ValidatorHint` (KI#173 — never a hand copy of it)
/// plus what THIS client observed. The cache map is keyed by the lowercase hex of
/// `hint.validator_id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedHint {
    /// The hint exactly as the validator's reply carried it.
    pub hint: ValidatorHint,
    /// Unix seconds at which this client observed the hint. Used for
    /// prune decisions (oldest-`observed_at` eviction). NOT the
    /// UI "last seen": being listed in a peer's `validator_hints`
    /// array is mere discovery, not contact.
    pub observed_at: u64,
    /// Unix seconds of the last successful witness round this
    /// validator took part in (returned a witness signature). 0 =
    /// never. This is the UI's "last seen".
    #[serde(default)]
    pub last_witnessed_at: u64,
}

impl CachedHint {
    /// The cache key and display id: lowercase hex of `blake3(sphincs_pk)`.
    pub fn id_hex(&self) -> String {
        hex_lower(&self.hint.validator_id)
    }

    /// The `host:port` of this validator's TOT intake, if it advertises a
    /// `tot:` carrier. The WASM client reaches every validator through TOT
    /// (`/intake` + `/nabla/<n>` tunnel) — see
    /// `docs/AXIOM_DESIGN_WasmClient.md` §3.
    pub fn tot_endpoint(&self) -> Option<String> {
        self.hint
            .carriers
            .iter()
            .find_map(|u| carrier_value(u, "tot"))
            .map(|s| s.to_string())
    }

    /// True iff this validator advertises a `tot:` carrier.
    pub fn has_tot(&self) -> bool {
        has_tot_carrier(&self.hint.carriers)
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
    /// missing or unreadable — the cache is best-effort.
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

    /// Insert or refresh a hint. `observed_at` is set to `now`; the key is the hex of the
    /// hint's 32-byte `validator_id` (a fixed-size id cannot be email- or junk-shaped).
    pub fn merge(&mut self, hint: CachedHint, now: u64) {
        let mut h = hint;
        h.observed_at = now;
        let key = h.id_hex();
        // Carry forward our successful-contact timestamp: a freshly
        // discovered hint arrives with `last_witnessed_at: 0` and
        // must not erase a real prior witness contact.
        //
        // Same no-clobber-on-empty rule for the encryption fields,
        // mirroring Lambda's `storage::add_hint` (CASE WHEN empty THEN
        // existing): a relayed hint may carry them blank because the
        // relaying wallet never captured them — that must not erase a
        // key we already learned from the validator directly.
        if let Some(existing) = self.entries.get(&key) {
            h.last_witnessed_at = h.last_witnessed_at.max(existing.last_witnessed_at);
            if h.hint.encryption_public_key.is_empty() {
                h.hint.encryption_public_key = existing.hint.encryption_public_key.clone();
            }
            if h.hint.supported_encryption.is_empty() {
                h.hint.supported_encryption = existing.hint.supported_encryption.clone();
            }
        }
        self.entries.insert(key, h);
    }

    /// Record a successful witness contact with the validator identified
    /// by `validator_id` (`blake3(sphincs_pk)`) — stamps
    /// `last_witnessed_at = now`. Returns `true` if a matching entry was
    /// found and updated.
    pub fn note_witnessed(&mut self, validator_id: &[u8; 32], now: u64) -> bool {
        match self.entries.get_mut(&hex_lower(validator_id)) {
            Some(h) => { h.last_witnessed_at = now; true }
            None => false,
        }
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
        out.sort_by(|a, b| a.hint.name.cmp(&b.hint.name));
        out
    }

    /// Render the cache as a vector sorted by name for stable UI
    /// display.
    pub fn snapshot(&self) -> Vec<CachedHint> {
        let mut out: Vec<CachedHint> = self.entries.values().cloned().collect();
        out.sort_by(|a, b| a.hint.name.cmp(&b.hint.name));
        out
    }

    /// Lookup by case-insensitive name match. First match wins.
    pub fn find_by_name(&self, name: &str) -> Option<&CachedHint> {
        let needle = name.to_ascii_lowercase();
        self.entries
            .values()
            .find(|h| h.hint.name.to_ascii_lowercase() == needle)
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
            let Some(cached) = self.entries.get_mut(vid) else { continue };
            let hint = &mut cached.hint;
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

/// Lowercase-hex encode — the cache key format (`CachedHint::id_hex`).
fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        s.push(char::from_digit((b & 0x0f) as u32, 16).unwrap());
    }
    s
}

/// One hint out of a response's `validator_hints` array, decoded as Core's
/// `ValidatorHint` (KI#173). The hand parser that stood here accepted `validator_id`
/// only as CBOR text, but validators send the serde form (a byte array), so every
/// hint was dropped (MEASURED 2026-09-15). Acceptance floor, unchanged:
/// - `name` present and non-empty (UI floor);
/// - `carriers` include an `email:` URI (YP reachability floor — every validator is
///   reachable via email; a tcp/fatmama-only hint is malformed or hostile).
fn parse_one_hint(value: &ciborium::Value) -> Option<CachedHint> {
    // Through bytes, not `Value::deserialized`: the byte reader accepts a 32-byte id as either a
    // CBOR byte string (the SDK's relay) or an integer array (serde, what validators send).
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf).ok()?;
    let hint: ValidatorHint = ciborium::from_reader(buf.as_slice()).ok()?;
    if hint.name.is_empty() || !has_email_carrier(&hint.carriers) {
        return None;
    }
    Some(CachedHint { hint, observed_at: 0, last_witnessed_at: 0 })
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
    use ciborium::Value;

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

    /// A 32-byte id from a short hex stub ("aa" → aa00…00); `hex64` is its cache key.
    fn id(stub: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        let b = hex::decode(stub).unwrap();
        out[..b.len()].copy_from_slice(&b);
        out
    }
    fn hex64(stub: &str) -> String { hex_lower(&id(stub)) }

    fn core_hint(stub: &str, name: &str, carriers: &[&str]) -> ValidatorHint {
        ValidatorHint {
            validator_id: id(stub),
            name: name.to_string(),
            carriers: carriers.iter().map(|c| c.to_string()).collect(),
            proof_cap: Some("dmap".to_string()),
            last_seen: Some(1),
            ed25519_pk: None,
            encryption_public_key: String::new(),
            supported_encryption: String::new(),
        }
    }

    fn mk_hint(stub: &str, name: &str, observed_at: u64) -> CachedHint {
        CachedHint { hint: core_hint(stub, name, &["email:alpha@axiom"]), observed_at, last_witnessed_at: 0 }
    }

    /// A response carrying hints in the SAME encoding validators send: serde CBOR of Core's type.
    fn response_with(hints: &[ValidatorHint]) -> Value {
        Value::Map(alloc::vec![
            (Value::Text("success".into()), Value::Bool(true)),
            (Value::Text("validator_hints".into()), Value::Array(
                hints.iter().map(|h| Value::serialized(h).unwrap()).collect())),
        ])
    }

    #[test]
    fn merge_inserts_and_replaces() {
        let mut c = ValidatorHintsCache::default();
        c.merge(mk_hint("aa", "alpha", 100), 100);
        assert_eq!(c.entries.len(), 1);
        assert!(c.entries.contains_key(&hex64("aa")));
        c.merge(mk_hint("aa", "alpha-renamed", 200), 200);
        assert_eq!(c.entries.len(), 1);
        assert_eq!(c.entries[&hex64("aa")].hint.name, "alpha-renamed");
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
        assert_eq!(loaded.entries[&hex64("11")].hint.name, "alpha");
    }

    #[test]
    fn load_missing_returns_empty() {
        let storage = MemStorage::new();
        assert!(ValidatorHintsCache::load(&storage, "/missing.cbor").entries.is_empty());
    }

    #[test]
    fn load_corrupt_returns_empty() {
        let storage = MemStorage::new();
        storage.write_atomic("/cache/h.cbor", b"not cbor at all").unwrap();
        assert!(ValidatorHintsCache::load(&storage, "/cache/h.cbor").entries.is_empty());
    }

    #[test]
    fn prune_drops_old_entries() {
        let mut c = ValidatorHintsCache::default();
        let now = 10_000_000;
        c.merge(mk_hint("11", "alpha", now - 60), now - 60);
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
            let stub = alloc::format!("{:02x}", i);
            let obs = now - (CACHE_CAP + 5 - i) as u64;
            c.merge(mk_hint(&stub, &alloc::format!("v{}", i), obs), obs);
        }
        c.prune_and_cap(now);
        assert_eq!(c.entries.len(), CACHE_CAP);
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
        let names: Vec<String> = c.snapshot().into_iter().map(|h| h.hint.name).collect();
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
    fn note_witnessed_stamps_the_matching_entry() {
        let mut c = ValidatorHintsCache::default();
        c.merge(mk_hint("aa", "alpha", 100), 100);
        assert!(c.note_witnessed(&id("aa"), 500));
        assert_eq!(c.entries[&hex64("aa")].last_witnessed_at, 500);
        assert!(!c.note_witnessed(&id("bb"), 500));
    }

    #[test]
    fn apply_vbc_keys_adopts_replaces_and_ignores() {
        let mk = |stub: &str, pk: Option<[u8; 32]>| {
            let mut h = mk_hint(stub, stub, 0);
            h.hint.ed25519_pk = pk;
            h
        };
        let mut c = ValidatorHintsCache::default();
        c.entries.insert(hex64("aa"), mk("aa", None));
        c.entries.insert(hex64("bb"), mk("bb", Some([1u8; 32])));
        c.entries.insert(hex64("cc"), mk("cc", Some([9u8; 32])));
        let res = c.apply_vbc_keys(&[
            (hex64("aa"), [7u8; 32]),
            (hex64("bb"), [8u8; 32]),
            (hex64("cc"), [9u8; 32]),
            (hex64("ff"), [0u8; 32]),
        ]);
        assert_eq!(c.entries[&hex64("aa")].hint.ed25519_pk, Some([7u8; 32]));
        assert_eq!(c.entries[&hex64("bb")].hint.ed25519_pk, Some([8u8; 32]));
        assert_eq!(c.entries[&hex64("cc")].hint.ed25519_pk, Some([9u8; 32]));
        assert_eq!(res.adopted, alloc::vec![hex64("aa")]);
        assert_eq!(res.replaced, alloc::vec![hex64("bb")]);
    }

    #[test]
    fn harvest_vbc_keys_skips_undecodable_receipts() {
        assert!(harvest_vbc_keys(&[alloc::vec![0xffu8, 0x00, 0x42]]).is_empty());
    }

    #[test]
    fn hex_lower_encodes_lowercase() {
        assert_eq!(hex_lower(&[0x00u8, 0xab, 0xff]), "00abff");
    }

    /// KI#173 bug 1 — the hints validators actually send (serde CBOR of Core's `ValidatorHint`,
    /// `validator_id` as a byte array) are ingested. The old hand parser rejected every one.
    #[test]
    fn ingest_accepts_the_serde_encoded_core_hint_validators_send() {
        let mut alpha = core_hint("aa", "alpha", &["email:alpha@axiom", "tcp:axiom-dev.mooo.com:9001"]);
        alpha.last_seen = Some(1_234_567_890);
        let mut beta = core_hint("bb", "beta", &["email:beta@axiom"]);
        beta.proof_cap = None;
        beta.last_seen = None;
        let mut c = ValidatorHintsCache::default();
        assert_eq!(c.ingest_from_response(&response_with(&[alpha, beta]), 500), 2);
        let a = c.find_by_name("alpha").unwrap();
        assert_eq!(a.hint.carriers.len(), 2);
        assert_eq!(a.hint.last_seen, Some(1_234_567_890));
        assert_eq!(a.observed_at, 500);
        assert!(c.find_by_name("beta").unwrap().hint.proof_cap.is_none());
        // The SDK's own outbound encoding (bytes) decodes too.
        let bytes_form = Value::Map(alloc::vec![
            (Value::Text("validator_id".into()), Value::Bytes(id("cc").to_vec())),
            (Value::Text("name".into()), Value::Text("gamma".into())),
            (Value::Text("carriers".into()), Value::Array(alloc::vec![Value::Text("email:g@axiom".into())])),
        ]);
        let resp = Value::Map(alloc::vec![(Value::Text("validator_hints".into()), Value::Array(alloc::vec![bytes_form]))]);
        assert_eq!(c.ingest_from_response(&resp, 600), 1);
    }

    #[test]
    fn ingest_captures_encryption_fields() {
        let mut g = core_hint("cc", "gamma", &["email:gamma@axiom"]);
        g.encryption_public_key = "-----BEGIN PGP PUBLIC KEY-----".into();
        g.supported_encryption = "PGP".into();
        let mut c = ValidatorHintsCache::default();
        assert_eq!(c.ingest_from_response(&response_with(&[g]), 100), 1);
        let got = c.find_by_name("gamma").unwrap();
        assert_eq!(got.hint.encryption_public_key, "-----BEGIN PGP PUBLIC KEY-----");
        assert_eq!(got.hint.supported_encryption, "PGP");
    }

    #[test]
    fn merge_does_not_clobber_encryption_key_with_empty() {
        let mut c = ValidatorHintsCache::default();
        let mut keyed = mk_hint("dd", "delta", 100);
        keyed.hint.encryption_public_key = "PGPKEYDATA".to_string();
        keyed.hint.supported_encryption = "PGP".to_string();
        c.merge(keyed, 100);
        c.merge(mk_hint("dd", "delta", 200), 200);
        let d = c.find_by_name("delta").unwrap();
        assert_eq!(d.hint.encryption_public_key, "PGPKEYDATA");
        assert_eq!(d.hint.supported_encryption, "PGP");
    }

    #[test]
    fn ingest_skips_malformed_entries() {
        let resp = Value::Map(alloc::vec![
            (Value::Text("validator_hints".into()), Value::Array(alloc::vec![
                // No validator_id → not a ValidatorHint → skipped.
                Value::Map(alloc::vec![(Value::Text("name".into()), Value::Text("nameless".into()))]),
                // A text id is not the Core type's shape → skipped.
                Value::Map(alloc::vec![
                    (Value::Text("validator_id".into()), Value::Text(hex64("11"))),
                    (Value::Text("name".into()), Value::Text("textid".into())),
                    (Value::Text("carriers".into()), Value::Array(alloc::vec![Value::Text("email:t@axiom".into())])),
                ]),
                // Empty name → skipped.
                Value::serialized(&core_hint("33", "", &["email:e@axiom"])).unwrap(),
                // Valid.
                Value::serialized(&core_hint("22", "good", &["email:good@axiom"])).unwrap(),
            ])),
        ]);
        let mut c = ValidatorHintsCache::default();
        assert_eq!(c.ingest_from_response(&resp, 100), 1);
        assert!(c.find_by_name("good").is_some());
    }

    #[test]
    fn ingest_rejects_hint_without_email_carrier() {
        let resp = response_with(&[
            core_hint("aa", "nocarriers", &[]),
            core_hint("bb", "tcp-only", &["tcp:1.2.3.4:9001", "fatmama:1.2.3.4:9100"]),
            core_hint("cc", "mailto-form", &["mailto:m@axiom"]),
            core_hint("dd", "good", &["email:good@axiom", "fatmama:1.2.3.4:9100"]),
        ]);
        let mut c = ValidatorHintsCache::default();
        assert_eq!(c.ingest_from_response(&resp, 100), 1);
        assert!(c.find_by_name("nocarriers").is_none());
        assert!(c.find_by_name("tcp-only").is_none());
        assert!(c.find_by_name("mailto-form").is_none());
        assert!(c.find_by_name("good").is_some());
    }

    #[test]
    fn ingest_handles_response_without_hints_field() {
        let mut c = ValidatorHintsCache::default();
        let resp = Value::Map(alloc::vec![(Value::Text("success".into()), Value::Bool(true))]);
        assert_eq!(c.ingest_from_response(&resp, 100), 0);
        assert!(c.entries.is_empty());
    }

    fn mk_hint_carriers(stub: &str, name: &str, carriers: &[&str]) -> CachedHint {
        CachedHint { hint: core_hint(stub, name, carriers), observed_at: 100, last_witnessed_at: 0 }
    }

    #[test]
    fn has_tot_carrier_detects_scheme() {
        assert!(has_tot_carrier(&["email:alpha@axiom".to_string(), "tot:axiom-dev.mooo.com:7400".to_string()]));
        assert!(has_tot_carrier(&[" TOT:host:7401 ".to_string()]));
        assert!(!has_tot_carrier(&["email:beta@axiom".to_string(), "fatmama:host:2525".to_string()]));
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
        c.merge(mk_hint_carriers("11", "zeta", &["email:z@axiom", "tot:h:7405"]), 100);
        c.merge(mk_hint_carriers("22", "beta", &["email:b@axiom"]), 100);
        c.merge(mk_hint_carriers("33", "alpha", &["email:a@axiom", "tot:h:7400"]), 100);
        let names: Vec<String> = c.tot_validators().into_iter().map(|h| h.hint.name).collect();
        assert_eq!(names, alloc::vec!["alpha", "zeta"]);
    }
}
