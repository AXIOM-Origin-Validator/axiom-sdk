//! CL1: Client-side Core validation via embedded AVM.
//!
//! Runs the same Core ELF as validators to validate a transaction
//! before sending it. Produces a DMAP attestation that validators
//! verify to prove the client ran the correct Core version.
//!
//! ELF is loaded from file at runtime (not compiled in) so Core
//! updates don't require SDK rebuilds.

use std::path::PathBuf;

use axiom_dmap_vm::AvmConfig;
use axiom_sdk_core::errors::{ErrorCode, SdkError, SdkResult};

/// CL1 execution result.
pub struct Cl1Result {
    /// Whether Core accepted the transaction.
    pub accepted: bool,
    /// DMAP execution proof (for validators to verify).
    /// Empty if Core rejected or AVM not available.
    pub execution_proof: Vec<u8>,
    /// Core ID (BLAKE3 of ELF — must match validators).
    pub core_id: [u8; 32],
    /// Core's verdict when `accepted == false` (None when accepted).
    /// Lets callers surface the real cause (e.g. `ArkChargeNotOwner`)
    /// instead of a generic message.
    pub rejection_reason: Option<axiom_core_logic::types::ValidationError>,
}

/// Run CL1 validation on a transaction via the embedded AVM.
///
/// Loads the Core ELF from `elf_path`, creates an AVM interpreter,
/// and runs CL1 mode on the provided inputs. Returns the DMAP
/// attestation that proves the client ran the correct Core.
///
/// ELF discovery prefers the committed, git-synced
/// `core/artifacts/axiom-core.elf`, falling back to a local
/// `core/avm-guest/target/` build; `$AXIOM_CORE_ELF` overrides both.
pub fn run_cl1(
    elf_path: Option<&str>,
    // KI#242 — the Core types themselves (were `serde_json::Value`s re-parsed
    // here; see `build_cl1_inputs`).
    tx: &axiom_core_logic::types::Transaction,
    current_state: Option<&axiom_core_logic::types::WalletState>,
    prev_receipts_cbor: &[&[u8]],
    fact_chain_cbor: Option<&[u8]>,
    // YP §26.17.6.5 B4 — the wallet's certificates for the chain's witnesses.
    fact_certificates: &[axiom_core_logic::types::VBCProofBundle],
    client_private_key: Option<&[u8]>,
    // §5.2.2b — the claimant's PROVISIONAL certificate, which Core REQUIRES on
    // the two subsidy claim kinds (`ValidatorJoinNoProvisionalVbc`).
    //
    // ⚠ This was hardcoded `None` below until 2026-09-04, so the client-side
    // CL1 self-check could never see the certificate the round was carrying and
    // refused every subsidy claim before a validator saw it. Identical shape to
    // `run_cl8`'s hardcoded `oods_attestation: None`, found the same day: a
    // field the caller supplies, dropped at the boundary.
    claimant_vbc: Option<&axiom_core_logic::types::VBCProofBundle>,
) -> SdkResult<Cl1Result> {
    // Find ELF. Caller-supplied path bypasses the runtime cache (used
    // by tests / one-off tooling); normal SDK callers should have
    // called `axiom_sdk::setup()` at process start, in which case the
    // ELF is already cached in the runtime and we reuse it.
    let elf_bytes: Vec<u8> = if let Some(path) = elf_path {
        std::fs::read(path).map_err(|e| SdkError::fatal(
            ErrorCode::InternalError,
            format!("CL1: cannot read ELF {}: {}", path, e),
        ))?
    } else if crate::runtime::is_initialized() {
        crate::runtime::runtime().elf_bytes.clone()
    } else {
        load_elf(None)?
    };
    let config = AvmConfig::from_elf(elf_bytes.clone());

    // Reuse the runtime's pre-warmed AVM if available, else build fresh.
    let avm = crate::cl_common::acquire_avm(elf_bytes);

    // Build PublicInputs for CL1 mode
    let inputs = build_cl1_inputs(tx, current_state, prev_receipts_cbor, fact_chain_cbor, fact_certificates, claimant_vbc)?;

    // Execute + build the signed DMAP attestation. The execute/attest
    // block is identical for CL1 and CL5 (only the log label/path differ)
    // and is load-bearing — its input_hash must stay byte-equivalent to
    // Lambda's recompute — so it lives once in cl_common.
    let (accepted, proof, rejection_reason) = crate::cl_common::execute_and_attest(
        &avm,
        inputs,
        config.core_id,
        client_private_key,
        "CL1",
        "/tmp/axiom-cl1.log",
    )?;

    Ok(Cl1Result {
        accepted,
        execution_proof: proof,
        core_id: config.core_id,
        rejection_reason,
    })
}

/// Find and load the Core ELF file.
fn load_elf(explicit_path: Option<&str>) -> SdkResult<Vec<u8>> {
    let (bytes, _path) = load_elf_with_path(explicit_path)?;
    Ok(bytes)
}

/// Like [`load_elf`] but also returns the path the bytes were loaded
/// from. Used by `axiom_sdk::setup()` so the runtime can surface
/// "loaded from X" in diagnostics.
pub(crate) fn load_elf_with_path(
    explicit_path: Option<&str>,
) -> SdkResult<(Vec<u8>, String)> {
    if let Some(path) = explicit_path {
        let bytes = std::fs::read(path).map_err(|e| SdkError::fatal(
            ErrorCode::InternalError,
            format!("CL1: cannot read ELF {}: {}", path, e),
        ))?;
        return Ok((bytes, path.to_string()));
    }

    // AXIOM_CORE_ELF env var — explicit override (highest priority).
    if let Ok(env_path) = std::env::var("AXIOM_CORE_ELF") {
        if let Ok(bytes) = std::fs::read(&env_path) {
            return Ok((bytes, env_path));
        }
    }

    // Standard search locations, in priority order:
    //   1. core/artifacts/ — the committed, git-synced published ELF.
    //      After a `git pull` that republishes it ("chore: publish
    //      ELF ..."), this is the canonical Core the rest of the tree
    //      agrees on. Preferred so a stale local build cannot silently
    //      win and trip the canonical-CoreID gate.
    //   2. core/avm-guest/target/ — a gitignored local build output;
    //      fallback only. To deliberately run a locally rebuilt Core,
    //      set AXIOM_CORE_ELF (handled above) — you opt into a
    //      non-canonical Core, never trip into a stale one by accident.
    // Each tier also resolves `~/axiom/src/...` so Mac + Linux dev
    // layouts both work without AXIOM_CORE_ELF (pre-fix only the Linux
    // box's absolute path was hardcoded, silently degrading CL1 proofs
    // to empty on every other host).
    let home = std::env::var("HOME").ok();
    let dirs_for = |sub: &str| -> Vec<PathBuf> {
        let mut v = Vec::new();
        if let Some(h) = &home {
            v.push(PathBuf::from(format!(
                "{}/axiom/src/core/{}/axiom-core.elf", h, sub)));
        }
        v.push(PathBuf::from(format!("core/{}/axiom-core.elf", sub)));
        v.push(PathBuf::from(format!("../core/{}/axiom-core.elf", sub)));
        // (the legacy hardcoded /home/<user>/axiom/src absolute was removed —
        // the $HOME-based path above already resolves it on the Linux box, and a
        // baked operator username violates the reproducible-build path hygiene.)
        v
    };
    let mut candidates: Vec<PathBuf> = dirs_for("artifacts");
    candidates.extend(dirs_for("avm-guest/target"));

    for path in &candidates {
        if let Ok(bytes) = std::fs::read(path) {
            return Ok((bytes, path.display().to_string()));
        }
    }

    let searched = candidates.iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join("\n  - ");
    Err(SdkError::fatal(
        ErrorCode::InternalError,
        format!(
            "CL1: Core ELF not found. Searched:\n  - {}\n\
             Pull latest master to get the published core/artifacts/ ELF, \
             or set AXIOM_CORE_ELF=<path> to point at a local Core build.",
            searched,
        ),
    ))
}

/// The wallet's DECLARED pre-transition state as Core's `WalletState` — the
/// ONE native builder for the CL1 self-check of a send, a subsidy / genesis
/// claim and a scar burn (each runs on the wallet's live tip). A heal declares
/// the POISONED state instead and overrides the fields that differ, starting
/// from this value so the remaining §15 terms still come from one place.
///
/// ⚠ KI#242 (2026-10-02): this was FOUR hand-written `serde_json::json!` maps
/// (send ×2, heal ×2). A key missing from one silently became 0 through Core's
/// `#[serde(default)]` — measured twice: the wall-clock lock (2026-09-06) and
/// the emission epoch (2026-09-14), each a StateNotAnchored on every send of
/// the affected wallets. A struct literal makes a missing field a compile
/// error. A `state_id` that is not 32 bytes was decoded `.ok()` → `None`, so
/// CL1 ran on NO state; it is now refused here.
pub(crate) fn wallet_declared_state<S, P>(
    wallet: &axiom_sdk_core::Wallet<S, P>,
) -> SdkResult<axiom_core_logic::types::WalletState>
where
    S: axiom_sdk_core::traits::Storage,
    P: axiom_sdk_core::traits::Platform,
{
    let state_id: [u8; 32] = wallet.state_id().try_into().map_err(|_| SdkError::fatal(
        ErrorCode::InternalError,
        format!("CL1: wallet state_id is {} bytes, not 32", wallet.state_id().len()),
    ))?;
    Ok(axiom_core_logic::types::WalletState {
        public_key: wallet.public_key().to_vec(),
        balance: wallet.balance(),
        wallet_seq: wallet.wallet_seq(),
        state_id,
        auth_hash: None,
        wallet_id: None,
        group_members: None,
        // YPX-020: the hibernation deadline — Core's §15 anchor re-derives the
        // witnessed state_hash (which binds it) and the CL2 gate rejects
        // WalletHibernating while in-window.
        hibernation_until: wallet.hibernation_until(),
        // §5.2.2c — the wall-clock lock is bound into the witnessed state_hash
        // too (measured 2026-09-06: a JSON map without it → StateNotAnchored).
        wall_clock_lock: wallet.wall_clock_lock(),
        // §4.2a — the sixth anchored field (measured 2026-09-14, gate 5).
        emission_claimed_epoch: wallet.emission_claimed_epoch(),
        // ValidatorJoin §6b.13 — the §15 anchor binds both; Core's floor gate
        // reads the floor.
        stake_floor_until: wallet.stake_floor_until(),
        wallet_format: wallet.wallet_format(),
    })
}

/// Build PublicInputs for CL1 mode from the Core types.
fn build_cl1_inputs(
    tx: &axiom_core_logic::types::Transaction,
    current_state: Option<&axiom_core_logic::types::WalletState>,
    prev_receipts_cbor: &[&[u8]],
    fact_chain_cbor: Option<&[u8]>,
    fact_certificates: &[axiom_core_logic::types::VBCProofBundle],
    claimant_vbc: Option<&axiom_core_logic::types::VBCProofBundle>,
) -> SdkResult<axiom_core_logic::types::PublicInputs> {
    use axiom_core_logic::types::*;

    // The transaction and state arrive as the Core types (KI#242).
    //
    // ⚠ WAS `serde_json::from_value(tx_json)` / `from_value(current_state_json).ok()`:
    // every caller converted the canonical CBOR `Value` to JSON and back, and a
    // state that failed to decode became `None` silently. Before THAT it was a
    // strip-and-reconstruct block over seven `is_*` bools (one of FOUR such
    // decoders — "miss one and the typed `Transaction` rejects EVERY
    // transaction"). Neither codec hop exists any more.
    let tx: Transaction = tx.clone();
    let state: Option<WalletState> = current_state.cloned();

    // Parse prev_receipts directly from CBOR bytes — Core CL1 requires
    // the sender's last receipt as S-ABR overlap proof when wallet_seq > 1;
    // without it CL1 rejects MissingPrevReceipts and every post-genesis
    // send fails. Going through serde_json::Value would flatten byte
    // strings into integer arrays and risk silent corruption; CL1 expects
    // the same byte types Core CL3 wrote.
    let mut prev_receipts: Vec<Receipt> = Vec::with_capacity(prev_receipts_cbor.len());
    for (idx, bytes) in prev_receipts_cbor.iter().enumerate() {
        let r: Receipt = ciborium::de::from_reader(*bytes).map_err(|e| {
            SdkError::fatal(
                ErrorCode::InternalError,
                format!("CL1: bad prev_receipts[{}]: {}", idx, e),
            )
        })?;
        prev_receipts.push(r);
    }

    // [CL1-READ-HASH] — pair with [STORE-DIAG] from sdk-core wallet.rs.
    // If the read-side blake3[..8] matches a write-side blake3[..8], the
    // wallet save/load round-trip preserved the bytes byte-for-byte and
    // corruption (if any) is in-memory at write time. If they differ,
    // the wallet file format mutates the bytes between save and load.
    if let Some(bytes) = fact_chain_cbor {
        if !bytes.is_empty() {
            let h = blake3::hash(bytes);
            let hex8: String = h.as_bytes().iter().take(8)
                .map(|x| format!("{:02x}", x)).collect();
            eprintln!(
                "[CL1-READ-HASH] fact_chain_cbor len={} blake3[..8]={}",
                bytes.len(), hex8,
            );
        }
    }

    // Parse sender_fact_chain directly from CBOR bytes (same reasoning —
    // FactWitness signatures are raw bytes, JSON would corrupt them).
    let fact_chain: Option<FactChain> = match fact_chain_cbor {
        Some(bytes) if !bytes.is_empty() => Some(
            ciborium::de::from_reader(bytes).map_err(|e| {
                SdkError::fatal(
                    ErrorCode::InternalError,
                    format!("CL1: bad fact_chain: {}", e),
                )
            })?,
        ),
        _ => None,
    };

    // CL1-side struct-level pre-flight on the deserialized FactChain.
    //
    // Heal CL1 fails with FactInvalidSignature on the same bytes that
    // heal.rs:631's pre-flight verifies natively as OK. That pre-flight
    // verifies the wallet's raw CBOR bytes (`wallet.fact_chain()`); this
    // verify runs on the struct that was just decoded from those same
    // bytes — i.e., the exact value about to be embedded in PublicInputs
    // and shipped to the AVM via `into_writer(&inputs)`.
    //
    // Outcome cases:
    //   PASS here + AVM reject → divergence is in host-serialize →
    //     guest-deserialize → guest verify_fact_chain (ELF or wire).
    //   FAIL here → struct decoded from those bytes is internally
    //     inconsistent. Compare with heal.rs:631 — if that says OK and
    //     this says FAIL on the same bytes, somebody mutated
    //     wallet.fact_chain() between the two reads.
    //
    // Eprintln-only — does not change the returned inputs.
    if let Some(ref fc) = fact_chain {
        // Structural only since YP §26.17.6.5 (witness binding is Core's, with
        // the certificate set the execution is handed).
        match axiom_core_logic::fact::check_fact_chain_continuity(fc) {
            Ok(()) => eprintln!(
                "[CL1-DIAG] post-deserialize fact_chain continuity OK: links={}",
                fc.links.len(),
            ),
            Err(e) => eprintln!(
                "[CL1-DIAG] post-deserialize fact_chain FAILED: {:?} (links={}). \
                 Same bytes that heal.rs:631 verifies natively. If pre-flight passed \
                 but this failed, the wallet bytes mutated between reads OR ciborium \
                 decode dropped a field on a code path with different feature flags.",
                e, fc.links.len(),
            ),
        }
    }

    Ok(PublicInputs {
        zkq_request: None,
        fact_certificates: fact_certificates.to_vec(),
        receiver_current_wall_clock_lock: None,
        receiver_current_emission_claimed_epoch: None,
        receiver_current_stake_floor_until: None,
        receiver_current_wallet_format: None,
        receiver_witness: None,
        receiver_signing_key: None,
        mode: CoreLogicMode::CL1,
        // YPX-021: CL1 is the client self-check — it stamps no receipt, so
        // no OODS reading rides its inputs. The flag is derived at CL3/CL5.
        oods_attestation: None,
        recall_attestation: None,
        fob_claim_attestation: None,
        claimant_vbc: claimant_vbc.cloned(),
        transaction: tx,
        current_state: state,
        prev_receipts,
        vbc_bundle: None,
        cheque_bundle: None,
        receiver_pk: None,
        receiver_current_balance: None,
        receiver_wallet_seq: None,
        receiver_current_hibernation: None,
        receiver_new_balance: None,
        receiver_new_state_id: None,
        my_validator_pk: None,
        overlapped_signatures: vec![],
        group_member_index: None,
        sender_fact_chain: fact_chain,
        max_fact_links: None,
        receiver_fact_chain: None,
        my_dilithium_sk: None,
        my_dilithium_pk: None,
        my_validator_id: None,
        fact_witness_sigs: vec![],
        issuer_sphincs_sk: None,
        cl1_execution_proof: None,
        zkp_nonce: None,
        audit_confirmation: None,
        nonce_response: None,
        audit_response: None,
        wallet_secret: None,
        fanout_message: None,
        nabla_stake_proof: None,
        frozen_wallets: None,
        console_current_cert: None,
        console_new_cert: None,
        console_selector_picks: None,
        console_nominations: None,
        txid_attestation: None,
        cheque_claim_proof: None,
        clara_attestation: None,
        phase_out_payload: None,
        phase_out_era_end_ticks: vec![],
        phase_out_blocked_era_ids: vec![],
        current_tick: 0,
        local_core_id: crate::runtime::local_core_id_or_zero(),
    
    })
}

#[cfg(test)]
mod ki242_tests {
    use axiom_core_logic::types::{Transaction, WalletState};

    /// FROZEN copy of the deleted `send.rs::cbor_value_to_json` (pre-KI#242) —
    /// test-only ORACLE for "what the old CL1 path handed Core". Not a codec.
    fn legacy_cbor_value_to_json(v: &ciborium::Value) -> Result<serde_json::Value, ()> {
        match v {
            ciborium::Value::Null => Ok(serde_json::Value::Null),
            ciborium::Value::Bool(b) => Ok(serde_json::Value::Bool(*b)),
            ciborium::Value::Integer(i) => Ok(serde_json::json!(i128::from(*i))),
            ciborium::Value::Text(s) => Ok(serde_json::Value::String(s.clone())),
            ciborium::Value::Bytes(b) => Ok(serde_json::json!(b)),
            ciborium::Value::Array(arr) => Ok(serde_json::Value::Array(
                arr.iter().filter_map(|v| legacy_cbor_value_to_json(v).ok()).collect())),
            ciborium::Value::Map(pairs) => {
                let mut map = serde_json::Map::new();
                for (k, v) in pairs {
                    if let Some(key) = k.as_text() {
                        if let Ok(val) = legacy_cbor_value_to_json(v) {
                            map.insert(key.to_string(), val);
                        }
                    }
                }
                Ok(serde_json::Value::Object(map))
            }
            _ => Err(()),
        }
    }

    fn cbor<T: serde::Serialize>(v: &T) -> Vec<u8> {
        let mut b = Vec::new();
        ciborium::into_writer(v, &mut b).unwrap();
        b
    }

    fn wallet(tag: &str) -> crate::Wallet<crate::FsStorage, crate::DesktopPlatform> {
        let base = std::env::temp_dir().join(format!("axm-ki242-cl1-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        crate::Wallet::create("w", "w@axiom.internal", "k", &base.to_string_lossy(),
            crate::FsStorage::new(), crate::DesktopPlatform).unwrap()
    }

    /// KI#242 — the typed CL1 inputs are IDENTICAL to what the old JSON path
    /// decoded, for a real signed send and a real tier-3 claim (the canonical
    /// CBOR `Value` → old `cbor_value_to_json` → `from_value::<Transaction>`),
    /// and for a wallet state with every §15 term non-zero (the old `json!`
    /// map, frozen here verbatim, → `from_value::<WalletState>`). Compared as
    /// CBOR bytes (Core's own encoding of the value it runs on).
    /// MUTATION (run 2026-10-02): `emission_claimed_epoch: 0` in
    /// `wallet_declared_state` ⇒ RED.
    #[test]
    fn typed_cl1_inputs_equal_the_old_json_decode() {
        use ed25519_dalek::SigningKey;
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let addr = axiom_core_logic::wallet_id::generate_wallet_id("a@axiom.internal", "42", &pk).unwrap();
        let send = axiom_sdk_core::ump::build_send_transaction(
            &sk.to_bytes(), &pk, &addr, "bob@axiom/bbbb", Some("bob-addr".into()),
            [3u8; 32], 4, 500, "ref", 77, 1_790_000_000, [5u8; 32], Some(123_456)).unwrap();
        let claim = axiom_sdk_core::ump::build_genesis_claim_transaction(
            &sk.to_bytes(), &pk, &addr, 1_000, "r", 1, 1_790_000_000, [0u8; 32], 3).unwrap();
        for tx in [&send, &claim] {
            let old: Transaction = serde_json::from_value(
                legacy_cbor_value_to_json(&tx.to_canonical_cbor_value()).unwrap()).unwrap();
            assert_eq!(cbor(&old), cbor(tx), "{:?}: typed tx differs from the old JSON decode", tx.kind);
        }

        let mut w = wallet("eq");
        w.set_balance(42_000);
        w.set_wallet_seq(6);
        w.set_hibernation_until(11);
        w.set_wall_clock_lock(12);
        w.set_emission_claimed_epoch(13);
        w.set_stake_floor_until(14);
        // The old send.rs / heal.rs map, verbatim (field set and encodings).
        let old_json = serde_json::json!({
            "public_key": w.public_key().iter().map(|&b| b as u64).collect::<Vec<_>>(),
            "balance": w.balance(),
            "state_id": w.state_id().iter().map(|&b| b as u64).collect::<Vec<_>>(),
            "wallet_seq": w.wallet_seq(),
            "hibernation_until": w.hibernation_until(),
            "wall_clock_lock": w.wall_clock_lock(),
            "emission_claimed_epoch": w.emission_claimed_epoch(),
            "stake_floor_until": w.stake_floor_until(),
            "wallet_format": w.wallet_format(),
        });
        let old: WalletState = serde_json::from_value(old_json).unwrap();
        let new = super::wallet_declared_state(&w).unwrap();
        assert_eq!(cbor(&new), cbor(&old), "typed declared state differs from the old JSON map");
        assert_eq!((new.hibernation_until, new.wall_clock_lock, new.emission_claimed_epoch,
                    new.stake_floor_until), (11, 12, 13, 14));
    }

    /// KI#242 — the old path's silent losses, MEASURED, which the typed path
    /// cannot have: (1) a canonical-tx map entry with a non-text key vanished
    /// in `cbor_value_to_json` (so a new non-text-keyed field never reached
    /// CL1); (2) a state that failed to decode became `None` (`.ok()`), so CL1
    /// ran on NO state. The typed builder refuses a non-32-byte state id.
    #[test]
    fn the_old_path_dropped_silently_and_the_typed_one_refuses() {
        let v = ciborium::Value::Map(vec![
            (ciborium::Value::Text("kept".into()), ciborium::Value::Integer(1.into())),
            (ciborium::Value::Integer(7.into()), ciborium::Value::Integer(2.into())),
            (ciborium::Value::Text("f".into()), ciborium::Value::Float(1.5)),
        ]);
        let j = legacy_cbor_value_to_json(&v).unwrap();
        assert_eq!(j.as_object().unwrap().len(), 1, "old codec dropped the int key AND the float: {j}");
        // (2) a 31-byte state id: the old decode was `.ok()` → None.
        let bad = serde_json::json!({"public_key": [1], "balance": 0, "state_id": vec![0u64; 31],
                                     "wallet_seq": 0, "stake_floor_until": 0,
                                     "wallet_format": axiom_core_logic::types::WalletFormat::CURRENT});
        assert!(serde_json::from_value::<WalletState>(bad).ok().is_none(), "old: silently no state");
        let mut w = wallet("bad");
        w.set_state_id(vec![0u8; 31]);
        assert!(super::wallet_declared_state(&w).is_err(), "typed: refused, never None");
    }
}
