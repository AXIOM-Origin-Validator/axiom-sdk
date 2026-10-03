//! §5.2.2b VALIDATOR JOIN — the PORTABLE rules of a VBC request.
//!
//! ⚠ **WHY THIS MODULE EXISTS (2026-09-07).** `request_vbc` lives in
//! `axiom-sdk` (native) and is built on the IMPERATIVE send pipeline —
//! `send_imperative`, `resume_send`, `take_vbc_sigs`,
//! `fetch_oods_attestation`. A browser cannot use any of that: it cannot
//! block on IO, which is why the Machine pattern exists at all.
//!
//! The browser therefore needs its own DRIVER. What it must NOT get is its own
//! copy of the RULES — that is the drift pattern this codebase has reverted
//! TWICE (the 3c/4c machines at `601c2579`, then SendMachine post-`12ffb09f`
//! after 11 sibling-class bugs in one session), and RULE 1 forbids it outright.
//!
//! So the rules live HERE, in `sdk/core`, with ONE owner, and both drivers call
//! them. Native and browser may differ in HOW they perform IO; they may not
//! differ in what a VBC request MEANS.
//!
//! What is portable (this module): signature ordering, certificate assembly,
//! and the local verification of the assembled bundle.
//! What is not (stays with each driver): fetching the OODS reading, running the
//! witness round, and collecting the issuer signatures off it.

// `sdk/core` is no_std-capable (`#![cfg_attr(not(feature = "std"), no_std)]`),
// so the macros this module uses come from `alloc`, not `std` — the same
// imports every sibling module takes. The browser build is exactly the one that
// exercises this: it was the wasm target that caught the omission.
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use axiom_core_logic::types::{VbcIssuerSignature, VBCProofBundle, VBC};
use axiom_core_logic::vbc::VBC_REQUIRED_ISSUERS;
use crate::errors::{ErrorCode, SdkError, SdkResult};

#[derive(Debug, Clone)]
pub struct VbcRequestResult {
    /// The assembled, three-issuer certificate. Already verified locally.
    pub bundle: VBCProofBundle,
    /// The witness round's transaction id (hex).
    pub txid: String,
    /// True when Core signed a PROVISIONAL certificate — no stake proof was
    /// presented, so the lifetime was bounded and the cert **cannot serve as
    /// a witness credential** (`vbc_is_provisional`, enforced 2026-09-01).
    /// It exists to bind a key to a claim, nothing more.
    pub provisional: bool,
}

/// Slot each collected signature into its issuer's position.
///
/// ⚠ ORDER IS LOAD-BEARING. `verify_chain_recursive` pairs `signatures[i]`
/// with `issuer_set[i]`. Witness replies arrive in whatever order the carriers
/// deliver them, so collecting in arrival order yields a certificate whose
/// signatures are each individually valid and collectively verify against the
/// WRONG keys — a failure that reads like forgery and is really a sort order.
///
/// Split out from [`assemble`] so a test can drive THIS, rather than
/// re-deriving the ordering beside it: a test that recomputes the rule it
/// protects cannot fail when the rule changes
/// ([[feedback_checks_that_cannot_fail]]).
///
/// Returns `(signatures in issuer order, signers seen)`.
pub fn order_signatures(
    issuers: &[Vec<u8>],
    collected: &[VbcIssuerSignature],
) -> SdkResult<(Vec<Vec<u8>>, Vec<Vec<u8>>)> {
    let mut slots: Vec<Option<Vec<u8>>> = Vec::new();
    for _ in 0..issuers.len() {
        slots.push(None);
    }
    let mut unknown = 0usize;
    for c in collected {
        match issuers.iter().position(|k| k.as_slice() == c.signer_sphincs_pk.as_slice()) {
            // Slotting by position also gives distinctness for free: a retry
            // that re-collects one issuer overwrites its OWN slot rather than
            // displacing another issuer's.
            Some(i) => slots[i] = Some(c.signature.clone()),
            // A reply from a validator the certificate does not name. It cannot
            // be placed, and dropping it silently would leave an operator
            // debugging a short round with no idea why.
            None => unknown += 1,
        }
    }
    if unknown > 0 {
        return Err(SdkError::fatal(
            ErrorCode::ValidatorRejected,
            format!(
                "{unknown} signature(s) came from validator(s) the certificate \
                 does not name — the round reached issuers other than the three \
                 in issuer_set, so the result could never verify"
            ),
        ));
    }
    let seen = collected.iter().map(|c| c.signer_sphincs_pk.clone()).collect();
    Ok((slots.into_iter().flatten().collect(), seen))
}

pub fn assemble(
    mut unsigned: VBCProofBundle,
    collected: Vec<VbcIssuerSignature>,
    txid: String,
) -> SdkResult<VbcRequestResult> {
    let (sigs, seen) = order_signatures(&unsigned.target_vbc.issuer_set, &collected)?;

    if sigs.len() != VBC_REQUIRED_ISSUERS {
        // The round did not produce what it needed — an outcome of the
        // witness round, not of the caller's arguments.
        return Err(SdkError::fatal(
            ErrorCode::ValidatorRejected,
            format!(
                "certificate needs exactly {} distinct issuers, collected {} \
                 ({} signature(s) from {} distinct issuer(s)) — the round did \
                 not reach three meta-validators, or an issuer refused",
                VBC_REQUIRED_ISSUERS,
                sigs.len(),
                collected.len(),
                seen.len(),
            ),
        ));
    }

    unsigned.target_vbc.signatures = sigs;

    // ⚠ DID THE ISSUERS SIGN *THIS* CERTIFICATE?
    //
    // Each issuer returns the commitment it actually signed.
    //
    // ⚠ RULE 0 §4 — this comment said Lambda "REBUILDS the certificate from the
    // parameters and signs its own reconstruction". That was TRUE, and it was
    // the bug: the rebuild dropped `genesis_lineage`, both OODS baseline fields
    // and the issuers' own certificates, so CL8 refused every request at the
    // first §5.3 issuer lookup and any cert that HAD been signed would have
    // carried three valid signatures over a document this bundle is not. Fixed
    // 2026-09-04 — `commit_vbc_sign` now signs the presented certificate
    // verbatim, checking (never rewriting) the fields an issuer derives.
    //
    // The comparison stays. It is the check that tells "the issuers signed a
    // different certificate" apart from "these signatures are forged", and a
    // cryptographic verify cannot distinguish those two.
    //
    // Checked BEFORE the cryptographic verify because the verify cannot tell
    // the two apart: "signatures do not verify" reads as forgery, when the real
    // answer is "the issuers signed a different certificate, here is the field
    // that differs". Compare against Core's own builder, never a local
    // re-derivation (RULE 1).
    let ours = axiom_core_logic::compute::compute_vbc_signing_payload(&unsigned.target_vbc);

    // ── PER-ISSUER EVIDENCE, GATHERED BEFORE ANY REFUSAL ────────────────────
    //
    // ⚠ RULE 3 §2, one layer up from CL8. On 2026-09-04 this function refused
    // an assembled certificate with "signature 0 matches no eligible signer
    // key" and NOTHING was recorded about which key, which issuer, or whether
    // the signature verified under the pk its own issuer reported. Four facts
    // were separately known and did not add up, and the bundle was not kept —
    // so the next reader had to guess. It is the same defect the CL8 variants
    // fixed inside the guest: a refusal that cannot say what it saw.
    //
    // Three independent questions per issuer, and the ANSWERS DISAGREEING is
    // itself the diagnosis:
    //   in_issuer_set — does the certificate NAME the key that replied?
    //   commitment_ok — did the issuer sign the bytes we assembled?
    //   verifies      — does the signature check out under that same key?
    //
    // `in_issuer_set && commitment_ok && !verifies` means the key the issuer
    // REPORTS is not the key it SIGNED WITH — the certificate names a stale
    // public key. That combination is unreachable by chance.
    let evidence: Vec<String> = collected.iter().enumerate().map(|(i, c)| {
        let in_set = unsigned.target_vbc.issuer_set.iter()
            .position(|k| k.as_slice() == c.signer_sphincs_pk.as_slice());
        let verifies = axiom_core_logic::verify::verify_sphincs(
            &c.signer_sphincs_pk, &ours, &c.signature).is_ok();
        format!(
            "  [{i}] signer_pk={} ({}B) issuer_set_slot={} commitment_ok={} \
verifies_under_its_own_pk={} sig_len={}",
            hex_prefix(&c.signer_sphincs_pk), c.signer_sphincs_pk.len(),
            in_set.map(|n| n.to_string()).unwrap_or_else(|| "NOT-NAMED".into()),
            c.commitment == ours, verifies, c.signature.len(),
        )
    }).collect();
    let dump = format!(
        "VBC request {txid}\n  assembled commitment: {}\n  issuer_set:\n{}\n  \
replies:\n{}\n",
        hex_16(&ours),
        unsigned.target_vbc.issuer_set.iter().enumerate()
            .map(|(i, k)| format!("  [{i}] {} ({}B)", hex_prefix(k), k.len()))
            .collect::<Vec<_>>().join("\n"),
        evidence.join("\n"),
    );
    // Kept on disk too: the bundle is the artifact, and a refusal that throws
    // it away forces the next run to reproduce before it can even look.
    // ⚠ THE ON-DISK DUMP IS NATIVE-ONLY. A browser has no filesystem, and this
    // module now compiles for wasm — the wasm target is what caught it. The
    // DIAGNOSTIC ITSELF (`dump`, returned in the error) is unchanged on both
    // targets: a browser operator sees exactly the same explanation, it is just
    // not also written to a file they could not open anyway.
    // The NAME is computed on both targets so the error text reads the same;
    // only the WRITE is native.
    #[cfg(feature = "std")]
    let dump_file = {
        let dump_path = std::env::var("AXIOM_VBC_DUMP_DIR")
            .unwrap_or_else(|_| ".".to_string());
        format!("{dump_path}/vbc_request_{txid}.diag")
    };
    #[cfg(not(feature = "std"))]
    let dump_file = format!("(no filesystem in this build) vbc_request_{txid}.diag");

    #[cfg(feature = "std")]
    {
        let mut on_disk = dump.clone();
        if let Ok(cbor) = {
            let mut buf = Vec::new();
            ciborium::into_writer(&unsigned, &mut buf).map(|_| buf)
        } {
            on_disk.push_str(&format!("\n  bundle_cbor_hex:\n{}\n", hex::encode(&cbor)));
        }
        let _ = std::fs::write(&dump_file, &on_disk);
    }

    if let Some(bad) = collected.iter().find(|c| c.commitment != ours) {
        return Err(SdkError::fatal(
            ErrorCode::ValidatorRejected,
            format!(
                "the issuers signed a DIFFERENT certificate than the one                  assembled here — issuer commitment {} vs ours {}. Some field of                  the certificate disagrees with what the issuers signed (check                  chain_depth, genesis_lineage, the OODS baseline stamp,                  node_name, proof_cap, issued_at/expires_at and the issuer_set                  order).",
                hex_16(&bad.commitment), hex_16(&ours),
            ),
        ));
    }

    // Time-independent: the certificate's own window is the operator's to
    // read. A local clock that happens to sit outside it must not make an
    // otherwise-valid certificate look forged.
    //
    // CHAIN ONLY, no stamp (§6b.5a, 2026-09-08). What is checked here is what
    // the ISSUERS produced — the Nabla stamp is the NEXT step (`register_vbc`)
    // and cannot exist yet, so the live verifier would refuse every freshly
    // assembled full certificate as `VbcNotRegistered`. The stamp is required
    // where the certificate is PRESENTED (Core, at the claim and at witness
    // time), which is where this candidate goes after registration.
    axiom_core_logic::vbc::verify_vbc_bundle_historical(&unsigned, 0).map_err(|e| {
        SdkError::fatal(
            ErrorCode::ValidatorRejected,
            format!(
                "assembled certificate does NOT verify ({e:?}). The evidence \
                 below is what the refusal SAW — read it before theorising; a \
                 reply that is named, commitment-matched and yet does not \
                 verify under its own reported key means the certificate names \
                 a public key that is not the one that signed.\n{dump}\n  \
(bundle written to {dump_file})"
            ),
        )
    })?;

    let provisional = axiom_core_logic::validation::vbc_is_provisional(
        unsigned.target_vbc.issued_at,
        unsigned.target_vbc.expires_at,
    );

    Ok(VbcRequestResult {
        bundle: unsigned,
        txid,
        provisional,
    })
}

pub fn hex_prefix(b: &[u8]) -> String {
    hex::encode(&b[..8.min(b.len())])
}

pub fn hex_16(b: &[u8; 32]) -> String {
    b[..8].iter().map(|x| format!("{x:02x}")).collect()
}

pub fn issuer_count_message(n: usize) -> String {
    format!(
        "a certificate request must name exactly {} issuers, but \
         config.validators holds {n} — the issuer set is signed INTO the \
         certificate, so the round must reach exactly the three it names. \
         Supply the three intended meta-validators and nothing else.",
        VBC_REQUIRED_ISSUERS,
    )
}

// ═══════════════════════════════════════════════════════════════════════════
// §6b VBC REGISTRATION — the operator's leg, PORTABLE half.
//
// Native (`axiom-sdk::validator_join::register_vbc`) and the browser differ
// only in HOW the bytes reach Nabla; what a registration request MEANS lives
// here once. The browser cannot block on IO, so it gets two sync halves —
// build the request, apply the response — and ships the bytes itself.
// ═══════════════════════════════════════════════════════════════════════════

use axiom_core_logic::nabla_wire::WireMessage;
use axiom_core_logic::wire_client::{RegisterVbcRequest, RegisterVbcResponse};

/// ValidatorJoin §6b.13 — the `stake_floor_until` a register of `vbc` DECLARES
/// for this wallet's head. A GENESIS stake wallet that has never transacted
/// (`wallet_seq == 0`) is registered against the head Nabla DERIVES (§6c), whose
/// floor is `genesis::derived_head_stake_floor_until(vbc)` — Core's one owner;
/// every other wallet declares the floor its own state carries. Convenience,
/// not security (RULE 5): Nabla proves the declared value against the head.
pub fn declared_stake_floor_for_register(
    vbc: &VBC,
    wallet_pk: &[u8],
    wallet_seq: u64,
    wallet_stake_floor_until: u64,
) -> u64 {
    if wallet_seq == 0 && axiom_core_logic::genesis::genesis_opening_balance(wallet_pk) > 0 {
        axiom_core_logic::genesis::derived_head_stake_floor_until(vbc)
    } else {
        wallet_stake_floor_until
    }
}

/// Build the signed `RegisterVbcRequest` for `bundle.target_vbc`, from the
/// stake wallet's OWN view of itself (`Registration` discipline: declared, then
/// proven by Nabla's recompute against its head). `sign` is the wallet's
/// Ed25519 signer — the key MUST be the target's `subject_pubkey_ed25519`, and
/// this refuses otherwise rather than sending a request Nabla will refuse anyway.
///
/// ForkSettlement R42/R42a (wave 4a): the request carries the bundle's
/// `supporting_vbcs` so Nabla verifies the WHOLE stamped bundle
/// (`vbc::verify_vbc_bundle(stamped, 0)`) before the certificate enters its
/// witness directory — a bare target cannot be chain-verified.
pub fn build_register_vbc_request(
    bundle: &VBCProofBundle,
    wallet_pk: &[u8],
    wallet_address: &str,
    declared_balance: u64,
    declared_hibernation_until: u64,
    declared_wall_clock_lock: u64,
    declared_emission_claimed_epoch: u64, // §4.2a — the sixth §15 field, same rule as the lock
    declared_stake_floor_until: u64, // ValidatorJoin §6b.13 — the seventh §15 field, same rule
    declared_wallet_format: axiom_core_logic::types::WalletFormat, // §6b.13 — the format block
    sign: impl FnOnce(&[u8]) -> SdkResult<Vec<u8>>,
) -> SdkResult<Vec<u8>> {
    let vbc = &bundle.target_vbc;
    if vbc.nabla_registration.is_some() {
        return Err(SdkError::fatal(
            ErrorCode::InternalError,
            "this certificate already carries a Nabla stamp — nothing to register".to_string(),
        ));
    }
    if vbc.subject_pubkey_ed25519.as_slice() != wallet_pk {
        return Err(SdkError::fatal(
            ErrorCode::InternalError,
            "this wallet is not the certificate's stake wallet (subject_pubkey_ed25519 differs) — \
             only the wallet the certificate names can register it".to_string(),
        ));
    }
    // Option-C: the SMT identity IS the pk; the tier buckets it. Fail closed to
    // Standard (3) exactly as the register path does.
    let wallet_id: [u8; 32] = wallet_pk.try_into().map_err(|_| SdkError::fatal(
        ErrorCode::InternalError, "wallet pk is not 32 bytes".to_string()))?;
    let k_tier: u8 = axiom_core_logic::wallet_id::extract_security_level(wallet_address)
        .map(|(k, _)| k)
        .unwrap_or(3);
    let vbc_hash = axiom_core_logic::compute::compute_vbc_signing_payload(vbc);
    let payload = axiom_core_logic::compute::compute_vbc_register_request_payload(&vbc_hash, &wallet_id, k_tier);
    let client_sig = sign(&payload)?;
    let msg = WireMessage::RegisterVbcRequest(RegisterVbcRequest {
        vbc: vbc.clone(),
        wallet_id,
        k_tier,
        declared_balance,
        declared_hibernation_until,
        declared_wall_clock_lock,
        declared_emission_claimed_epoch,
        declared_stake_floor_until,
        declared_wallet_format,
        client_sig,
        supporting_vbcs: bundle.supporting_vbcs.clone(),
    });
    let mut buf = Vec::new();
    ciborium::into_writer(&msg, &mut buf).map_err(|e| SdkError::fatal(
        ErrorCode::InternalError, format!("RegisterVbcRequest encode failed: {e}")))?;
    Ok(buf)
}

/// Decode Nabla's reply and, on `OK`, return `vbc` with the stamp attached —
/// AFTER verifying it with Core's own `verify_vbc_stamp`, so a stamp the
/// network would refuse is never written to disk. A refusal comes back as a
/// fatal error carrying Nabla's `status` and reason verbatim — except `WAIT`
/// (no provenance verdict on the stake head yet, ForkSettlement §9r F-1(c)),
/// which is RETRYABLE.
pub fn apply_register_vbc_response(vbc: &VBC, response_bytes: &[u8]) -> SdkResult<VBC> {
    let msg: WireMessage = ciborium::from_reader(response_bytes).map_err(|e| SdkError::retryable(
        ErrorCode::InternalError, format!("RegisterVbcResponse decode failed: {e}")))?;
    let resp: RegisterVbcResponse = match msg {
        WireMessage::RegisterVbcResponse(r) => r,
        other => return Err(SdkError::retryable(
            ErrorCode::InternalError,
            format!("expected RegisterVbcResponse, Nabla sent {:?}", core::mem::discriminant(&other)),
        )),
    };
    // ForkSettlement §9r F-1(c) (KI#244) — `WAIT`: the Nabla has no provenance
    // verdict for the stake head YET (record-AE fills it); retry, it is not a
    // refusal. Every other non-OK status is the answer (fatal).
    if resp.status == "WAIT" {
        return Err(SdkError::retryable(
            ErrorCode::ValidatorRejected,
            format!("Nabla cannot judge the stake head yet — retry: {}", resp.error),
        ));
    }
    if resp.status != "OK" {
        return Err(SdkError::fatal(
            ErrorCode::ValidatorRejected,
            format!("Nabla refused to register the certificate: {} — {}", resp.status, resp.error),
        ));
    }
    let stamp = resp.stamp.ok_or_else(|| SdkError::fatal(
        ErrorCode::InternalError, "Nabla said OK but sent no stamp".to_string()))?;
    let mut stamped = vbc.clone();
    stamped.nabla_registration = Some(stamp);
    axiom_core_logic::validation::verify_vbc_stamp(&stamped).map_err(|e| SdkError::fatal(
        ErrorCode::ValidatorRejected,
        format!("Nabla's stamp does not verify under Core's rules ({e}) — not saved"),
    ))?;
    Ok(stamped)
}

// ── The operator's certificate file: Core's `VBCProofBundle` in CBOR ─────────
//
// ValidatorJoin §6b.12 point 5 (the owner, 2026-09-15: "close the gap, make
// vbc_from_operator_json read CBOR"). The JSON reader/writer that stood here built
// a `VBC` field by field — a hand-rolled copy the mirror-struct gate cannot see.
// The file every validator, operator and gate reads is the bundle: Lambda and
// ANTIE load it, `core-bin --vbc` loads it, and these two are a plain decode /
// encode of the Core type, nothing parsed by hand.

/// Decode a certificate bundle file (`config/vbc-bundle.cbor`).
pub fn vbc_bundle_from_cbor(bytes: &[u8]) -> SdkResult<VBCProofBundle> {
    ciborium::from_reader(bytes).map_err(|e| SdkError::fatal(ErrorCode::InternalError, format!(
        "not a CBOR VBCProofBundle ({e}) — certificates are config/vbc-bundle.cbor files (ValidatorJoin §6b.12)")))
}

/// Encode a certificate bundle for `config/vbc-bundle.cbor`.
pub fn vbc_bundle_to_cbor(bundle: &VBCProofBundle) -> SdkResult<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::into_writer(bundle, &mut out).map_err(|e| SdkError::fatal(
        ErrorCode::InternalError, format!("VBCProofBundle encode failed: {e}")))?;
    Ok(out)
}

#[cfg(test)]
mod registration_tests {
    use super::*;

    /// The bundle file round-trips every signed field and the stamp — a field dropped or
    /// defaulted would make every issuer signature fail on reload.
    #[test]
    fn bundle_file_round_trips_the_signed_preimage_and_the_stamp() {
        let vbc = VBC {
            genesis_lineage: [7u8; 32],
            network_size_baseline: 12,
            baseline_tick: 34,
            version: 0x09,
            validator_id: *blake3::hash(&[9u8; 32]).as_bytes(),
            subject_pubkey_sphincs: vec![9u8; 32],
            subject_pubkey_dilithium: vec![1u8; 4],
            subject_pubkey_ed25519: vec![2u8; 32],
            pgp_fingerprint: vec![],
            node_name: "cand-x".to_string(),
            proof_cap: "dmap".to_string(),
            issued_at: 100,
            expires_at: 200,
            chain_depth: 1,
            issuer_set: vec![vec![3u8; 32], vec![4u8; 32], vec![5u8; 32]],
            signatures: vec![vec![6u8; 8]; 3],
            max_tx: 0,
            founding_vbc_hash: [8u8; 32],
            nabla_registration: Some(axiom_core_logic::types::NablaVbcStamp {
                vbc_hash: [1u8; 32], wallet_pk: [2u8; 32], balance: 5, tick: 6,
                nabla_node_pk: [3u8; 32], nabla_signature: vec![4u8; 64],
                nbc_issuer_pk: vec![5u8; 32], nbc_signature: vec![6u8; 16], nbc_commitment: vec![7u8; 40],
            }),
        };
        let bundle = VBCProofBundle { target_vbc: vbc.clone(), supporting_vbcs: vec![], candidacy_pulse: None, renewal_work_receipt: None };
        let back = vbc_bundle_from_cbor(&vbc_bundle_to_cbor(&bundle).unwrap()).unwrap().target_vbc;
        assert_eq!(
            axiom_core_logic::compute::compute_vbc_signing_payload_bytes(&back),
            axiom_core_logic::compute::compute_vbc_signing_payload_bytes(&vbc),
        );
        let st = back.nabla_registration.expect("stamp survives");
        assert_eq!(st.vbc_hash, [1u8; 32]);
        assert_eq!(st.nbc_commitment, vec![7u8; 40]);
        assert!(vbc_bundle_from_cbor(br#"{"subject_pubkey_sphincs_hex":"09"}"#).is_err(), "JSON is not a certificate file");
    }

    /// ForkSettlement §9r F-1(c) (KI#244) — Nabla's `WAIT` (no provenance
    /// verdict on the stake head yet) is RETRYABLE; `REFUSED` stays fatal.
    /// MUTATION (run 2026-10-02): delete the `WAIT` arm ⇒ RED (WAIT fatal).
    #[test]
    fn register_vbc_wait_is_retryable_refused_is_fatal() {
        let vbc = VBC {
            genesis_lineage: [0u8; 32], network_size_baseline: 0, baseline_tick: 0, version: 9,
            validator_id: [0u8; 32], subject_pubkey_sphincs: vec![9u8; 32],
            subject_pubkey_dilithium: vec![], subject_pubkey_ed25519: vec![2u8; 32],
            pgp_fingerprint: vec![], node_name: String::new(), proof_cap: String::new(),
            issued_at: 0, expires_at: 0, chain_depth: 0, issuer_set: vec![], signatures: vec![],
            max_tx: 0, founding_vbc_hash: [0u8; 32], nabla_registration: None,
        };
        let answer = |status: &str| {
            let mut b = Vec::new();
            ciborium::into_writer(&WireMessage::RegisterVbcResponse(RegisterVbcResponse {
                status: status.into(), stamp: None, error: "why".into(),
            }), &mut b).unwrap();
            apply_register_vbc_response(&vbc, &b).expect_err("no stamp")
        };
        assert_eq!(answer("WAIT").recovery, crate::errors::Recovery::Retry, "WAIT must be retryable");
        assert_ne!(answer("REFUSED").recovery, crate::errors::Recovery::Retry, "REFUSED is the answer");
        assert_ne!(answer("CONSUMED").recovery, crate::errors::Recovery::Retry);
    }

    #[test]
    fn a_genesis_stake_wallet_declares_the_derived_heads_floor() {
        // ValidatorJoin §6b.13 / §6c — the first genesis stake key, read from the
        // compiled list's source (`<wallet_id> <ed25519_pk_hex>` per line).
        let line = include_str!("../../../core/logic/genesis_lockup_wallets.txt")
            .lines().find(|l| !l.trim().is_empty() && !l.starts_with('#')).expect("list is non-empty");
        let gpk: [u8; 32] = hex::decode(line.split_whitespace().nth(1).unwrap()).unwrap().try_into().unwrap();
        assert!(axiom_core_logic::genesis::genesis_opening_balance(&gpk) > 0, "fixture must be a genesis stake key");
        let mut vbc = VBC {
            genesis_lineage: [0u8; 32], network_size_baseline: 0, baseline_tick: 0, version: 9,
            validator_id: [0u8; 32], subject_pubkey_sphincs: vec![9u8; 32],
            subject_pubkey_dilithium: vec![], subject_pubkey_ed25519: gpk.to_vec(),
            pgp_fingerprint: vec![], node_name: String::new(), proof_cap: String::new(),
            issued_at: 0, expires_at: 0, chain_depth: 0, issuer_set: vec![], signatures: vec![],
            max_tx: 0, founding_vbc_hash: [0u8; 32], nabla_registration: None,
        };
        vbc.expires_at = 9_999_999;
        // Never transacted → Nabla DERIVES the head, whose floor is the cert's expiry.
        // MUTATION: return `wallet_stake_floor_until` unconditionally ⇒ RED.
        assert_eq!(declared_stake_floor_for_register(&vbc, &gpk, 0, 0),
            axiom_core_logic::genesis::derived_head_stake_floor_until(&vbc));
        assert_eq!(declared_stake_floor_for_register(&vbc, &gpk, 0, 0), 9_999_999);
        // Transacted → a real head; declare the wallet's own floor.
        assert_eq!(declared_stake_floor_for_register(&vbc, &gpk, 3, 77), 77);
        // Not a genesis key → always the wallet's own floor.
        assert_eq!(declared_stake_floor_for_register(&vbc, &[9u8; 32], 0, 0), 0);
    }

    #[test]
    fn build_request_refuses_a_wallet_that_is_not_the_certificates_stake_wallet() {
        let mut vbc = VBC {
            genesis_lineage: [0u8; 32], network_size_baseline: 0, baseline_tick: 0, version: 9,
            validator_id: [0u8; 32], subject_pubkey_sphincs: vec![9u8; 32],
            subject_pubkey_dilithium: vec![], subject_pubkey_ed25519: vec![2u8; 32],
            pgp_fingerprint: vec![], node_name: String::new(), proof_cap: String::new(),
            issued_at: 0, expires_at: 0, chain_depth: 0, issuer_set: vec![], signatures: vec![],
            max_tx: 0, founding_vbc_hash: [0u8; 32], nabla_registration: None,
        };
        let other_pk = [3u8; 32];
        let bundle_of = |v: &VBC| VBCProofBundle { target_vbc: v.clone(), supporting_vbcs: vec![], candidacy_pulse: None, renewal_work_receipt: None };
        let r = build_register_vbc_request(&bundle_of(&vbc), &other_pk, "x", 0, 0, 0, 0, 0, axiom_core_logic::types::WalletFormat::CURRENT, |_| Ok(vec![0u8; 64]));
        assert!(r.is_err(), "a stranger's wallet must not be able to build the request");
        vbc.subject_pubkey_ed25519 = other_pk.to_vec();
        let ok = build_register_vbc_request(&bundle_of(&vbc), &other_pk, "x", 0, 0, 0, 0, 0, axiom_core_logic::types::WalletFormat::CURRENT, |_| Ok(vec![0u8; 64]));
        assert!(ok.is_ok());
    }

    /// The wire request carries the bundle's `supporting_vbcs` verbatim (Nabla
    /// verifies the WHOLE stamped bundle, not the target alone). Mutation:
    /// `supporting_vbcs: vec![]` in `build_register_vbc_request` → red.
    #[test]
    fn build_request_carries_the_bundles_supporting_vbcs() {
        let vbc = VBC {
            genesis_lineage: [0u8; 32], network_size_baseline: 0, baseline_tick: 0, version: 9,
            validator_id: [0u8; 32], subject_pubkey_sphincs: vec![9u8; 32],
            subject_pubkey_dilithium: vec![], subject_pubkey_ed25519: vec![2u8; 32],
            pgp_fingerprint: vec![], node_name: String::new(), proof_cap: String::new(),
            issued_at: 0, expires_at: 0, chain_depth: 0, issuer_set: vec![], signatures: vec![],
            max_tx: 0, founding_vbc_hash: [0u8; 32], nabla_registration: None,
        };
        let mut s1 = vbc.clone();
        s1.node_name = "issuer-1".into();
        let mut s2 = vbc.clone();
        s2.node_name = "issuer-2".into();
        let bundle = VBCProofBundle {
            target_vbc: vbc, supporting_vbcs: vec![s1, s2], candidacy_pulse: None, renewal_work_receipt: None,
        };
        let bytes = build_register_vbc_request(&bundle, &[2u8; 32], "x", 0, 0, 0, 0, 0, axiom_core_logic::types::WalletFormat::CURRENT, |_| Ok(vec![0u8; 64])).unwrap();
        match ciborium::from_reader::<WireMessage, _>(bytes.as_slice()).unwrap() {
            WireMessage::RegisterVbcRequest(r) => {
                let names: Vec<_> = r.supporting_vbcs.iter().map(|v| v.node_name.as_str()).collect();
                assert_eq!(names, vec!["issuer-1", "issuer-2"], "supporting_vbcs carried in order");
            }
            other => panic!("expected RegisterVbcRequest, got {other:?}"),
        }
    }
}
