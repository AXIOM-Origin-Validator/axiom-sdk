//! Ark offline ⟠→⟠ trade orchestration (P3.7, BUILD_ARK §3.3, YPX-010 §11).
//!
//! `no_std`, byte-in / byte-out, zero IO: this module composes the EXISTING no_std
//! builders (`ump::build_send_transaction`, `axiom_core_logic::cheque_build`,
//! `ark::{compute_ci_factors, evaluate_ci}`, `ReceiverWitness`) into the four-leg
//! offline trade. It performs NO Core execution and NO IO — the native driver
//! (`axiom-sdk`, which owns `run_cl1` / `run_cl5` / the AVM) runs Core and moves the
//! bytes; the Python soak drives that driver. Keeping the orchestration here means the
//! SDK assembles nothing on its own (CLAUDE.md §12): every artifact is produced by a
//! shared builder.
//!
//! The four legs (§11.2):
//!   R0  receiver → sender : payment request (amount, receiver identity) — app-level
//!   S1  sender  → receiver: `WitnessRequest` (tx + sender sig + CI evidence)
//!   R2  receiver → sender : the `ReceiverWitness` (co-signature), emitted ONLY after an
//!                           explicit app accept of the receiver-computed CI (§11.6)
//!   S3  sender  → receiver: the k=0 cheque the receiver redeems locally (CL5, k=0 profile)
//!
//! Level-1 enforcement (§11.7): a session opens ONLY when BOTH wallet_ids are the k=0
//! Ark tier. Everything here fails closed to "not an Ark trade" on a non-Ark id.

use alloc::string::String;
use alloc::vec::Vec;

use ed25519_dalek::Signer;

use axiom_core_logic::ark::{compute_ci_factors, evaluate_ci, CIStatus};
use axiom_core_logic::cheque_build::{build_cheque_unsigned, ChequeIssuerContext};
use axiom_core_logic::types::{
    ConfidenceIndex, FactChain, ReceiverWitness, Transaction, ValidatorCheque,
};
use axiom_core_logic::wallet_id::{extract_security_level, K_ARK};

use crate::errors::{ErrorCode, SdkError, SdkResult};

/// §11.7 level-1 gate — true iff `wallet_id` is the k=0 Ark tier. Fails closed on a
/// malformed id (a mangled id is not an Ark endpoint).
pub fn is_ark_tier(wallet_id: &str) -> bool {
    matches!(extract_security_level(wallet_id), Ok((K_ARK, _)))
}

/// Open-session gate (§11.7): both parties must be k=0.
pub fn ark_session_open(sender_wallet_id: &str, receiver_wallet_id: &str) -> SdkResult<()> {
    if is_ark_tier(sender_wallet_id) && is_ark_tier(receiver_wallet_id) {
        Ok(())
    } else {
        Err(SdkError::fatal(
            ErrorCode::InternalError,
            "ark session requires BOTH wallet_ids at the k=0 Ark tier (§11.7)",
        ))
    }
}

// ── Receiver side (the witness) ──────────────────────────────────────────────

/// Leg R1: the receiver's CI decision at the till (§11.6). The receiver takes the
/// sender's Core-signed CI (read from the sender's k=3 receipt — the receipt whose
/// k-witness signatures the receiver has already verified, P3.6) and its OWN live view,
/// and scores GREEN/YELLOW/RED with the existing `evaluate_ci`. This does NOT witness —
/// per §11.6 the receiver session must NOT emit R2 without an explicit app accept.
///
/// `receiver_now` is the receiver's monotonic clock (unix secs); `live_tick` is the
/// Nabla-attested current tick IFF the receiver reached the network (None = dark, L
/// neutral). The staleness/two-clock factors that depend on "now" are added here — no
/// past signature can carry them. `sender_nabla_healthy` is read off the sender's
/// presented k=3 receipt `oods_flag.healthy` — TIGHTEN-ONLY (paper3 v0.18 §6): it can
/// only lower the score, never rescue the L clamp; pass `true` when the receipt
/// carries no flag (flagless ⇒ no corroborating evidence either way).
pub fn ark_receiver_confidence(
    sender_ci: &ConfidenceIndex,
    ark_amount: u64,
    receiver_now: u64,
    live_tick: Option<u64>,
    sender_nabla_healthy: bool,
) -> CIStatus {
    evaluate_ci(sender_ci, receiver_now, ark_amount, live_tick, sender_nabla_healthy)
}

/// Leg R2: AFTER an explicit app accept, the receiver's own wallet key signs the k=0
/// send link's fact commitment → the `ReceiverWitness`. This one Ed25519 signature IS
/// the k=0 witness (floor 1, P3.1) that Core's receiver-eligibility branch verifies
/// (P3.2). The receiver signs EXACTLY the transition the sender presented — the same
/// `compute_fact_commitment` bytes the k=3 Dilithium witnesses would sign online.
///
/// The commitment inputs mirror a k=0 send link: `sender_anchor = None` (send-side),
/// `required_k = K_ARK` (the k=0 link Core's `ArkSendFinalize` assembles and verifies
/// under `link.required_k == K_ARK` — bound into the commitment since Fork Settlement
/// R4, 2026-09-28), no inherited taint (Ark provenance), `burn_target = None`.
#[allow(clippy::too_many_arguments)]
pub fn ark_receiver_witness(
    receiver_private_key: &[u8],
    receiver_public_key: &[u8],
    txid: [u8; 32],
    previous_state_id: [u8; 32],
    new_state_id: [u8; 32],
    amount: u64,
    is_dev_class: bool,
) -> SdkResult<ReceiverWitness> {
    let commitment = axiom_core_logic::fact::compute_fact_commitment(
        &txid,
        &previous_state_id,
        &new_state_id,
        amount,
        None,          // send-side link: no sender_anchor
        is_dev_class,
        axiom_core_logic::wallet_id::K_ARK, // the k=0 send link's own required_k (R4)
        &[],           // Ark links never inherit taint (YPX-001 §1.5.1a)
        None,          // not a burn
    );
    let sk: [u8; 32] = receiver_private_key
        .try_into()
        .map_err(|_| SdkError::fatal(ErrorCode::InternalError, "receiver sk not 32 bytes"))?;
    let pk: [u8; 32] = receiver_public_key
        .try_into()
        .map_err(|_| SdkError::fatal(ErrorCode::InternalError, "receiver pk not 32 bytes"))?;
    let signature = ed25519_dalek::SigningKey::from_bytes(&sk)
        .sign(&commitment)
        .to_bytes();
    Ok(ReceiverWitness { receiver_pk: pk, signature })
}

// ── Sender side (the k=0 issuer) ─────────────────────────────────────────────

/// Leg S1: build the Ark→Ark send `Transaction` the sender presents to the receiver.
/// Reuses `ump::build_send_transaction` unchanged — an Ark send is an ordinary send
/// between two k=0 tier addresses; the offline profile is derived from the tier, not a
/// flag (BUILD_ARK line 438). The native driver runs CL1 over this to produce the send
/// proof, then wraps it in the existing `WitnessRequest` UMP.
#[allow(clippy::too_many_arguments)]
pub fn ark_sender_build_trade_tx(
    sender_private_key: &[u8],
    sender_public_key: &[u8],
    sender_ark_wallet_id: &str,
    receiver_ark_wallet_id: &str,
    consumed_state_id: [u8; 32],
    wallet_seq: u64,
    amount: u64,
    reference: &str,
    nonce: u64,
    epoch: u64,
    core_id: [u8; 32],
) -> SdkResult<Transaction> {
    ark_session_open(sender_ark_wallet_id, receiver_ark_wallet_id)?;
    crate::ump::build_send_transaction(
        sender_private_key,
        sender_public_key,
        sender_ark_wallet_id,
        receiver_ark_wallet_id,
        None,
        consumed_state_id,
        wallet_seq,
        amount,
        reference,
        nonce,
        epoch,
        core_id,
        None, // no scar passcode on an offline trade
    )
}

/// Leg S3: after ingesting the receiver's witness (R2) and finalizing the send link, the
/// sender's Core builds the k=0 cheque the receiver redeems locally. The sender is the
/// ISSUER (no validators offline): its wallet key signs, `vbc_bundle = None`, `rate_bps
/// = 0` (fees settle at reconciliation, §12). Built via the SHARED `build_cheque_unsigned`
/// (P3.5) so the k=0 and online cheques are byte-shape-identical.
#[allow(clippy::too_many_arguments)]
pub fn ark_sender_build_cheque(
    sender_private_key: &[u8],
    sender_public_key: &[u8],
    transaction: &Transaction,
    txid: [u8; 32],
    state_hash: [u8; 32],
    produced_state_id: [u8; 32],
    sender_fact_chain: Option<FactChain>,
    execution_proof_bytes: &[u8],
    dmap_input_hash: [u8; 32],
    dmap_output_hash: [u8; 32],
    created_at: u64,
    // YP §26.17.6.5 B4 — the certificates of `sender_fact_chain`'s witnesses,
    // riding the k=0 cheque so the receiver's CL5 can bind them. The new k=0
    // link has no validator witness; the chain BEHIND it does (KI#217).
    fact_certificates: Vec<axiom_core_logic::types::VBCProofBundle>,
) -> SdkResult<ValidatorCheque> {
    let sk: [u8; 32] = sender_private_key
        .try_into()
        .map_err(|_| SdkError::fatal(ErrorCode::InternalError, "sender sk not 32 bytes"))?;
    // The k=0 issuer identity = the sender's own wallet key. `issuer_id` mirrors the
    // validator_id shape (`BLAKE3(pk)`) so downstream reads are uniform.
    let issuer_id = *blake3::hash(sender_public_key).as_bytes();
    let issuer = ChequeIssuerContext {
        issuer_id,
        issuer_pk: sender_public_key.to_vec(),
        vbc_bundle: None,
        carrier_type: String::from("ark"),
        carrier_address: String::new(),
        rate_bps: 0,
        created_at,
    };
    let mut cheque = build_cheque_unsigned(
        transaction,
        txid,
        state_hash,
        produced_state_id,
        sender_fact_chain,
        execution_proof_bytes,
        None, // no ZKP nonce on the DMAP k=0 path
        1,    // proof_type = DMAP
        dmap_input_hash,
        dmap_output_hash,
        None, // no sticky Nabla hint offline
        None, // no oracle claim
        fact_certificates, // YP §26.17.6.5 B4 — the chain behind the k=0 link has validator witnesses
        &issuer,
    );
    // The sender signs the cheque commitment with its OWN wallet key (there is no
    // validator). Core CL5's k=0 profile (P3.4) verifies this against the cheque's
    // sender_wallet_pk; the FACT link's receiver_witness (P3.2) carries the k=0 quorum.
    let commitment = axiom_core_logic::compute::compute_cheque_commitment(
        &cheque.txid,
        &cheque.state_hash,
        &cheque.produced_state_id,
        &cheque.sender_wallet_id,
        &cheque.receiver_wallet_id,
        cheque.amount,
        cheque.epoch,
        cheque.created_at,
        cheque.rate_bps,
        &cheque.dmap_input_hash,
        &cheque.dmap_output_hash,
        cheque.oracle_claim.as_ref(),
        cheque.recall_target_tx_id.as_ref(),
    );
    cheque.signature = ed25519_dalek::SigningKey::from_bytes(&sk)
        .sign(&commitment)
        .to_bytes()
        .to_vec();
    Ok(cheque)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn ark_id(email: &str, pk: &[u8; 32]) -> String {
        axiom_core_logic::wallet_id::generate_all_wallet_ids(email, "42", pk)
            .unwrap()
            .into_iter()
            .find(|(_, k, _, _)| *k == K_ARK)
            .map(|(a, _, _, _)| a)
            .unwrap()
    }

    #[test]
    fn session_opens_only_between_two_ark_tiers() {
        let pk = [7u8; 32];
        let ark = ark_id("a@x.com", &pk);
        let normal = axiom_core_logic::wallet_id::generate_all_wallet_ids("a@x.com", "42", &pk)
            .unwrap().into_iter().find(|(_, k, _, _)| *k == 3).map(|(a, _, _, _)| a).unwrap();
        assert!(ark_session_open(&ark, &ark).is_ok());
        assert!(ark_session_open(&ark, &normal).is_err(), "k=0 × k=3 is not an Ark trade");
        assert!(ark_session_open(&normal, &ark).is_err());
        assert!(ark_session_open("garbage", &ark).is_err(), "malformed id fails closed");
    }

    // The receiver's witness is a valid Ed25519 signature by its wallet key over the
    // EXACT fact commitment Core's k=0 eligibility branch (P3.2) recomputes and verifies.
    #[test]
    fn receiver_witness_signs_the_fact_commitment() {
        use ed25519_dalek::{SigningKey, Verifier};
        let sk = SigningKey::from_bytes(&[0x5Au8; 32]);
        let pk = sk.verifying_key().to_bytes();

        let (txid, prev, new, amount) = ([1u8; 32], [2u8; 32], [3u8; 32], 5_000u64);
        let rw = ark_receiver_witness(sk.to_bytes().as_slice(), &pk, txid, prev, new, amount, false)
            .expect("witness");
        assert_eq!(rw.receiver_pk, pk);

        // Recompute the same commitment Core would and verify the signature — this is
        // exactly what verify_k0_ark_receiver_witness does on-chain.
        let commitment = axiom_core_logic::fact::compute_fact_commitment(
            &txid, &prev, &new, amount, None, false, axiom_core_logic::wallet_id::K_ARK, &[], None,
        );
        let sig = ed25519_dalek::Signature::from_bytes(&rw.signature);
        assert!(sk.verifying_key().verify(&commitment, &sig).is_ok(),
            "receiver witness must verify against the fact commitment");
    }

    // Fork Settlement R4 (2026-09-28): the SDK's receiver witness must verify under
    // CORE's verifier on the k=0 link `ArkSendFinalize` assembles (`required_k =
    // K_ARK`). Driven through `verify_fact_chain` (the real Core check, not a
    // recompute beside it), so an SDK that signed under any other k goes red here.
    #[test]
    fn ark_receiver_witness_binds_k_ark() {
        use axiom_core_logic::types::{FactChain, FactLink, ReceiverWitness};
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0x5Bu8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let (txid, prev, new, amount) = ([7u8; 32], [8u8; 32], [9u8; 32], 4_000u64);
        let rw = ark_receiver_witness(sk.to_bytes().as_slice(), &pk, txid, prev, new, amount, false)
            .expect("witness");
        let link = |k: u8| FactLink {
            tx_id: txid, previous_state_id: prev, new_state_id: new, amount,
            required_k: k, tick: 0, witnesses: alloc::vec::Vec::new(),
            nabla_confirmation: None, burn_proof: None, burn_target_tx_id: None,
            sender_anchor: None, is_dev_class: false, recall_proof: None,
            out_of_order_confirmation: None,
            inherited_scar_txids: alloc::vec::Vec::new(),
            inherited_scar_resolutions: alloc::vec::Vec::new(),
            receiver_witness: Some(ReceiverWitness { receiver_pk: rw.receiver_pk, signature: rw.signature }),
        };
        let trust = axiom_core_logic::fact::FactTrust::new(&[], None);
        let chain = FactChain { checkpoint: None, links: alloc::vec![link(axiom_core_logic::wallet_id::K_ARK)] };
        assert!(axiom_core_logic::fact::verify_fact_chain(&chain, &trust).is_ok(),
            "the SDK witness must verify on Core's k=0 link");
    }

    // A strong-but-stale sender caps at RED once the receiver measures a live tick
    // (the L gate) — the receiver-computed CI decision, no sender say-so.
    #[test]
    fn receiver_confidence_fires_L_on_a_live_tick() {
        let sender_ci = ConfidenceIndex {
            wallet_pk: vec![1u8; 32], last_k3_at: 1000, ark_tx_count_since_k3: 20,
            k3_balance: 1_000_000, ark_tx_mean_amount: 10_000, ark_validator_count: 5,
            has_fact_scar: false, has_any_k3: true, conflict_count: 0,
            validator_signature: vec![], issuer_validator_pk: vec![],
        };
        let dark = ark_receiver_confidence(&sender_ci, 5_000, 9_999_999, None, true);
        let live = ark_receiver_confidence(&sender_ci, 5_000, 9_999_999, Some(9_999_999), true);
        assert_eq!(live, CIStatus::Red, "provably-live world + ancient last-k3 → RED");
        assert_ne!(dark, CIStatus::Red, "dark receiver cannot fire L");
    }
}
