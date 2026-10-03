//! Redeem protocol primitives — pure functions, zero IO.
//!
//! These are the building blocks for `wallet.redeem()`. Each function
//! implements one step of the redeem protocol (YP §4.6, CL5).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::errors::SdkResult;

/// Compute the redeem hash that the receiver signs to prove authorization.
///
/// Algorithm: `BLAKE3("AXIOM_REDEEM" || txid_bytes || receiver_pk)`.
/// Must match soak_test_v2.py line 1603-1612.
pub fn compute_redeem_hash(txid_hex: &str, receiver_pk: &[u8]) -> SdkResult<Vec<u8>> {
    let txid_bytes = hex::decode(txid_hex).map_err(|_| {
        crate::errors::SdkError::fatal(
            crate::errors::ErrorCode::ChequeNotFound,
            "Invalid txid hex in cheque",
        )
    })?;

    // Pattern 1 sweep — ONE builder, owned by Core
    // (`compute_redeem_request_commitment`). This value is the redeem request
    // commitment; re-deriving it here is the signer/verifier split that
    // produced KI#54.
    // Core's builder takes a fixed 32-byte txid. Fail CLOSED on any other
    // length rather than padding or truncating: a wrong-length txid would
    // otherwise hash to a commitment no validator can reproduce, surfacing as
    // an unexplainable redeem rejection instead of a clear input error.
    let txid32: [u8; 32] = txid_bytes.as_slice().try_into().map_err(|_| {
        crate::errors::SdkError::from_code(
            crate::errors::ErrorCode::ChequeNotFound,
            format!("txid must be 32 bytes, got {}", txid_bytes.len()),
        )
    })?;
    let hash = blake3::Hash::from(
        axiom_core_logic::compute::compute_redeem_request_commitment(&txid32, receiver_pk),
    );
    Ok(hash.as_bytes().to_vec())
}

/// Extract the txid hex from a cheque_id ("txid_hex:sender_wallet_id").
pub fn txid_from_cheque_id(cheque_id: &str) -> Option<String> {
    cheque_id.split(':').next().map(|s| s.to_string())
}

/// Ed25519 sign with a 32-byte secret seed. The ONE raw signing primitive the
/// redeem-side builders use (the redeem hash, the cheque claim); a wrong-length
/// seed fails closed instead of signing with padding.
pub(crate) fn sign_ed25519(private_key: &[u8], message: &[u8]) -> SdkResult<Vec<u8>> {
    use ed25519_dalek::Signer;
    let sk: [u8; 32] = private_key.try_into().map_err(|_| {
        crate::errors::SdkError::fatal(
            crate::errors::ErrorCode::InternalError,
            "redeem: private key not 32 bytes",
        )
    })?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&sk).sign(message).to_bytes().to_vec())
}

/// The identity a cheque CLAIM is made under — the receiving wallet's key pair
/// and the address the cheque is addressed to. Borrowed from a native
/// `Wallet` (`private_key()` / `public_key()` / `address()?`) or from a
/// `RedeemConfig` (WASM machine); both feed the ONE builder below.
#[derive(Debug, Clone, Copy)]
pub struct ChequeClaimant<'a> {
    pub private_key: &'a [u8],
    pub public_key: &'a [u8],
    /// The wallet's own address — the SAME string the cheque is addressed to
    /// (`wallet.address()`, tier-specific per §10.5).
    pub wallet_address: &'a str,
}

/// YPX-022 §2.1.2a (KI#205, RULED 2026-09-25) — build the AUTHENTICATED
/// `RegisterChequeClaimRequest`: the claimant's wallet address travels with
/// the claim and `claim_sig` = Ed25519(`private_key`) over Core's
/// `cheque_claim_signing_payload(cheque_id, client_pk, k_tier, wallet_address)`.
///
/// Pattern 1 — ONE builder. Every claim the SDK registers (native
/// `nabla::register_cheque_claim`, native `nabla::verify_cheque`, the WASM
/// `RedeemMachine`) is assembled HERE; the preimage is Core's, never
/// re-derived. Nabla verifies `claim_sig` before storing the claim and covers
/// it with its own `nabla_signature`, which Core CL5 re-verifies — so a claim
/// the receiver's key did not make can neither block a recall nor carry a
/// redeem (the RULE 5 enforcement lives in Core, not here).
///
/// `k_tier` is the claimant's STATE-CLASS k (YPX-010 §14), derived by the
/// caller from `wallet_address` (`wallet_id_state_class_k`) — never a literal.
pub fn build_signed_cheque_claim(
    claimant: &ChequeClaimant<'_>,
    cheque_id: [u8; 32],
    k_tier: u8,
) -> SdkResult<axiom_core_logic::wire_client::RegisterChequeClaimRequest> {
    if claimant.public_key.len() != 32 {
        return Err(crate::errors::SdkError::fatal(
            crate::errors::ErrorCode::InternalError,
            format!("cheque claim: client_pk must be 32 bytes, got {}", claimant.public_key.len()),
        ));
    }
    let payload = axiom_core_logic::compute::cheque_claim_signing_payload(
        &cheque_id,
        claimant.public_key,
        k_tier,
        claimant.wallet_address,
    );
    let claim_sig = sign_ed25519(claimant.private_key, &payload)?;
    Ok(axiom_core_logic::wire_client::RegisterChequeClaimRequest {
        cheque_id,
        client_pk: claimant.public_key.to_vec(),
        // YPX-010 §14 — the tier MUST travel explicitly. Since the
        // single-keypair collapse an Ark shares its k>=3 sibling's public
        // key, so Nabla cannot infer it from client_pk.
        k_tier,
        wallet_address: claimant.wallet_address.to_string(),
        claim_sig,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claimant_fixture() -> (ed25519_dalek::SigningKey, alloc::string::String) {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let addr = axiom_core_logic::wallet_id::generate_wallet_id("who@axiom.internal", "42", &pk)
            .unwrap();
        (sk, addr)
    }

    /// YPX-022 §2.1.2a — the builder's `claim_sig` verifies under the
    /// claimant's key over Core's payload, and the request carries the
    /// address it was signed over. Mutation: drop `claim_sig` (or sign a
    /// different preimage) in `build_signed_cheque_claim` → this goes red.
    #[test]
    fn ki205_signed_cheque_claim_verifies_under_wallet_key() {
        use ed25519_dalek::Verifier;
        let (sk, addr) = claimant_fixture();
        let pk = sk.verifying_key();
        let claimant = ChequeClaimant {
            private_key: &sk.to_bytes(),
            public_key: pk.as_bytes(),
            wallet_address: &addr,
        };
        let cheque_id = [0xC1u8; 32];
        let k_tier = crate::wallet_id_state_class_k(&addr).expect("fixture address decodes a tier");
        let req = build_signed_cheque_claim(&claimant, cheque_id, k_tier).unwrap();

        assert_eq!(req.cheque_id, cheque_id);
        assert_eq!(req.client_pk, pk.as_bytes().to_vec());
        assert_eq!(req.k_tier, k_tier);
        assert_eq!(req.wallet_address, addr);
        assert_eq!(req.claim_sig.len(), 64, "claim_sig must be a 64-byte Ed25519 signature");

        // Verify against CORE's payload builder — the same one Nabla and CL5 use.
        let payload = axiom_core_logic::compute::cheque_claim_signing_payload(
            &req.cheque_id, &req.client_pk, req.k_tier, &req.wallet_address,
        );
        let sig = ed25519_dalek::Signature::from_slice(&req.claim_sig).unwrap();
        pk.verify(&payload, &sig).expect("claim_sig verifies over Core's payload");

        // A tampered address must NOT verify: the address is bound by the
        // signature, so a stranger cannot re-address a claim to themselves.
        let forged = axiom_core_logic::compute::cheque_claim_signing_payload(
            &req.cheque_id, &req.client_pk, req.k_tier, "thief@axiom.internal/ZZZZZZZZ",
        );
        assert!(pk.verify(&forged, &sig).is_err(), "a re-addressed claim must fail verification");
        // ... and neither must a tampered tier or cheque id.
        let other_tier = axiom_core_logic::compute::cheque_claim_signing_payload(
            &req.cheque_id, &req.client_pk, req.k_tier.wrapping_add(1), &req.wallet_address,
        );
        assert!(pk.verify(&other_tier, &sig).is_err());
        let other_cheque = axiom_core_logic::compute::cheque_claim_signing_payload(
            &[0xC2u8; 32], &req.client_pk, req.k_tier, &req.wallet_address,
        );
        assert!(pk.verify(&other_cheque, &sig).is_err());
    }

    /// Fail closed on a malformed claimant rather than emit an unverifiable claim.
    #[test]
    fn ki205_signed_cheque_claim_refuses_bad_keys() {
        let (sk, addr) = claimant_fixture();
        let short_pk = [1u8; 31];
        let bad_pk = ChequeClaimant {
            private_key: &sk.to_bytes(),
            public_key: &short_pk,
            wallet_address: &addr,
        };
        assert!(build_signed_cheque_claim(&bad_pk, [1u8; 32], 3).is_err());
        let short_sk = [1u8; 16];
        let pk = sk.verifying_key();
        let bad_sk = ChequeClaimant {
            private_key: &short_sk,
            public_key: pk.as_bytes(),
            wallet_address: &addr,
        };
        assert!(build_signed_cheque_claim(&bad_sk, [1u8; 32], 3).is_err());
    }

    #[test]
    fn test_compute_redeem_hash_deterministic() {
        let txid = "aa".repeat(32); // 64 hex chars = 32 bytes
        let pk = [0x42u8; 32];
        let h1 = compute_redeem_hash(&txid, &pk).unwrap();
        let h2 = compute_redeem_hash(&txid, &pk).unwrap();
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 32);
    }

    #[test]
    fn test_compute_redeem_hash_different_inputs() {
        let pk = [0x42u8; 32];
        let h1 = compute_redeem_hash(&"aa".repeat(32), &pk).unwrap();
        let h2 = compute_redeem_hash(&"bb".repeat(32), &pk).unwrap();
        assert_ne!(h1, h2);
    }

    #[test]
    fn test_txid_from_cheque_id() {
        let cid = "abcdef1234:alice@axiom/abc";
        assert_eq!(txid_from_cheque_id(cid), Some("abcdef1234".to_string()));
    }

    #[test]
    fn test_compute_redeem_hash_bad_hex() {
        let result = compute_redeem_hash("not_hex!", &[0u8; 32]);
        assert!(result.is_err());
    }
}

// ── Fork Settlement W7e-a — the redeem leg (spec R52c) ─────────────────────

/// Build the redeem leg of a CL5 redeem from the receiver's LOCAL CL5 run —
/// the ONE SDK site (native `sdk/client/src/cl5.rs` and the WASM
/// `RedeemMachine` both call it). Returns `None` when the run has no redeem
/// leg (Core rejected, or no produced state) — the caller then has nothing to
/// register.
///
/// WHY THE DECLARED STATE: the local run uses the ATTESTATION-context inputs
/// (`cl5_inputs::build_cl5_attestation_inputs`, shared with Lambda's
/// expected-input-hash recompute), which carry `current_state: None` — so
/// `modes::cl5_consumed_state_id` would read ZERO for every receiver. Lambda's
/// ENFORCING run sets `current_state` from its own storage
/// (`lambda/src/core_client.rs::validate_redeem`), which for an honest
/// receiver is exactly the state the envelope declares. Changing the shared
/// attestation builder would move Lambda's input-hash recompute (the KI#108
/// class — ruled out, coordinator 2026-09-28), so the SDK clones the local
/// inputs and sets `current_state` to `declared_state` — the SAME
/// `WalletState` the `RedeemRequestEnvelope.current_state` carries — before
/// calling Core's ONE constructor `LegPreimage::redeem_of_cl5` (no field is
/// copied or hashed here, RULE 1 / Pattern 1).
///
/// WHY IT IS SOUND: the result is a CANDIDATE. Nothing registers it until
/// [`verify_redeem_leg`] has recomputed it through Core's ONE verifier against
/// the commitment the k validators SIGNED. If the declared state is not what
/// the validators consumed, the leg does not verify and is never registered.
/// Nabla's door re-verifies the same way regardless (RULE 5: this check is a
/// convenience that stops a doomed register, not the defence).
///
/// KI#241 F-2: `cheque_origin` is the cheque's origin send leg (ANTIE's
/// `ChequePayload.send_origin`, verified on receive by
/// `crate::recv::send_origin_matches_cheque`; for a self-redeem the wallet's
/// own `LegPreimage::origin_of(&tx)`). Core's constructor refuses one that does
/// not reproduce the cheque txid (`None` here).
pub fn redeem_leg_of_local_cl5(
    local_inputs: &axiom_core_logic::types::PublicInputs,
    local_outputs: &axiom_core_logic::types::PublicOutputs,
    declared_state: &axiom_core_logic::types::WalletState,
    cheque_origin: &axiom_core_logic::types::OriginRecord,
) -> Option<axiom_core_logic::nabla_wire::LegPreimage> {
    let mut inputs = local_inputs.clone();
    inputs.current_state = Some(declared_state.clone());
    axiom_core_logic::nabla_wire::LegPreimage::redeem_of_cl5(&inputs, local_outputs, cheque_origin.clone()).ok()
}

/// Verify a redeem-leg candidate against the redeem commitment the k
/// validators signed (`commitment_hash` of their CL5 answer / the receipt),
/// through Core's ONE verifier `validation::redeem_preimage_matches`. `Ok` =
/// the leg is registerable; anything else is `RedeemLegUnverifiable` and the
/// caller MUST NOT register (nor queue, nor record as the tip leg).
pub fn verify_redeem_leg(
    candidate: Option<&axiom_core_logic::nabla_wire::LegPreimage>,
    k_signed_commitment: &[u8; 32],
) -> SdkResult<axiom_core_logic::nabla_wire::LegPreimage> {
    let refuse = |why: &str| crate::errors::SdkError::fatal(
        crate::errors::ErrorCode::RedeemLegUnverifiable,
        format!(
            "redeem leg does not reproduce the validators' commitment ({why}) — the redeem is \
             credited (k-signed) but was NOT registered at Nabla; its FACT link stays unconfirmed."
        ),
    );
    let leg = candidate.ok_or_else(|| refuse("the local CL5 run produced no redeem leg"))?;
    let p = leg.redeem_preimage().ok_or_else(|| refuse("the leg is not a redeem leg"))?;
    if !axiom_core_logic::validation::redeem_preimage_matches(p, k_signed_commitment) {
        return Err(refuse("the recomputed commitment differs from the k-signed one"));
    }
    Ok(leg.clone())
}

/// Test fixture — ONE real local CL5 redeem (Fork Settlement W7e-a). Core's
/// P3.7 offline ⟠ trade (`core/logic/tests/signing_integration.rs::
/// ark_offline_trade`, the fixture Core's own W7a redeem-preimage test runs)
/// ported here because an integration-test fixture is not importable: it is
/// the only CL5 profile that ACCEPTS without k validator Dilithium cheques.
/// Core runs natively (`execute_core`) as the stand-in for the AVM — the same
/// Core source the ELF is built from; production never calls it (the SDK runs
/// the ELF).
///
/// The LOCAL run uses the SDK's real attestation-context inputs
/// (`cl5_inputs::build_cl5_attestation_inputs` → `current_state: None`); the
/// ENFORCING run is Lambda's shape (`validate_redeem`: the same inputs +
/// `current_state` = the receiver's stored state). Returns
/// `(local_inputs, local_outputs, enforcing_commitment)`.
#[cfg(test)]
pub(crate) mod test_fixture {
    use alloc::string::{String, ToString};
    use alloc::vec;
    use alloc::vec::Vec;
    use axiom_core_logic::execute_core;
    use axiom_core_logic::types::{
        ChequeBundle, CoreLogicMode, PublicInputs, PublicOutputs, Transaction, TxKind,
        ValidationResult, WalletState,
    };
    use axiom_core_logic::wallet_id::{generate_all_wallet_ids, K_ARK, PROOF_TYPE_ARK};
    use ed25519_dalek::{Signer, SigningKey};

    pub const AMOUNT: u64 = 500_000;
    const BAL: u64 = 10_000_000;
    pub const RECEIVER_SK: [u8; 32] = [0x52u8; 32];

    /// The receiver's key (32-byte Ed25519 pk) of the fixture cheque.
    pub fn receiver_pk() -> [u8; 32] {
        SigningKey::from_bytes(&RECEIVER_SK).verifying_key().to_bytes()
    }

    /// A receiver state with a declared prior `state_id`.
    pub fn prior_state(state_id: [u8; 32]) -> WalletState {
        WalletState {
            wall_clock_lock: 0, emission_claimed_epoch: 0, stake_floor_until: 0, wallet_format: axiom_core_logic::types::WalletFormat::CURRENT, public_key: receiver_pk().to_vec(),
            balance: 0, wallet_seq: 0, state_id, auth_hash: None, wallet_id: None,
            group_members: None, hibernation_until: 0,
        }
    }

    /// Plain non-CL5 inputs: the attestation builder's shape with every CL5
    /// field cleared (sender-side CL1 / ArkSendFinalize runs).
    fn plain_inputs(mode: CoreLogicMode, tx: Transaction, state: &WalletState) -> PublicInputs {
        let empty = ChequeBundle { cheques: Vec::new(), fact_chain: None };
        let mut i = axiom_core_logic::cl5_inputs::build_cl5_attestation_inputs(
            &[0u8; 32], &empty, 0, 0, 0, 0, 0, 0, axiom_core_logic::types::WalletFormat::CURRENT, [0u8; 32], Vec::new(), None, None, None, [0u8; 32],
        );
        i.mode = mode;
        i.transaction = tx;
        i.current_state = Some(state.clone());
        i.cheque_bundle = None;
        i.receiver_pk = None;
        i.receiver_current_balance = None;
        i.receiver_wallet_seq = None;
        i.receiver_current_hibernation = None;
        i.receiver_current_wall_clock_lock = None;
        i.receiver_current_emission_claimed_epoch = None;
        i.receiver_current_stake_floor_until = None;
        i.receiver_current_wallet_format = None;
        i.receiver_new_balance = None;
        i
    }

    /// Run the fixture; `receiver_state` is the receiver's STORED pre-redeem
    /// state (`None` = fresh), which the enforcing run uses.
    pub fn local_cl5_run(receiver_state: Option<&WalletState>) -> (PublicInputs, PublicOutputs, [u8; 32]) {
        let (i, o, k, _) = local_cl5_run_with_origin(receiver_state);
        (i, o, k)
    }

    /// [`local_cl5_run`] + the cheque's ORIGIN record (KI#241 F-2 — what ANTIE
    /// delivers as `send_origin`: Core's `LegPreimage::origin_of(&tx)`).
    pub fn local_cl5_run_with_origin(
        receiver_state: Option<&WalletState>,
    ) -> (PublicInputs, PublicOutputs, [u8; 32], axiom_core_logic::types::OriginRecord) {
        let sender_sk = SigningKey::from_bytes(&[0x51u8; 32]);
        let receiver_sk = SigningKey::from_bytes(&RECEIVER_SK);
        let spk = sender_sk.verifying_key().to_bytes();
        let rpk = receiver_sk.verifying_key().to_bytes();
        let ark_id = |email: &str, pk: &[u8; 32]| -> String {
            generate_all_wallet_ids(email, "42", pk).unwrap().into_iter()
                .find(|(_, k, _, _)| *k == K_ARK).map(|(a, _, _, _)| a).unwrap()
        };
        let s_addr = ark_id("arksender@test.com", &spk);
        let r_addr = ark_id("arkreceiver@test.com", &rpk);
        let s_state_id = axiom_core_logic::genesis::compute_genesis_state_id(&spk, BAL, K_ARK, PROOF_TYPE_ARK);
        let s_state = WalletState {
            wall_clock_lock: 0, emission_claimed_epoch: 0, stake_floor_until: 0, wallet_format: axiom_core_logic::types::WalletFormat::CURRENT, public_key: spk.to_vec(), balance: BAL,
            wallet_seq: 0, state_id: s_state_id, auth_hash: None, wallet_id: None,
            group_members: None, hibernation_until: 0,
        };
        let mut tx = Transaction {
            consumed_state_id: s_state_id, client_pk: spk.to_vec(), sender_wallet_id: s_addr,
            wallet_seq: 1, receiver_wallet_id: r_addr, receiver_address: None, amount: AMOUNT,
            reference: "ark trade".to_string(), nonce: 1, epoch: 1000, client_sig: vec![],
            scar_passcode: None, burn_target_tx_id: None, recall_target_tx_id: None,
            oracle_claim: None, required_k: 0, proof_type: 0, core_version: String::new(),
            core_id: [0u8; 32], kind: TxKind::Normal,
        };
        let msg = axiom_core_logic::validation::compute_signing_message_public(&tx);
        tx.client_sig = sender_sk.sign(&msg).to_bytes().to_vec();

        let cl1 = execute_core(plain_inputs(CoreLogicMode::CL1, tx.clone(), &s_state));
        assert_eq!(cl1.result, ValidationResult::Accept, "fixture CL1: {:?}", cl1.rejection_reason);
        let produced = cl1.produced_state_id.unwrap();
        let txid = axiom_core_logic::compute::compute_txid(&tx);
        let s_state_hash = cl1.new_state_hash.unwrap();

        let commitment = axiom_core_logic::fact::compute_fact_commitment(
            &txid, &tx.consumed_state_id, &produced, AMOUNT, None, false, K_ARK, &[], None,
        );
        let rw = axiom_core_logic::types::ReceiverWitness {
            receiver_pk: rpk, signature: receiver_sk.sign(&commitment).to_bytes(),
        };
        let mut fin = plain_inputs(CoreLogicMode::ArkSendFinalize, tx.clone(), &s_state);
        fin.receiver_witness = Some(rw);
        let fin_out = execute_core(fin);
        assert_eq!(fin_out.result, ValidationResult::Accept, "fixture finalize: {:?}", fin_out.rejection_reason);
        let send_chain = fin_out.ark_send_fact_chain.unwrap();

        let issuer = axiom_core_logic::cheque_build::ChequeIssuerContext {
            issuer_id: *blake3::hash(&spk).as_bytes(), issuer_pk: spk.to_vec(), vbc_bundle: None,
            carrier_type: "ark".to_string(), carrier_address: String::new(), rate_bps: 0, created_at: 1000,
        };
        let mut cheque = axiom_core_logic::cheque_build::build_cheque_unsigned(
            &tx, txid, s_state_hash, produced, Some(send_chain.clone()),
            b"", None, 1, [0u8; 32], [0u8; 32], None, None, Vec::new(), &issuer,
        );
        let cc = axiom_core_logic::compute::compute_cheque_commitment(
            &cheque.txid, &cheque.state_hash, &cheque.produced_state_id,
            &cheque.sender_wallet_id, &cheque.receiver_wallet_id, cheque.amount, cheque.epoch,
            cheque.created_at, cheque.rate_bps, &cheque.dmap_input_hash, &cheque.dmap_output_hash,
            cheque.oracle_claim.as_ref(), cheque.recall_target_tx_id.as_ref(),
        );
        cheque.signature = sender_sk.sign(&cc).to_bytes().to_vec();
        let bundle = ChequeBundle { cheques: vec![cheque], fact_chain: Some(send_chain) };

        // LOCAL run — the SDK's attestation-context inputs (current_state: None).
        let declared_sid = receiver_state.map(|s| s.state_id).unwrap_or([0u8; 32]);
        let mut local = axiom_core_logic::cl5_inputs::build_cl5_attestation_inputs(
            // k=0 offline profile: no receiver anchor (the receipt is `ark_prev`'s, never carried here).
            &rpk, &bundle, 0, 0, 0, 0, 0, 0, axiom_core_logic::types::WalletFormat::CURRENT, declared_sid, Vec::new(), None, None, None, [0u8; 32],
        );
        local.receiver_signing_key = Some(RECEIVER_SK); // k=0 offline profile (the fixture's accept route)
        assert!(local.current_state.is_none(), "the attestation builder carries no current_state");
        let local_out = execute_core(local.clone());
        assert_eq!(local_out.result, ValidationResult::Accept, "fixture local CL5: {:?}", local_out.rejection_reason);

        // ENFORCING run — Lambda's shape: + current_state from its storage.
        let mut enforcing = local.clone();
        enforcing.current_state = receiver_state.cloned();
        let enf_out = execute_core(enforcing);
        assert_eq!(enf_out.result, ValidationResult::Accept, "fixture enforcing CL5: {:?}", enf_out.rejection_reason);
        let origin = axiom_core_logic::nabla_wire::LegPreimage::origin_of(&tx).expect("32-byte client_pk");
        (local, local_out, enf_out.commitment_hash.expect("CL5 returns the redeem commitment"), origin)
    }
}

#[cfg(test)]
mod redeem_leg_tests {
    use super::test_fixture::{local_cl5_run_with_origin as local_cl5_run, prior_state, receiver_pk, AMOUNT};
    use super::{redeem_leg_of_local_cl5, verify_redeem_leg};
    use crate::errors::ErrorCode;

    /// W7e-a — a receiver WITH a prior state: the leg built from the local run
    /// (whose own inputs say consumed = zero) + the DECLARED state reproduces
    /// the commitment the enforcing (Lambda-shaped) run signed. Also pins WHY
    /// the declared state is needed: the local run's own commitment differs.
    #[test]
    fn prior_state_leg_reproduces_the_k_signed_commitment() {
        let prior = prior_state([0x77; 32]);
        let (inputs, outputs, k_signed, origin) = local_cl5_run(Some(&prior));
        assert_ne!(outputs.commitment_hash, Some(k_signed),
            "the local attestation-context run binds consumed = ZERO — not what the validators signed");
        let cand = redeem_leg_of_local_cl5(&inputs, &outputs, &prior, &origin);
        let leg = verify_redeem_leg(cand.as_ref(), &k_signed).expect("the declared-state leg verifies");
        let p = leg.redeem_preimage().expect("a redeem leg");
        assert_eq!(p.consumed_state_id, [0x77; 32]);
        assert_eq!(p.receiver_pk, receiver_pk());
        assert_eq!(p.new_balance, AMOUNT);
        assert_eq!(p.commitment_hash(), k_signed);
        assert_eq!(leg.cheque_origin(), Some(&origin), "KI#241 F-2: the leg carries the cheque origin");
        // A forged origin (another amount) builds NO leg (Core's constructor refuses it).
        let mut forged = origin.clone();
        forged.preimage.amount += 1;
        assert!(redeem_leg_of_local_cl5(&inputs, &outputs, &prior, &forged).is_none());
    }

    /// W7e-a — a DECLARED state that is not the one the validators consumed:
    /// the candidate does not verify → `RedeemLegUnverifiable`, never a leg.
    /// MUTATION: make `verify_redeem_leg` skip `redeem_preimage_matches` → red.
    #[test]
    fn tampered_declared_state_is_refused() {
        let prior = prior_state([0x77; 32]);
        let (inputs, outputs, k_signed, origin) = local_cl5_run(Some(&prior));
        let lie = prior_state([0x78; 32]);
        let cand = redeem_leg_of_local_cl5(&inputs, &outputs, &lie, &origin);
        assert!(cand.is_some(), "the builder itself builds a candidate — the VERIFY is the gate");
        let err = verify_redeem_leg(cand.as_ref(), &k_signed).expect_err("a wrong declared state must be refused");
        assert_eq!(err.code, ErrorCode::RedeemLegUnverifiable);
        assert!(err.message.contains("redeem leg does not reproduce the validators' commitment"), "{}", err.message);
        // No candidate at all is refused too.
        assert_eq!(verify_redeem_leg(None, &k_signed).unwrap_err().code, ErrorCode::RedeemLegUnverifiable);
    }

    /// W7e-a — a FRESH receiver (Lambda stores no state; the SDK declares the
    /// zero state): the leg carries consumed = zero and still verifies.
    #[test]
    fn fresh_receiver_leg_still_verifies() {
        let (inputs, outputs, k_signed, origin) = local_cl5_run(None);
        let declared = prior_state([0u8; 32]);
        let leg = verify_redeem_leg(redeem_leg_of_local_cl5(&inputs, &outputs, &declared, &origin).as_ref(), &k_signed)
            .expect("fresh-receiver leg verifies");
        assert_eq!(leg.redeem_preimage().unwrap().consumed_state_id, [0u8; 32]);
    }
}

/// ValidatorJoin §6b.13 — a REDEEM (CL5) carries the receiver's stake floor and
/// emission mark into the produced state, and refuses a receiver state whose
/// format block is missing or not current. Receiving is never floor-gated.
/// Driven through the real Core CL5 on the offline-profile accept fixture.
#[cfg(test)]
mod cl5_carries_6b13_tests {
    use super::test_fixture::{local_cl5_run, receiver_pk};
    use axiom_core_logic::execute_core;
    use axiom_core_logic::types::{ValidationError, ValidationResult, WalletFormat};

    /// MUTATION (run 2026-10-01): bind `0` for the floor in `execute_cl5`'s
    /// `compute_state_hash` / output ⇒ RED; restore the pre-2026-10-01 literal
    /// `0` for the emission epoch ⇒ RED (the mark no longer survives a receive).
    #[test]
    fn a_redeem_carries_the_floor_and_the_emission_mark() {
        let (mut inputs, base, _) = local_cl5_run(None);
        let floor = 1_900_000_000u64;
        let mark = 41u64;
        inputs.receiver_current_stake_floor_until = Some(floor);
        inputs.receiver_current_emission_claimed_epoch = Some(mark);
        let out = execute_core(inputs.clone());
        assert_eq!(out.result, ValidationResult::Accept, "{:?}", out.rejection_reason);
        assert_eq!(out.stake_floor_until, floor, "the floor is CARRIED by a receive");
        assert_eq!(out.emission_claimed_epoch, mark, "the §4.2a mark is CARRIED by a receive");
        assert_eq!(out.wallet_format, WalletFormat::CURRENT);
        let expected = axiom_core_logic::compute::compute_state_hash(
            &receiver_pk(), out.new_balance.unwrap(), out.new_wallet_seq.unwrap(),
            out.hibernation_until, out.wall_clock_lock, mark, floor, &WalletFormat::CURRENT,
        );
        assert_eq!(out.new_state_hash, Some(expected), "both are bound into the receipt's state_hash");
        assert_ne!(out.new_state_hash, base.new_state_hash, "and they change it");
        assert_eq!(out.new_balance, base.new_balance, "receiving is never floor-gated");
    }

    /// MUTATION: accept a `None` / non-current receiver block in `execute_cl5`
    /// ⇒ RED.
    #[test]
    fn a_redeem_refuses_a_missing_or_non_current_format_block() {
        let (inputs, _, _) = local_cl5_run(None);
        let mut none = inputs.clone();
        none.receiver_current_wallet_format = None;
        assert_eq!(execute_core(none).rejection_reason, Some(ValidationError::WalletFormatInvalid));
        let mut bad = inputs.clone();
        let mut f = WalletFormat::CURRENT;
        f.ext_u64_2 = 9;
        bad.receiver_current_wallet_format = Some(f);
        assert_eq!(execute_core(bad).rejection_reason, Some(ValidationError::WalletFormatInvalid));
        let mut v = inputs;
        let mut f = WalletFormat::CURRENT;
        f.wallet_version = 2;
        v.receiver_current_wallet_format = Some(f);
        assert_eq!(execute_core(v).rejection_reason, Some(ValidationError::WalletFormatInvalid));
    }
}
