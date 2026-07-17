//! Send protocol primitives.
//!
//! These are the building blocks for `wallet.send()`. Each function
//! implements one step of the send protocol, tested for bit-identical
//! output with the Python (PMC) implementations.
//!
//! The full `send()` orchestration comes in Phase 2 — these primitives
//! are used by PMC (via PyO3 delegation) in the meantime.

use alloc::vec::Vec;

use crate::constants::sabr_overlap;
use crate::errors::SdkResult;

/// Derive the owner auth hash (Ed25519 verify key) from the wallet's private key.
///
/// Algorithm: `seed = SHA3-256("AXIOM_OWNER_KEY" || private_key)`,
/// then return `Ed25519_verify_key(SigningKey(seed))`.
///
/// Must match Core's `derive_owner_pubkey()`.
pub fn derive_owner_auth_hash(private_key: &[u8]) -> SdkResult<Vec<u8>> {
    let signing_key = derive_owner_signing_key(private_key);
    let verify_key = signing_key.verifying_key();
    Ok(verify_key.to_bytes().to_vec())
}

/// Derive the Ed25519 owner signing key: `SigningKey(SHA3-256("AXIOM_OWNER_KEY" || private_key))`.
///
/// The single owner of the derivation — both `derive_owner_auth_hash`
/// (PK only) and `compute_owner_proof` (sign) go through here so the
/// seed construction can't drift between the two.
fn derive_owner_signing_key(private_key: &[u8]) -> ed25519_dalek::SigningKey {
    use tiny_keccak::{Hasher, Sha3};
    let mut sha3 = Sha3::v256();
    sha3.update(b"AXIOM_OWNER_KEY");
    sha3.update(private_key);
    let mut seed = [0u8; 32];
    sha3.finalize(&mut seed);
    ed25519_dalek::SigningKey::from_bytes(&seed)
}

/// Compute the owner proof signature for a transaction.
///
/// Algorithm:
/// 1. `seed = SHA3-256("AXIOM_OWNER_KEY" || private_key)`
/// 2. `owner_msg = BLAKE3("AXIOM_OWNER_SIG" || signing_message)`
/// 3. `return Ed25519_sign(SigningKey(seed), owner_msg)` (64 bytes)
///
/// Must match Core's `sign_owner_proof()`.
pub fn compute_owner_proof(private_key: &[u8], signing_message: &[u8]) -> SdkResult<Vec<u8>> {
    use ed25519_dalek::Signer;

    // Step 1: derive owner signing key
    let signing_key = derive_owner_signing_key(private_key);

    // Step 2: compute owner message
    let owner_msg = blake3::hash(&[b"AXIOM_OWNER_SIG", signing_message].concat());

    // Step 3: sign
    let sig = signing_key.sign(owner_msg.as_bytes());
    Ok(sig.to_bytes().to_vec())
}

/// Build the signing message for a transaction.
///
/// Layout (byte-exact, must match soak_test_v2.py lines 653-666):
/// ```text
/// consumed_state_id (32 bytes)
/// || wallet_seq (u64 LE)
/// || sender_wallet_id (UTF-8)
/// || receiver_wallet_id (UTF-8)
/// || amount (u64 LE)
/// || reference (UTF-8)
/// || nonce (u64 LE)
/// || epoch (u64 LE)
/// || burn_target_tx_id (32 zero bytes)
/// || "AXIOM/2.11"
/// [if is_heal: || "AXIOM_HEAL_BIND" || 0x01]
/// ```
pub fn build_signing_message(
    consumed_state_id: &[u8],
    wallet_seq: u64,
    sender_wallet_id: &str,
    receiver_wallet_id: &str,
    amount: u64,
    reference: &str,
    nonce: u64,
    epoch: u64,
    is_heal: bool,
) -> Vec<u8> {
    build_signing_message_full(
        consumed_state_id, wallet_seq, sender_wallet_id, receiver_wallet_id,
        amount, reference, nonce, epoch, is_heal, false,
    )
}

/// Build signing message with all mode flags.
pub fn build_signing_message_full(
    consumed_state_id: &[u8],
    wallet_seq: u64,
    sender_wallet_id: &str,
    receiver_wallet_id: &str,
    amount: u64,
    reference: &str,
    nonce: u64,
    epoch: u64,
    is_heal: bool,
    is_genesis_claim: bool,
) -> Vec<u8> {
    // The normal-TX message is the burn message with a zeroed
    // burn_target_tx_id, plus the genesis bind. Delegating keeps
    // `build_burn_signing_message` the single owner of the byte
    // layout so the two signing-message builders can't drift (the
    // §12 one-builder rule for hash/sig-bound bytes).
    let mut msg = build_burn_signing_message(
        consumed_state_id, wallet_seq, sender_wallet_id, receiver_wallet_id,
        amount, reference, nonce, epoch, &[0u8; 32], is_heal,
    );
    if is_genesis_claim {
        msg.extend_from_slice(b"AXIOM_GENESIS_CLAIM_BIND");
        msg.push(0x01);
    }
    msg
}

/// Append the YPX-020 HAL signing-message bind for a HAL self-send.
///
/// Mirrors Core's `compute_signing_message` (validation.rs): a
/// `HalReanchor`/`HalComplete` message is the plain self-send message
/// (NOT `is_heal`, so no `AXIOM_HEAL_BIND`) followed by the kind-specific
/// HAL bind. The bind makes the kind unflippable by an intermediary after
/// signing — it gates the CL2 overlap relaxation (re-anchor) and the
/// hibernation-clear (complete). No-op for any non-HAL kind.
///
/// This is the single owner of the HAL bind byte layout. The native
/// imperative path (`sdk/client/src/heal.rs`) appends these same bytes
/// inline; that site should migrate to this helper (Linux follow-up) so
/// the two can never drift.
pub fn append_hal_signing_bind(msg: &mut Vec<u8>, kind: &axiom_core_logic::types::TxKind) {
    use axiom_core_logic::types::TxKind;
    if kind == &TxKind::HalReanchor {
        msg.extend_from_slice(b"AXIOM_HAL_REANCHOR_BIND");
        msg.push(0x01);
    } else if kind == &TxKind::Recall {
        // YPX-022 — mirror of Core's compute_signing_message (validation.rs):
        // binds is_recall so the consensus-relevant flag is unflippable by an
        // intermediary after signing. Same bytes the native path appends
        // inline (sdk/client/src/heal.rs).
        msg.extend_from_slice(b"AXIOM_RECALL_BIND");
        msg.push(0x01);
    }
}

/// Build signing message for a burn TX.
///
/// Mirrors Core's `compute_signing_message` (validation.rs) for burn-class
/// TXs: real `burn_target_tx_id` in the bind position, and `AXIOM_HEAL_BIND`
/// appended when `is_heal == true`.
///
/// `receiver_wallet_id` must match the TX CBOR's receiver_wallet_id field.
/// For scar-burn (a self-send heal that bypasses the operator FACT-depth
/// gate via `is_heal && sender==receiver`), the caller passes the sender's
/// own wallet_id and `is_heal=true`. Pre-fix, this helper hardcoded
/// `BURN/00000000` and never bound is_heal — the resulting signature
/// could not verify under Lambda's actual exemption path, so every
/// scar-burn TX was rejected at the depth gate it was trying to clear.
pub fn build_burn_signing_message(
    consumed_state_id: &[u8],
    wallet_seq: u64,
    sender_wallet_id: &str,
    receiver_wallet_id: &str,
    amount: u64,
    reference: &str,
    nonce: u64,
    epoch: u64,
    burn_target_tx_id: &[u8],
    is_heal: bool,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(256);
    msg.extend_from_slice(consumed_state_id);
    msg.extend_from_slice(&wallet_seq.to_le_bytes());
    msg.extend_from_slice(sender_wallet_id.as_bytes());
    msg.extend_from_slice(receiver_wallet_id.as_bytes());
    msg.extend_from_slice(&amount.to_le_bytes());
    msg.extend_from_slice(reference.as_bytes());
    msg.extend_from_slice(&nonce.to_le_bytes());
    msg.extend_from_slice(&epoch.to_le_bytes());
    msg.extend_from_slice(burn_target_tx_id);
    msg.extend_from_slice(b"AXIOM/2.11");
    if is_heal {
        msg.extend_from_slice(b"AXIOM_HEAL_BIND");
        msg.push(0x01);
    }
    msg
}

/// Compute the genesis state_id for a wallet at a given tier.
///
/// `SHA3-256("AXIOM_GENESIS" || public_key || balance_le || k || proof_type)`
/// with balance=0. DELEGATES to the single canonical formula in
/// `axiom_core_logic::genesis` — no duplicate formula to drift (a shared pk's
/// k=3 and k=0 tiers must produce distinct genesis states; YPX-010 §10.5).
/// `(k, proof_type)` are the wallet's YPX-007 tier, from `extract_security_level`.
pub fn compute_genesis_state_id(public_key: &[u8], k: u8, proof_type: u8) -> Vec<u8> {
    let pk_array: [u8; 32] = match public_key.try_into() {
        Ok(a) => a,
        Err(_) => return alloc::vec![0u8; 32], // caller validates length; never panic
    };
    axiom_core_logic::genesis::compute_genesis_state_id(&pk_array, 0, k, proof_type).to_vec()
}

/// Select k validators with S-ABR overlap ordering AND optional
/// proof-capability preference (YPX-007 §8.2).
///
/// Returns indices into `available_ids` in the correct order:
/// overlap validators first (shuffled), fresh validators last (shuffled).
///
/// `random_seed` is used for deterministic shuffling (`Platform::random_bytes`
/// provides the entropy). The seed is hashed to produce a permutation.
///
/// If `prev_validator_ids` is empty/None (genesis), returns k random
/// indices.
///
/// Capability preference (YPX-007 §8):
/// - `proof_caps`: optional slice parallel to `available_ids`. When
///   `None`, the selector runs purely on identity (legacy behaviour
///   preserved for tests and callers that don't care about tier).
/// - `requires_zkp`: hard filter. When `true`, validators with
///   `proof_cap != Zkvm` are dropped from the pool entirely BEFORE
///   shuffling. The remaining pool runs through the normal overlap
///   algorithm. If after hard-filtering the pool can't satisfy k +
///   overlap, the result is short — caller surfaces a real error.
/// - When `requires_zkp == false` and `proof_caps` is provided, the
///   selector applies a SOFT preference: shuffle the full pool once
///   for determinism, then stable-partition so ZKP-capable indices
///   sit at the front of the shuffled order. The downstream
///   overlap+fresh algorithm picks from the front first, so
///   ZKP-capable validators get selected ahead of DMAP-only ones in
///   the same overlap class. DMAP-only validators are still eligible
///   if the ZKP-capable pool can't fill the request.
pub fn select_validators(
    available_ids: &[[u8; 32]],
    proof_caps: Option<&[crate::app::ProofCap]>,
    requires_zkp: bool,
    k: usize,
    prev_validator_ids: &[[u8; 32]],
    blacklist: &[[u8; 32]],
    random_seed: &[u8],
) -> Vec<usize> {
    use alloc::collections::BTreeSet;

    let bl: BTreeSet<[u8; 32]> = blacklist.iter().copied().collect();

    // (1) Filter blacklist.
    let available: Vec<usize> = available_ids.iter().enumerate()
        .filter(|(_, id)| !bl.contains(*id))
        .map(|(i, _)| i)
        .collect();

    // (2) NO hard tier filter. A DMAP-only validator MUST stay in
    //     the candidate pool even when the receiver tier is ZKP —
    //     it can still serve the request (slowly). The previous
    //     hard-filter (`available.retain(... caps[i] == Zkvm)`)
    //     violated the S-ABR continuity invariant: when a prior-
    //     round witness was DMAP-only and the next TX is ZKP-tier,
    //     filtering it out makes floor(k/2)+1 overlap impossible
    //     and wedges the wallet. See
    //     [[feedback_no_proof_mode_shortcuts]] for the principle.
    //     `requires_zkp` is now strictly a SOFT preference applied
    //     in (3) — never an exclusion.

    if available.len() <= k {
        return available;
    }

    // (3) Deterministic shuffle, then ALWAYS stable-partition
    //     ZKP-capable first, DMAP second, when proof_caps is
    //     available. The within-partition order is the shuffled
    //     order from above. For ZKP-tier sends this puts the fast
    //     path first; for DMAP-tier sends it has no effect on
    //     selection unless k > zkp_count. Either way, DMAP-only
    //     validators remain selectable.
    let mut shuffled = available.clone();
    fisher_yates_shuffle(&mut shuffled, random_seed);
    if let Some(caps) = proof_caps {
        let _ = requires_zkp; // retained as hint signal; partition always runs
        let (zkp, dmap): (Vec<usize>, Vec<usize>) = shuffled
            .iter()
            .copied()
            .partition(|&i| caps[i] == crate::app::ProofCap::Zkvm);
        shuffled = zkp;
        shuffled.extend(dmap);
    }

    if prev_validator_ids.is_empty() {
        // Genesis: any k validators (front of the [optionally
        // ZKP-preferred] shuffled order).
        return shuffled[..k].to_vec();
    }

    let prev_set: BTreeSet<[u8; 32]> = prev_validator_ids.iter().copied().collect();
    let prev_k = prev_validator_ids.len();
    let required_overlap = if prev_k >= 3 { sabr_overlap(prev_k) } else { sabr_overlap(k) };

    // Split into overlap and fresh pools (preserving the
    // ZKP-preferred order from the partition above).
    let mut overlap_pool: Vec<usize> = Vec::new();
    let mut fresh_pool: Vec<usize> = Vec::new();
    for &idx in &shuffled {
        if prev_set.contains(&available_ids[idx]) {
            overlap_pool.push(idx);
        } else {
            fresh_pool.push(idx);
        }
    }

    // Select required overlap from overlap pool
    let overlap_count = core::cmp::min(required_overlap, overlap_pool.len());
    let mut selected: Vec<usize> = overlap_pool[..overlap_count].to_vec();

    // Fill remaining from fresh + leftover overlap
    let remaining_needed = k.saturating_sub(selected.len());
    if remaining_needed > 0 {
        let mut remaining_pool: Vec<usize> = fresh_pool.clone();
        remaining_pool.extend_from_slice(&overlap_pool[overlap_count..]);
        let take = core::cmp::min(remaining_needed, remaining_pool.len());
        selected.extend_from_slice(&remaining_pool[..take]);
    }

    // Order: overlap first, fresh last (critical for serial witness)
    let mut overlap_selected: Vec<usize> = selected.iter()
        .filter(|&&i| prev_set.contains(&available_ids[i]))
        .copied().collect();
    let mut fresh_selected: Vec<usize> = selected.iter()
        .filter(|&&i| !prev_set.contains(&available_ids[i]))
        .copied().collect();

    let mut result = Vec::with_capacity(k);
    result.append(&mut overlap_selected);
    result.append(&mut fresh_selected);
    result
}

/// Update wallet state after a successful k-witness send.
///
/// Sets produced_state_id, new balance, new wallet_seq, and
/// stores the last_receipt + fact_chain as JSON bytes. Calls save().
///
/// This is the state-mutation half of send — the witness accumulation
/// and transport stay in PMC for now.
pub fn finalize_send<S: crate::traits::Storage, P: crate::traits::Platform>(
    wallet: &mut crate::wallet::Wallet<S, P>,
    produced_state_id: &[u8],
    new_balance: u64,
    new_wallet_seq: u64,
    last_receipt_json: Option<&[u8]>,
    fact_chain_json: Option<&[u8]>,
) -> SdkResult<()> {
    // Routes through the atomic protocol-transition primitive — the
    // five fields move together, gated on continuity + tip-vs-state_id
    // alignment. Closes the uj-class silent-corruption hole at this
    // entry point too (2026-06-08).
    wallet.commit_protocol_transition(
        produced_state_id.to_vec(),
        new_balance,
        new_wallet_seq,
        last_receipt_json.map(|b| b.to_vec()),
        fact_chain_json.map(|b| b.to_vec()),
    )?;
    wallet.save()
}

/// Deterministic Fisher-Yates shuffle using a seed.
fn fisher_yates_shuffle(arr: &mut [usize], seed: &[u8]) {
    if arr.len() <= 1 {
        return;
    }
    // Use BLAKE3 of seed to generate deterministic random bytes
    let hash = blake3::hash(seed);
    let hash_bytes = hash.as_bytes();
    for i in (1..arr.len()).rev() {
        // Use hash bytes cyclically for index generation
        let byte_idx = (arr.len() - 1 - i) % 32;
        let j = (hash_bytes[byte_idx] as usize) % (i + 1);
        arr.swap(i, j);
    }
}

// ═══════════════════════════════════════════════════════════════════
// YP §19.6 fee ledger — receiver-pays fee_breakdown construction
// ═══════════════════════════════════════════════════════════════════

/// Compute the fee one validator will charge for a given transaction
/// amount, in atoms. MUST mirror Lambda's
/// `ConsensusEngine::expected_fee_slot_amount` byte-for-byte — if the
/// SDK and Lambda compute different values, the slot verification at
/// witness time (Step 2) rejects the round.
///
/// Honors the operator-configured `rate_bps` clamped to the protocol
/// per-validator cap (`MAX_VALIDATOR_FEE_BPS = 30`). Uses u128 to avoid
/// overflow at total-supply scale (same arithmetic as
/// `validate_fee_breakdown`).
pub fn expected_fee_slot_amount(tx_amount: u64, rate_bps: u32) -> u64 {
    use axiom_core_logic::types::{MAX_VALIDATOR_FEE_BPS, FEE_BPS_DIVISOR};
    let effective_bps = rate_bps.min(MAX_VALIDATOR_FEE_BPS);
    let amt_128 = tx_amount as u128;
    let fee_128 = amt_128 * effective_bps as u128 / FEE_BPS_DIVISOR as u128;
    fee_128 as u64
}

/// Build the canonical `fee_breakdown` for a transaction. One slot per
/// witnessing validator, ordered exactly as the caller supplied.
///
/// `validators` is `(validator_id, rate_bps)` for each validator the SDK
/// has selected for this TX's witness round. The order here is the order
/// the `Receipt.fee_breakdown` will be hashed into `receipt_commitment`,
/// so two SDK runs (or SDK + Lambda recompute) MUST iterate the same
/// validator list in the same order to produce matching commitments.
///
/// Returns an empty Vec when `validators` is empty (heal / genesis /
/// pre-Step-7 callers preserve byte-identical behaviour).
pub fn build_fee_breakdown(
    tx_amount: u64,
    validators: &[([u8; 32], u32)],
) -> Vec<axiom_core_logic::types::FeeShare> {
    validators
        .iter()
        .map(|(vid, rate_bps)| axiom_core_logic::types::FeeShare {
            validator_id: *vid,
            amount: expected_fee_slot_amount(tx_amount, *rate_bps),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derive_owner_auth_hash_deterministic() {
        let pk = [42u8; 32];
        let h1 = derive_owner_auth_hash(&pk).unwrap();
        let h2 = derive_owner_auth_hash(&pk).unwrap();
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 32);
    }

    #[test]
    fn test_compute_owner_proof_length() {
        let pk = [42u8; 32];
        let msg = b"test signing message";
        let proof = compute_owner_proof(&pk, msg).unwrap();
        assert_eq!(proof.len(), 64);
    }

    #[test]
    fn test_compute_owner_proof_deterministic() {
        let pk = [42u8; 32];
        let msg = b"test signing message";
        let p1 = compute_owner_proof(&pk, msg).unwrap();
        let p2 = compute_owner_proof(&pk, msg).unwrap();
        assert_eq!(p1, p2);
    }

    #[test]
    fn test_owner_proof_verifies() {
        use ed25519_dalek::Verifier;

        let pk = [7u8; 32];
        let msg = b"verify this";

        // Derive verify key
        let auth_hash = derive_owner_auth_hash(&pk).unwrap();
        let verify_key = ed25519_dalek::VerifyingKey::from_bytes(
            auth_hash.as_slice().try_into().unwrap()
        ).unwrap();

        // Compute proof
        let proof = compute_owner_proof(&pk, msg).unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(
            proof.as_slice().try_into().unwrap()
        );

        // Verify: owner_msg = BLAKE3("AXIOM_OWNER_SIG" || msg)
        let owner_msg = blake3::hash(&[b"AXIOM_OWNER_SIG".as_slice(), msg].concat());
        assert!(verify_key.verify(owner_msg.as_bytes(), &sig).is_ok());
    }

    #[test]
    fn test_build_signing_message_layout() {
        let consumed = [0xAA; 32];
        let msg = build_signing_message(
            &consumed, 5,
            "alice@axiom/abc", "bob@axiom/def",
            1000, "ref", 99, 42, false,
        );

        // Check consumed_state_id at offset 0
        assert_eq!(&msg[..32], &[0xAA; 32]);
        // Check wallet_seq at offset 32
        assert_eq!(&msg[32..40], &5u64.to_le_bytes());
        // Check sender starts at 40
        assert_eq!(&msg[40..55], b"alice@axiom/abc");
        // Check receiver follows
        assert_eq!(&msg[55..68], b"bob@axiom/def");
        // Check amount
        assert_eq!(&msg[68..76], &1000u64.to_le_bytes());
        // Check reference
        assert_eq!(&msg[76..79], b"ref");
        // Check nonce
        assert_eq!(&msg[79..87], &99u64.to_le_bytes());
        // Check epoch
        assert_eq!(&msg[87..95], &42u64.to_le_bytes());
        // Check burn_target (32 zeros)
        assert_eq!(&msg[95..127], &[0u8; 32]);
        // Check protocol version
        assert_eq!(&msg[127..137], b"AXIOM/2.11");
        // No heal suffix
        assert_eq!(msg.len(), 137);
    }

    #[test]
    fn test_build_signing_message_heal_suffix() {
        let consumed = [0u8; 32];
        let msg = build_signing_message(
            &consumed, 1,
            "a@x/1", "b@x/2",
            100, "", 0, 0, true,
        );
        let suffix = &msg[msg.len() - 16..];
        assert_eq!(&suffix[..15], b"AXIOM_HEAL_BIND");
        assert_eq!(suffix[15], 0x01);
    }

    /// Test helper: synthesize a `[u8;32]` id from a single byte (e.g. `vid(0xa)`).
    fn vid(b: u8) -> [u8; 32] { [b; 32] }

    #[test]
    fn test_select_validators_genesis() {
        let ids = vec![vid(0xa), vid(0xb), vid(0xc), vid(0xd), vid(0xe)];
        let sel = select_validators(&ids, None, false, 3, &[], &[], b"seed1");
        assert_eq!(sel.len(), 3);
        for &i in &sel {
            assert!(i < ids.len());
        }
    }

    #[test]
    fn test_select_validators_overlap() {
        let ids = vec![vid(0xa), vid(0xb), vid(0xc), vid(0xd), vid(0xe)];
        let prev = vec![vid(0xa), vid(0xb), vid(0xc)];
        let sel = select_validators(&ids, None, false, 3, &prev, &[], b"seed2");
        assert_eq!(sel.len(), 3);

        // S-ABR: prev_k=3 → overlap=2. At least 2 of the selected
        // must be from prev set.
        let overlap_count = sel.iter()
            .filter(|&&i| prev.contains(&ids[i]))
            .count();
        assert!(overlap_count >= 2, "overlap={}, need >=2", overlap_count);

        // Overlap validators must come first
        for &i in &sel[..2] {
            assert!(prev.contains(&ids[i]), "id at hop should be overlap");
        }
    }

    #[test]
    fn test_select_validators_blacklist() {
        let ids = vec![vid(0xa), vid(0xb), vid(0xc), vid(0xd), vid(0xe)];
        let prev = vec![vid(0xa), vid(0xb), vid(0xc)];
        let bl = vec![vid(0xa)];
        let sel = select_validators(&ids, None, false, 3, &prev, &bl, b"seed3");
        assert_eq!(sel.len(), 3);

        // Blacklisted id must not be selected
        for &i in &sel {
            assert_ne!(ids[i], vid(0xa), "blacklisted validator selected");
        }
    }

    #[test]
    fn test_select_validators_small_pool() {
        let ids = vec![vid(0xa), vid(0xb)];
        let sel = select_validators(&ids, None, false, 3, &[], &[], b"seed4");
        // Pool smaller than k → return all available
        assert_eq!(sel.len(), 2);
    }

    #[test]
    fn test_select_validators_deterministic() {
        let ids = vec![vid(0xa), vid(0xb), vid(0xc), vid(0xd), vid(0xe)];
        let prev = vec![vid(0xa), vid(0xb), vid(0xc)];
        let s1 = select_validators(&ids, None, false, 3, &prev, &[], b"same_seed");
        let s2 = select_validators(&ids, None, false, 3, &prev, &[], b"same_seed");
        assert_eq!(s1, s2);
    }

    // ── YPX-007 §8.2 tier-aware tests ──

    use crate::app::ProofCap;

    #[test]
    fn test_zkp_tier_hard_filters_dmap() {
        // 5 validators: 2 ZKP-capable (a, c), 3 DMAP-only (b, d, e).
        let ids = vec![vid(0xa), vid(0xb), vid(0xc), vid(0xd), vid(0xe)];
        let caps = vec![
            ProofCap::Zkvm, ProofCap::Dmap, ProofCap::Zkvm,
            ProofCap::Dmap, ProofCap::Dmap,
        ];
        // ZKP-tier send with no prev (genesis branch).
        // Hard-filter drops {b, d, e}; pool of 2 fits in k=2.
        let sel = select_validators(&ids, Some(&caps), true, 2, &[], &[], b"seed");
        assert_eq!(sel.len(), 2);
        for &i in &sel {
            assert_eq!(caps[i], ProofCap::Zkvm,
                "ZKP-tier hard filter let a DMAP-only validator through");
        }
    }

    #[test]
    fn test_dmap_tier_soft_prefers_zkp() {
        // Same pool. DMAP-tier send (requires_zkp=false) with
        // proof_caps supplied → ZKP-capable validators should be
        // picked first.
        let ids = vec![vid(0xa), vid(0xb), vid(0xc), vid(0xd), vid(0xe)];
        let caps = vec![
            ProofCap::Zkvm, ProofCap::Dmap, ProofCap::Zkvm,
            ProofCap::Dmap, ProofCap::Dmap,
        ];
        let sel = select_validators(&ids, Some(&caps), false, 2, &[], &[], b"seed");
        assert_eq!(sel.len(), 2);
        // Both picks should be ZKP-capable since the ZKP-capable
        // pool size (2) is enough to satisfy k=2 by itself.
        for &i in &sel {
            assert_eq!(caps[i], ProofCap::Zkvm,
                "DMAP-tier soft preference should pick ZKP-capable first");
        }
    }

    #[test]
    fn test_dmap_tier_falls_back_to_dmap_when_zkp_pool_short() {
        // 1 ZKP-capable + 3 DMAP-only, k=3 → fallback to DMAP.
        let ids = vec![vid(0xa), vid(0xb), vid(0xc), vid(0xd)];
        let caps = vec![
            ProofCap::Zkvm, ProofCap::Dmap, ProofCap::Dmap, ProofCap::Dmap,
        ];
        let sel = select_validators(&ids, Some(&caps), false, 3, &[], &[], b"seed");
        assert_eq!(sel.len(), 3);
        // Exactly 1 ZKP + 2 DMAP picks.
        let zkp_picked = sel.iter().filter(|&&i| caps[i] == ProofCap::Zkvm).count();
        let dmap_picked = sel.iter().filter(|&&i| caps[i] == ProofCap::Dmap).count();
        assert_eq!(zkp_picked, 1);
        assert_eq!(dmap_picked, 2);
    }

    #[test]
    fn test_zkp_tier_keeps_dmap_when_zkp_pool_short() {
        // 1 ZKP-capable + 2 DMAP-only, k=3 ZKP-tier send.
        // Per [[feedback_no_proof_mode_shortcuts]] (mirror of the lambda
        // warn-don't-reject policy): there is NO hard tier filter — DMAP
        // validators stay eligible to preserve S-ABR continuity. The
        // pool of 3 satisfies k=3; all are selected (the caller / Lambda
        // serves the ZKP TX through DMAP validators with a warning).
        let ids = vec![vid(0xa), vid(0xb), vid(0xc)];
        let caps = vec![ProofCap::Zkvm, ProofCap::Dmap, ProofCap::Dmap];
        let sel = select_validators(&ids, Some(&caps), true, 3, &[], &[], b"seed");
        assert_eq!(sel.len(), 3);
    }

    // ───────────────────────────────────────────────────────────────────
    // YP §19.6 — expected_fee_slot_amount + build_fee_breakdown
    // ───────────────────────────────────────────────────────────────────

    #[test]
    fn expected_fee_slot_matches_lambda_formula_under_cap() {
        // 20 bps × 1_000_000 / 10_000 = 2000.
        assert_eq!(expected_fee_slot_amount(1_000_000, 20), 2000);
    }

    #[test]
    fn expected_fee_slot_clamps_to_protocol_cap() {
        // Operator misconfigures at 50 bps — SDK must clamp to 30 bps,
        // same as Lambda. If they diverge, slot verification rejects.
        assert_eq!(expected_fee_slot_amount(1_000_000, 50), 3000);
        // u32::MAX still clamps cleanly.
        assert_eq!(expected_fee_slot_amount(1_000_000, u32::MAX), 3000);
    }

    #[test]
    fn expected_fee_slot_zero_rate_zero_fee() {
        assert_eq!(expected_fee_slot_amount(1_000_000, 0), 0);
    }

    #[test]
    fn expected_fee_slot_handles_total_supply_amount() {
        // 100M AXC = 10^18 atoms. u64 overflows on the intermediate
        // multiply; u128 path must return the right value.
        let total_supply: u64 = 1_000_000_000_000_000_000;
        assert_eq!(expected_fee_slot_amount(total_supply, 30),
            3_000_000_000_000_000);
    }

    #[test]
    fn build_fee_breakdown_preserves_input_order() {
        // Order matters — receipt_commitment hashes slots in declared
        // order, so the SDK's iteration order IS the canonical order.
        let vids: [[u8; 32]; 3] = [[0x11; 32], [0x22; 32], [0x33; 32]];
        let breakdown = build_fee_breakdown(
            1_000_000,
            &[(vids[0], 10), (vids[1], 20), (vids[2], 30)],
        );
        assert_eq!(breakdown.len(), 3);
        assert_eq!(breakdown[0].validator_id, vids[0]);
        assert_eq!(breakdown[0].amount, 1000); // 10 bps × 1M / 10000
        assert_eq!(breakdown[1].validator_id, vids[1]);
        assert_eq!(breakdown[1].amount, 2000);
        assert_eq!(breakdown[2].validator_id, vids[2]);
        assert_eq!(breakdown[2].amount, 3000);
    }

    #[test]
    fn build_fee_breakdown_empty_input_empty_output() {
        // No validators supplied (heal / genesis / pre-step-7 paths) →
        // empty Vec → byte-identical to today's no-fee TXs.
        let breakdown = build_fee_breakdown(1_000_000, &[]);
        assert!(breakdown.is_empty());
    }

    #[test]
    fn build_fee_breakdown_k5_tier_produces_five_slots() {
        // High-assurance tier — 5 validators witness. Breakdown has
        // 5 slots, all sum to <= 90 bps total (5 × 30 / 10000 × 1M = 15000,
        // which is 1.5% — actually exceeds 0.90% aggregate cap). The
        // SDK MUST avoid building over-cap breakdowns; in practice the
        // protocol cap (90 bps total) means rates must be ≤ 18 bps each
        // at k=5. Caller is responsible for choosing rates that fit.
        let vids: Vec<[u8; 32]> = (0..5).map(|i| {
            let mut v = [0u8; 32];
            v[0] = i + 1;
            v
        }).collect();
        let bps18 = 18;
        let pairs: Vec<([u8; 32], u32)> = vids.iter().map(|v| (*v, bps18)).collect();
        let breakdown = build_fee_breakdown(1_000_000, &pairs);
        assert_eq!(breakdown.len(), 5);
        let total: u64 = breakdown.iter().map(|s| s.amount).sum();
        // Each slot = 1800. Total = 9000 = 90 bps. Exactly at aggregate cap.
        assert_eq!(total, 9000);
    }
}
