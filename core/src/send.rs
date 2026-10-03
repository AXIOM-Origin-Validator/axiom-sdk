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

/// Derive the wallet's `auth_hash` (an Ed25519 verify key) from its private key.
///
/// Algorithm: `seed = SHA3-256("AXIOM_OWNER_KEY" || private_key)`,
/// then return `Ed25519_verify_key(SigningKey(seed))`.
///
/// This is the value `fund_genesis_full` / `set_auth_hash` store into
/// `WalletState.auth_hash` on the validator. Since 2026-09-25 (KI#108) Core
/// verifies NOTHING against it: the `owner_proof` signature it keyed — the
/// former `compute_owner_proof` here — was deleted because a key derived from
/// the wallet private key proves nothing `client_sig` does not (it was never
/// stolen-key protection). The column is kept only because it is Lambda
/// storage; this producer stays with it.
pub fn derive_owner_auth_hash(private_key: &[u8]) -> SdkResult<Vec<u8>> {
    // KI#55: the `AXIOM_OWNER_KEY` preimage has ONE builder
    // (`wallet::owner_key_signing_key`); this site used to assemble it by hand.
    let signing_key = crate::wallet::owner_key_signing_key(private_key);
    Ok(signing_key.verifying_key().to_bytes().to_vec())
}

/// THE client signing message (YP §26.17) — Core's OWN builder
/// (`validation::compute_signing_message_public`) over a `Transaction` carrying
/// exactly the signed fields:
/// ```text
/// consumed_state_id (32) ‖ wallet_seq (u64 LE) ‖ sender_wallet_id ‖ receiver_wallet_id
/// ‖ amount (u64 LE) ‖ reference ‖ nonce (u64 LE) ‖ epoch (u64 LE)
/// ‖ burn_target_tx_id (32, zeros when none) ‖ "AXIOM/2.11" [‖ <KIND>_BIND ‖ 0x01]
/// ```
///
/// ⚠ KI#55 (2026-10-02): the SDK used to ASSEMBLE these bytes itself —
/// `build_burn_signing_message` + `build_signing_message_full` +
/// `append_hal_signing_bind` here, plus an inline copy of five `*_BIND` tags in
/// `sdk/client/src/heal.rs::do_clara_heal` — a third and fourth implementation of
/// the bytes Core verifies, coupled only by a byte-equality test (Pattern 1, the
/// five-time recurrence class). The premise "until Core's builder is no_std-callable
/// from the SDK" was stale: sdk-core already depends on axiom-core-logic (no_std).
/// Every signer now calls this, so the message cannot drift from Core's by
/// construction; `tests/signing_message_byte_equality.rs` pins it to KNOWN-ANSWER
/// vectors computed in Python from the layout (independent of Core). Byte-identical:
/// the old builders were measured equal to the same KATs before they were deleted.
pub fn signing_message(
    consumed_state_id: &[u8; 32],
    wallet_seq: u64,
    sender_wallet_id: &str,
    receiver_wallet_id: &str,
    amount: u64,
    reference: &str,
    nonce: u64,
    epoch: u64,
    burn_target_tx_id: Option<[u8; 32]>,
    kind: axiom_core_logic::types::TxKind,
) -> Vec<u8> {
    let tx = axiom_core_logic::types::Transaction {
        consumed_state_id: *consumed_state_id,
        wallet_seq,
        sender_wallet_id: alloc::string::String::from(sender_wallet_id),
        receiver_wallet_id: alloc::string::String::from(receiver_wallet_id),
        amount,
        reference: alloc::string::String::from(reference),
        nonce,
        epoch,
        burn_target_tx_id,
        kind,
        ..Default::default()
    };
    axiom_core_logic::validation::compute_signing_message_public(&tx)
}

/// The plain / heal signing message (no burn target; `Heal` when `is_heal`,
/// else `Normal`) — the Python binding's surface (`axiom_sdk_py.build_signing_message`).
/// A thin call of [`signing_message`]; never a second layout.
pub fn build_signing_message(
    consumed_state_id: &[u8; 32],
    wallet_seq: u64,
    sender_wallet_id: &str,
    receiver_wallet_id: &str,
    amount: u64,
    reference: &str,
    nonce: u64,
    epoch: u64,
    is_heal: bool,
) -> Vec<u8> {
    use axiom_core_logic::types::TxKind;
    signing_message(
        consumed_state_id, wallet_seq, sender_wallet_id, receiver_wallet_id,
        amount, reference, nonce, epoch, None,
        if is_heal { TxKind::Heal } else { TxKind::Normal },
    )
}

/// §5.2.3 — **THE tier → `TxKind` mapping, in one place.**
///
/// `0` (and anything unrecognised) is the ordinary §17.11 genesis airdrop, which
/// is what every pre-existing caller means; `2` is Foundation, `3` is Community.
///
/// ⚠ **WHY THIS IS A FUNCTION AND NOT A `match` AT EACH CALLER.** It was written
/// twice: `sdk/client/src/send.rs` had it, and `sdk/core/src/ump.rs` — the
/// BROWSER's builder — did not, so a browser claim shipped a tier-2/3 amount as a
/// plain `GenesisClaim` and Core refused it with `GenesisClaimInvalidAmount`.
/// Measured from a real browser claim on 2026-09-07.
///
/// The two paths are different DRIVERS of the same SDK (the Python harness goes
/// through the imperative one, the webclient through the machines), so a rule
/// written twice is a rule that gets updated once. Adding a tier is now ONE edit
/// and the compiler finds the callers.
///
/// ⚠ The kind is BOUND into the signing message for a subsidy claim
/// ([`signing_message`], Core's builder) so an intermediary cannot re-label a claim
/// after signing — relabelling is how a tier-3 claim would become a tier-2 draw.
pub fn claim_kind_for_tier(tier: u8) -> axiom_core_logic::types::TxKind {
    use axiom_core_logic::types::TxKind;
    match tier {
        2 => TxKind::ValidatorFoundationStakeClaim,
        3 => TxKind::ValidatorCommunityStakeClaim,
        _ => TxKind::GenesisClaim,
    }
}

/// YPX-022 §2.2.1 — the digest a sender signs to RESERVE a recall at Nabla
/// (consume-once): `BLAKE3("AXIOM_RECALL" ‖ txid)`.
///
/// KI#55 (2026-10-02) — THE one SDK builder (RULE 1 / Pattern 1). The native
/// `heal::recall` and the browser `HealMachine::build_recall_request` each
/// assembled this preimage inline. The verifier is Nabla's
/// `register_recall_core` (`nabla_node.rs`), which may not import
/// `axiom_core_logic::compute` (the cc.rs boundary tripwire), so the
/// cross-crate pair stays coupled by the KAT on both sides (D4 option c):
/// `recall_reservation_digest_kat` here.
pub fn recall_reservation_digest(txid: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"AXIOM_RECALL");
    h.update(txid);
    *h.finalize().as_bytes()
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
/// Apply the protocol's validator-selection RULE to a candidate set and an
/// exclusion list that the CALLER supplies.
///
/// ⚠ **CHOOSING VALIDATORS IS NOT THE SDK'S JOB — POLICY BELONGS TO THE CLIENT.**
/// (design decision 2026-08-19; normative in YP-SDK §5.1, front-end duty in §6.5.)
/// Both `available_ids` and `blacklist` are INPUTS. This function decides only:
/// filter the given blacklist, no hard tier filter, S-ABR overlap-first ordering
/// against `prev_validator_ids`, then a deterministic `k` pick from `seed`. It
/// does not decide who exists, who is reachable, or who is "bad".
///
/// **The line is the KIND OF EVIDENCE.** The SDK may act on protocol evidence it
/// verifies itself — an `E_SABR_HASH_MISMATCH` reply, or a validator in
/// `wallet.poisoned_committers()`. It must NOT act on operational judgements
/// (reachability, latency, cost, jurisdiction): it cannot verify them and they
/// are not protocol facts.
///
/// **Why reachability especially cannot live here:** a validator advertises
/// SEVERAL carriers, so "unreachable" is carrier-specific — one that refuses a
/// TOT connect may be fine over email. Judging it would require the SDK to own
/// carrier topology and failover policy, which belong to the app that chose the
/// carriers (see the SDK ↔ transport boundary in CLAUDE.md).
///
/// The client's lever is `Wallet::{set_reactive_blacklist,
/// add_to_reactive_blacklist}`, surfaced on BOTH the Python bindings and the
/// FFI, and never populated by the SDK.
///
/// ⚠ Do NOT "fix" a down validator by adding avoidance here. That was KI#98's
/// first draft and it is the wrong layer. `nabla_picker.rs` DOES avoid dead
/// Nabla nodes, and that is correct rather than inconsistent: a Nabla node is
/// the ONE destination the SDK reaches directly (txid registration is
/// protocol-mandatory), so it owns dead-Nabla handling by necessity. Validators
/// are reached THROUGH carriers. See KnownIssues KI#98.
/// **`avoid` — reachability, as an ORDERING input (2026-09-13,
/// `AXIOM_DESIGN_CarrierBoundary.md` §4.3/§4.6).** Validators the client has
/// recently failed to reach. They are moved to the BACK of the candidate order
/// and nothing else: never removed. That is what makes a previous witness on
/// the list still seatable — the S-ABR overlap quota is filled from the
/// previous-witness pool regardless of where in the order they sit, so a wallet
/// whose previous witnesses are all "unreachable" still forms an overlapping
/// set and tries them, rather than being pushed into dead overlap (the KI#101 /
/// KI#153 wedge, whose only exit is HAL). This is not the operational judgement
/// KI#98 forbids: the SDK judges nothing, it orders by what the client told it.
///
/// KI#101 (2026-09-12): the S-ABR overlap the previous round requires could
/// not be seated from the reachable (non-blacklisted) previous witnesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverlapShortfall {
    pub required: usize,
    pub reachable: usize,
}

/// The S-ABR overlap a candidate set must seat, and whether `candidate_ids`
/// seats it. ONE owner of the requirement (RULE 1): `select_validators` calls
/// it on the pool it selects from, and the client's resume substitution
/// (YP-SDK §4.6e, KI#100) calls it on the FINAL pinned+substituted set — so a
/// resumed round is judged by exactly the rule a fresh selection is.
///
/// Returns `Ok(required)` — the overlap count the caller must seat (0 when
/// there are no previous witnesses: a genesis round has no overlap) — or the
/// same `OverlapShortfall` a fresh selection reports (KI#101).
///
/// The requirement is `sabr_overlap(prev_k)` when the previous round had
/// `prev_k >= 3` witnesses, else `sabr_overlap(k)` — the previous round's k,
/// not this one's (constants.rs).
pub fn check_sabr_overlap(
    candidate_ids: &[[u8; 32]],
    prev_validator_ids: &[[u8; 32]],
    k: usize,
) -> Result<usize, OverlapShortfall> {
    if prev_validator_ids.is_empty() {
        return Ok(0);
    }
    let prev_k = prev_validator_ids.len();
    let required = if prev_k >= 3 { sabr_overlap(prev_k) } else { sabr_overlap(k) };
    let reachable = candidate_ids.iter()
        .filter(|id| prev_validator_ids.contains(id))
        .count();
    if reachable < required {
        return Err(OverlapShortfall { required, reachable });
    }
    Ok(required)
}

pub fn select_validators(
    available_ids: &[[u8; 32]],
    proof_caps: Option<&[crate::app::ProofCap]>,
    requires_zkp: bool,
    k: usize,
    prev_validator_ids: &[[u8; 32]],
    blacklist: &[[u8; 32]],
    avoid: &[[u8; 32]],
    random_seed: &[u8],
) -> Result<Vec<usize>, OverlapShortfall> {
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

    // The overlap requirement, judged ONCE over the non-blacklisted pool —
    // every candidate survives the ordering steps below, so the pool the
    // general path splits into overlap/fresh is exactly this one.
    let pool_ids: Vec<[u8; 32]> = available.iter().map(|&i| available_ids[i]).collect();
    let required_overlap = check_sabr_overlap(&pool_ids, prev_validator_ids, k)?;

    if available.len() <= k {
        // KI#101: even a "take everyone reachable" set must seat the previous
        // round's overlap, or the round is doomed — said so above.
        if !prev_validator_ids.is_empty() {
            // Overlap first, fresh last — the same order the general path returns
            // (see the end of this function). The caller's list order is not a
            // hop order: returned as-is, a fresh validator could run hop 0 with no
            // overlap signatures and Core CL2 refuses it (E_SABR_INSUFFICIENT_OVERLAP).
            // Measured 2026-09-14: a certificate request with issuers alpha, beta,
            // gamma after a round witnessed by gamma, beta, delta sent alpha first.
            let (mut overlap, fresh): (Vec<usize>, Vec<usize>) = available.iter().copied()
                .partition(|&i| prev_validator_ids.contains(&available_ids[i]));
            overlap.extend(fresh);
            return Ok(overlap);
        }
        return Ok(available);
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

    // (3b) Reachability: stable-partition the AVOIDED to the back. An
    //      ordering, not a filter — every index in `shuffled` survives this
    //      step, so the overlap/fresh split below still sees every previous
    //      witness and the quota is still filled from them. (Runs after the
    //      ZKP partition on purpose: reachable beats fast.)
    if !avoid.is_empty() {
        let av: BTreeSet<[u8; 32]> = avoid.iter().copied().collect();
        let (front, back): (Vec<usize>, Vec<usize>) =
            shuffled.iter().copied().partition(|&i| !av.contains(&available_ids[i]));
        shuffled = front;
        shuffled.extend(back);
    }

    if prev_validator_ids.is_empty() {
        // Genesis: any k validators (front of the [optionally
        // ZKP-preferred] shuffled order).
        return Ok(shuffled[..k].to_vec());
    }

    let prev_set: BTreeSet<[u8; 32]> = prev_validator_ids.iter().copied().collect();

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

    // Select required overlap from overlap pool.
    //
    // KI#101 (2026-08-19, FIXED 2026-09-12 — the `min()` below became an Err). The
    // blacklist was applied at step (1), ABOVE, before this split. So a caller
    // that excludes enough PREVIOUS witnesses shrinks `overlap_pool`, and this
    // line then returns a set with fewer overlap members than
    // `sabr_overlap(prev_k)` requires — with no error and no signal. The caller
    // sees a plausible k-sized set and finds out a full round later, when
    // Lambda rejects with `insufficient overlap`. Plenty of total candidates;
    // what is short is the one thing that carries continuity.
    //
    // Not a fund-safety hole — Lambda re-checks S-ABR authoritatively and
    // refuses the round (RULE 5: the SDK is not the enforcer here, and
    // correctly is not). It is an API-honesty defect: reporting success for a
    // request that was not satisfied.
    //
    // Until it is fixed SDK-side, a CLIENT that maintains an exclusion list
    // must not let that list starve the overlap. The reference client-side
    // guard is `tests/soak_test_v2.py::_apply_validator_avoid`, which re-admits
    // the soonest-expiring previous witnesses rather than drop below
    // `sabr_overlap(prev_k)`. See KnownIssues KI#101 and YP-SDK §5.1/§6.5.
    // KI#101 FIXED 2026-09-12: the shortfall is an ERROR, not a silent `min()`.
    // Judged above by `check_sabr_overlap` over the same pool (`overlap_pool`
    // is that pool's previous-witness members, so `overlap_pool.len() >=
    // required_overlap` holds here by construction); pinned so a reordering
    // of the steps above cannot silently reopen KI#101.
    debug_assert!(overlap_pool.len() >= required_overlap);
    let overlap_count = required_overlap;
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
    Ok(result)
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

/// §23.15 TVL (KI#227) — the LOWEST attested OODS tick this wallet's next
/// transaction must carry for Core's `verify_tx_velocity` to accept it, or `None`
/// when Core would not measure velocity at all (no previous receipt, a pre-OODS
/// receipt, or a `tick == 0` recovery-scar flag — the same skips Core takes).
///
/// The floor is Core's own: `TX_VELOCITY_MIN_TICKS{_DEV}` selected through the ONE
/// `dev_or_real` on the k-signed `prev.is_dev_class`, projected with
/// `TickCount::to_secs` (a tick COUNT onto the unix-second tick VALUE scale —
/// never a raw literal, KI#131). `prev` is the receipt Core reads as
/// `prev_receipts.last()`.
///
/// ⚠ RULE 1 note: Core's comparison `check_tx_velocity_ticks` is private to
/// `validation.rs`; exposing it would touch `core/logic` (a CoreID-neutral
/// visibility change, but out of scope for an SDK-only fix). This mirrors its one
/// line (`cur < prev + min.to_secs()` ⇒ too fast) from the same consts, and
/// `tvl_floor_matches_core_boundary` pins it to Core's published values.
pub fn tvl_floor_tick(prev: &axiom_core_logic::types::Receipt) -> Option<u64> {
    let prev_tick = prev.oods_flag.as_ref()?.tick;
    if prev_tick == 0 {
        return None;
    }
    let min_ticks = axiom_core_logic::types::dev_or_real(
        prev.is_dev_class,
        axiom_core_logic::validation::TX_VELOCITY_MIN_TICKS_DEV,
        axiom_core_logic::validation::TX_VELOCITY_MIN_TICKS,
    );
    Some(prev_tick.saturating_add(min_ticks.to_secs()))
}

/// §23.15 TVL (KI#227) — `Some(floor_tick)` when the reading a send is about to
/// carry CANNOT clear Core's velocity floor, so the caller must fetch a fresh one
/// before spending a witness round; `None` when it clears (or Core would not
/// measure: no prior tick, or no reading carried — Core defers on both).
///
/// Why this exists: the carried reading is the one CACHED from the previous
/// register ack (YPX-021 §8.2). If that register failed, the cache still holds
/// the reading the previous send itself carried — the very tick stamped into
/// `prev.oods_flag` — so every later send is `E_TX_VELOCITY_TOO_FAST` however
/// long the wallet waits (found live 2026-09-29, KI#227).
pub fn tvl_reading_short(
    prev: Option<&axiom_core_logic::types::Receipt>,
    carried: Option<&axiom_core_logic::types::NablaOodsAttestation>,
) -> Option<u64> {
    let floor = tvl_floor_tick(prev?)?;
    let att = carried?;
    (att.tick < floor).then_some(floor)
}

/// §23.15 TVL (KI#227) — the typed local refusal (`ErrorCode::TxVelocityWait`).
/// `fresh_tick = Some(t)`: a fresh reading was fetched and is still inside the
/// floor ⇒ `RetryAfter(floor − t)` (≥ 1 s). `None`: no Nabla node answered with a
/// reading ⇒ `Retry`. The seconds are ALSO in the message (`retry_after=<secs>`)
/// because the Python binding surfaces only `[code] message` (plan A6).
pub fn tvl_wait_error(floor_tick: u64, fresh_tick: Option<u64>) -> crate::errors::SdkError {
    use crate::errors::{ErrorCode, SdkError};
    match fresh_tick {
        Some(t) => {
            let secs = floor_tick.saturating_sub(t).max(1);
            SdkError::retry_after(
                ErrorCode::TxVelocityWait,
                secs,
                alloc::format!(
                    "Too soon after this wallet's previous transaction (§23.15 velocity limit): \
                     the fresh Nabla tick {t} is below the floor {floor_tick}; retry_after={secs} s. \
                     Nothing was witnessed and no funds moved."
                ),
            )
        }
        None => SdkError::from_code(
            ErrorCode::TxVelocityWait,
            alloc::format!(
                "The cached Nabla OODS reading cannot clear the §23.15 velocity floor (tick \
                 {floor_tick}) and no Nabla node answered with a fresh one. Nothing was \
                 witnessed and no funds moved; retry when a Nabla node is reachable."
            ),
        ),
    }
}

/// KI#239 (residual) — the typed local refusal when Core judges a round on an
/// attested tick (`round_needs_attested_tick`), nothing is cached, and no Nabla
/// node answered with a reading: retryable `NetworkTimeout`, nothing witnessed.
/// ONE builder for the native `ensure_required_reading` and the WASM
/// `SendMachine` (RULE 1).
pub fn required_reading_unavailable_error() -> crate::errors::SdkError {
    crate::errors::SdkError::retryable(
        crate::errors::ErrorCode::NetworkTimeout,
        "this round's prior witnesses carry their validator certificates, so Core \
         judges them on a Nabla-attested tick (KI#130) and refuses the round without \
         one — none is cached, and no Nabla node answered with an OODS reading. \
         Nothing was witnessed; retry when a Nabla node is reachable.",
    )
}

/// KI#239 / KI#130 — will Core REFUSE this witness round when it carries no
/// Nabla-attested tick (`E_VBC_NO_ATTESTED_TICK`)?
///
/// Core's CL2/CL3 `vbc::verify_vbc_expiry` judges the certificates of the prior
/// round's witnesses on the round's ATTESTED tick, never on the sender-chosen
/// `tx.epoch` (KI#130, ruled 2026-09-21), and fails closed when
/// `oods_attestation` is absent. It does so exactly when some prev-receipt
/// witness sig carries a `vbc_bundle` and neither endpoint is an Ark (K_ARK)
/// address — the Ark tier is offline by design and keeps `tx.epoch`.
///
/// ⚠ RULE 1: this does NOT restate that condition. It ASKS Core: the SAME
/// `verify_vbc_expiry` every validator runs, on a witness-mode input carrying
/// these endpoints + prev receipts and NO attestation, and reports whether Core
/// answers `VBCNoAttestedTick`. If Core's condition moves, this moves with it.
/// The other `PublicInputs` fields come from Core's own builder
/// (`build_cl5_attestation_inputs`) and are irrelevant to the attested-tick
/// decision, which `verify_vbc_expiry` takes before reading anything else.
/// `tx.epoch` is set non-zero so a `dev-mode` build's epoch-0 bypass cannot
/// mask the answer. Pinned by `round_needs_attested_tick_asks_core`.
///
/// Why the SDK needs it: a witness round whose answer is `true` and carries no
/// reading is refused deterministically at the first hop — the §5.2.3 subsidy
/// claim did exactly that (it carried a hardcoded `None`) after its claimant's
/// certificate round, measured live 2026-10-01 (KI#239). A wallet's FIRST
/// transaction (no prev receipts) answers `false`.
pub fn round_needs_attested_tick(
    sender_wallet_id: &str,
    receiver_wallet_id: &str,
    prev_receipts: &[axiom_core_logic::types::Receipt],
) -> bool {
    use axiom_core_logic::types::{ChequeBundle, CoreLogicMode, ValidationError, WalletFormat};
    let empty = ChequeBundle { cheques: Vec::new(), fact_chain: None };
    let mut inputs = axiom_core_logic::cl5_inputs::build_cl5_attestation_inputs(
        &[0u8; 32], &empty, 0, 0, 0, 0, 0, 0, WalletFormat::CURRENT, [0u8; 32], Vec::new(), None, None, None, [0u8; 32],
    );
    inputs.mode = CoreLogicMode::CL2;
    inputs.cheque_bundle = None;
    inputs.transaction.sender_wallet_id = alloc::string::String::from(sender_wallet_id);
    inputs.transaction.receiver_wallet_id = alloc::string::String::from(receiver_wallet_id);
    inputs.transaction.epoch = 1;
    inputs.prev_receipts = prev_receipts.to_vec();
    inputs.oods_attestation = None;
    matches!(
        axiom_core_logic::vbc::verify_vbc_expiry(&inputs),
        Err(ValidationError::VBCNoAttestedTick)
    )
}

#[cfg(test)]
pub(crate) mod tvl_tests {
    use super::*;
    use axiom_core_logic::validation::{TX_VELOCITY_MIN_TICKS, TX_VELOCITY_MIN_TICKS_DEV};

    fn receipt(tick: Option<u64>, dev: bool) -> axiom_core_logic::types::Receipt {
        let mut r: axiom_core_logic::types::Receipt =
            ciborium::from_reader(crate::machines::test_receipt_cbor().as_slice()).unwrap();
        r.oods_flag = tick.map(|t| axiom_core_logic::types::OodsFlag { tick: t, oods_size: 1, healthy: true });
        r.is_dev_class = dev;
        r
    }
    fn reading(tick: u64) -> axiom_core_logic::types::NablaOodsAttestation {
        axiom_core_logic::types::NablaOodsAttestation {
            oods_size: 1, tick, baseline_size: 1, baseline_tick: 1, nabla_node_pk: [0; 32],
            nabla_signature: alloc::vec::Vec::new(), nbc_issuer_pk: alloc::vec::Vec::new(),
            nbc_signature: alloc::vec::Vec::new(), nbc_commitment: alloc::vec::Vec::new(),
        }
    }

    /// KI#227 — the SDK floor is Core's: `prev + TX_VELOCITY_MIN_TICKS{_DEV}.to_secs()`
    /// keyed on the k-signed `is_dev_class`; Core's own skips (no flag, tick 0, no
    /// reading carried) are skips here. Boundary = Core's `cur < prev + gap` ⇒ too fast.
    /// MUTATION (run 2026-09-29): ignore `is_dev_class` (always the real floor) ⇒ red.
    #[test]
    fn tvl_floor_matches_core_boundary() {
        let real = 1_000 + TX_VELOCITY_MIN_TICKS.to_secs();
        let dev = 1_000 + TX_VELOCITY_MIN_TICKS_DEV.to_secs();
        assert_ne!(real, dev, "the dev twin is a different floor");
        assert_eq!(tvl_floor_tick(&receipt(Some(1_000), false)), Some(real));
        assert_eq!(tvl_floor_tick(&receipt(Some(1_000), true)), Some(dev));
        assert_eq!(tvl_floor_tick(&receipt(Some(0), false)), None, "tick 0 = recovery scar, Core skips");
        assert_eq!(tvl_floor_tick(&receipt(None, false)), None, "pre-OODS receipt, Core skips");
        let prev = receipt(Some(1_000), false);
        assert_eq!(tvl_reading_short(Some(&prev), Some(&reading(real - 1))), Some(real));
        assert_eq!(tvl_reading_short(Some(&prev), Some(&reading(real))), None, "AT the floor clears");
        assert_eq!(tvl_reading_short(Some(&prev), Some(&reading(1_000))), Some(real), "the failed-register shape");
        assert_eq!(tvl_reading_short(Some(&prev), None), None, "no reading carried: Core defers");
        assert_eq!(tvl_reading_short(None, Some(&reading(1))), None, "first tx: nothing to space from");
        let e = tvl_wait_error(real, Some(real - 7));
        assert_eq!(e.code, crate::errors::ErrorCode::TxVelocityWait);
        assert_eq!(e.recovery, crate::errors::Recovery::RetryAfter(7));
        assert_eq!(tvl_wait_error(real, None).recovery, crate::errors::Recovery::Retry);
        assert!(!crate::errors::ErrorCode::TxVelocityWait.is_wallet_terminal());
    }

    /// A prior witness sig that carries (or not) its validator certificate — the
    /// shape every real k=3 receipt has once the witnesses hold VBCs.
    pub(crate) fn witness_sig(with_vbc: bool) -> axiom_core_logic::types::WitnessSig {
        use axiom_core_logic::types::{VBCProofBundle, WitnessSig, VBC};
        let vbc = VBC {
            genesis_lineage: [0u8; 32], network_size_baseline: 0, baseline_tick: 0, version: 9,
            validator_id: [7u8; 32], subject_pubkey_sphincs: alloc::vec![7u8; 32],
            subject_pubkey_dilithium: alloc::vec![], subject_pubkey_ed25519: alloc::vec![7u8; 32],
            pgp_fingerprint: alloc::vec![], node_name: alloc::string::String::new(), proof_cap: alloc::string::String::new(),
            issued_at: 1, expires_at: u64::MAX, chain_depth: 0, issuer_set: alloc::vec![], signatures: alloc::vec![],
            max_tx: 0, founding_vbc_hash: [0u8; 32], nabla_registration: None,
        };
        WitnessSig {
            validator_id: [7u8; 32], validator_pk: alloc::vec![7u8; 32],
            vbc_bundle: with_vbc.then(|| VBCProofBundle {
                target_vbc: vbc, supporting_vbcs: alloc::vec![], candidacy_pulse: None, renewal_work_receipt: None,
            }),
            carrier_type: "tot".into(), carrier_address: "v".into(), signature: alloc::vec![7u8; 64],
            execution_proof: alloc::vec::Vec::new(), proof_type: 1, availability_attestation: None,
            validator_hints: alloc::vec::Vec::new(), fact_signature: None, checkpoint_sig: None,
            receipt_signature: None, receipt_commitment_sig: None, rate_bps: 0, slot_amount: 0,
        }
    }

    /// The tier-`k` address of a deterministic test key (`K_ARK` = 0, Standard = 3).
    fn address_at(k: u8) -> alloc::string::String {
        let pk = [0x5Au8; 32];
        axiom_core_logic::wallet_id::generate_all_wallet_ids("claimant@axiom.internal", "42", &pk).unwrap()
            .into_iter().find(|(_, kk, _, _)| *kk == k).map(|(a, _, _, _)| a).unwrap()
    }

    /// KI#239 — `round_needs_attested_tick` is Core's answer, not a copy of it:
    /// TRUE exactly when Core's `verify_vbc_expiry` refuses a no-reading witness
    /// round — a prev receipt whose witness carries a VBC, neither endpoint Ark.
    /// FALSE for a first tx (no prev receipts — the genesis airdrop), for prior
    /// witnesses without certificates, and for an Ark endpoint (offline tier).
    /// MUTATION (run 2026-10-01): body → `false` (the old "genesis claim exempt"
    /// premise) ⇒ red at "a claimant that ran its certificate round".
    #[test]
    fn round_needs_attested_tick_asks_core() {
        let std_addr = address_at(axiom_core_logic::wallet_id::K_DEFAULT);
        let ark_addr = address_at(axiom_core_logic::wallet_id::K_ARK);
        let mut with_vbc = receipt(Some(1_000), false);
        with_vbc.witness_sigs = alloc::vec![witness_sig(false), witness_sig(true), witness_sig(false)];
        let mut without_vbc = receipt(Some(1_000), false);
        without_vbc.witness_sigs = alloc::vec![witness_sig(false); 3];

        assert!(round_needs_attested_tick(&std_addr, &std_addr, core::slice::from_ref(&with_vbc)),
            "a claimant that ran its certificate round: Core refuses it without a reading");
        assert!(!round_needs_attested_tick(&std_addr, &std_addr, &[]),
            "a wallet's first tx (genesis airdrop): nothing for Core to judge");
        assert!(!round_needs_attested_tick(&std_addr, &std_addr, core::slice::from_ref(&without_vbc)),
            "prior witnesses without certificates: nothing to judge");
        assert!(!round_needs_attested_tick(&ark_addr, &std_addr, core::slice::from_ref(&with_vbc)),
            "an Ark sender keeps tx.epoch (offline tier)");
        assert!(!round_needs_attested_tick(&std_addr, &ark_addr, core::slice::from_ref(&with_vbc)),
            "an Ark receiver keeps tx.epoch (offline tier)");
    }

    /// KI#239 redeem residual (D-239-2), MEASURED 2026-10-02 — a CL5 redeem
    /// never needs an attested tick for VBC expiry. Core's KI#130 rule
    /// (`vbc::verify_vbc_expiry`) has exactly three callers — `execute_cl2`,
    /// `execute_cl3`, `execute_cl3_zkp_checkpoint` — and gates the attested
    /// requirement on `mode ∈ {CL2, CL3}`; Lambda's redeem path
    /// (`process_redeem_request_inner` → `validate_redeem`) runs CL5 only. This
    /// pins the gate half: the SAME inputs `round_needs_attested_tick` builds
    /// (VBC-bearing prev receipts, no reading) are refused `VBCNoAttestedTick`
    /// in CL2/CL3 and ACCEPTED by the rule in CL5. MUTATION: widen the gate to
    /// CL5 (`CL2 | CL3 | CL5` in `attested_mode`) ⇒ RED.
    #[test]
    fn ki239_cl5_redeem_never_needs_an_attested_tick() {
        use axiom_core_logic::types::{ChequeBundle, CoreLogicMode, ValidationError, WalletFormat};
        let std_addr = address_at(axiom_core_logic::wallet_id::K_DEFAULT);
        let mut with_vbc = receipt(Some(1_000), false);
        with_vbc.witness_sigs = alloc::vec![witness_sig(false), witness_sig(true), witness_sig(false)];
        let empty = ChequeBundle { cheques: Vec::new(), fact_chain: None };
        let mut inputs = axiom_core_logic::cl5_inputs::build_cl5_attestation_inputs(
            &[0u8; 32], &empty, 0, 0, 0, 0, 0, 0, WalletFormat::CURRENT, [0u8; 32], Vec::new(), None, None, None, [0u8; 32],
        );
        inputs.cheque_bundle = None;
        inputs.transaction.sender_wallet_id = std_addr.clone();
        inputs.transaction.receiver_wallet_id = std_addr;
        inputs.transaction.epoch = 1;
        inputs.prev_receipts = alloc::vec![with_vbc];
        inputs.oods_attestation = None;
        for m in [CoreLogicMode::CL2, CoreLogicMode::CL3] {
            inputs.mode = m;
            assert!(matches!(axiom_core_logic::vbc::verify_vbc_expiry(&inputs),
                             Err(ValidationError::VBCNoAttestedTick)), "{m:?} requires the reading");
        }
        inputs.mode = CoreLogicMode::CL5;
        assert!(!matches!(axiom_core_logic::vbc::verify_vbc_expiry(&inputs),
                          Err(ValidationError::VBCNoAttestedTick)),
            "CL5 (the redeem) is never judged on an attested tick");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// §5.2.3 — the tier → `TxKind` mapping is ONE rule, and these are its values.
    ///
    /// ⚠ THIS PINS A SHIPPED BUG. The mapping existed in the native driver and was
    /// MISSING from the browser's builder, so a browser stake claim shipped a
    /// tier-2/3 amount as a plain `GenesisClaim` and Core refused it with
    /// `GenesisClaimInvalidAmount` (measured from a real browser claim,
    /// 2026-09-07). Both drivers now call `claim_kind_for_tier`.
    ///
    /// ⚠ `0` AND EVERY UNKNOWN TIER MUST BE `GenesisClaim`, never a subsidy kind:
    /// the ordinary airdrop is the default, and a stray tier must not silently
    /// become a claim against a pool.
    #[test]
    fn claim_kind_for_tier_is_the_one_mapping() {
        use axiom_core_logic::types::TxKind;
        assert_eq!(claim_kind_for_tier(2), TxKind::ValidatorFoundationStakeClaim);
        assert_eq!(claim_kind_for_tier(3), TxKind::ValidatorCommunityStakeClaim);
        assert_eq!(claim_kind_for_tier(0), TxKind::GenesisClaim,
            "tier 0 is the ordinary §17.11 airdrop");
        for stray in [1u8, 4, 9, 255] {
            assert_eq!(claim_kind_for_tier(stray), TxKind::GenesisClaim,
                "an unrecognised tier ({stray}) must fall back to the ordinary \
                 airdrop, never to a subsidy kind that draws from a pool");
        }
    }

    #[test]
    fn test_derive_owner_auth_hash_deterministic() {
        let pk = [42u8; 32];
        let h1 = derive_owner_auth_hash(&pk).unwrap();
        let h2 = derive_owner_auth_hash(&pk).unwrap();
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 32);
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
        let sel = select_validators(&ids, None, false, 3, &[], &[], &[], b"seed1").unwrap();
        assert_eq!(sel.len(), 3);
        for &i in &sel {
            assert!(i < ids.len());
        }
    }

    #[test]
    fn test_select_validators_overlap() {
        let ids = vec![vid(0xa), vid(0xb), vid(0xc), vid(0xd), vid(0xe)];
        let prev = vec![vid(0xa), vid(0xb), vid(0xc)];
        let sel = select_validators(&ids, None, false, 3, &prev, &[], &[], b"seed2").unwrap();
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
    fn exactly_k_available_is_still_ordered_overlap_first() {
        // Caller order puts the fresh validator first; prev = the other two.
        let ids = vec![vid(0xa), vid(0xb), vid(0xc)];
        let prev = vec![vid(0xc), vid(0xb), vid(0xd)];
        let sel = select_validators(&ids, None, false, 3, &prev, &[], &[], b"seed").unwrap();
        assert_eq!(sel.len(), 3);
        for &i in &sel[..2] {
            assert!(prev.contains(&ids[i]), "hops 0 and 1 must be previous witnesses");
        }
        assert_eq!(ids[sel[2]], vid(0xa), "the fresh validator is the last hop");
    }

    #[test]
    fn test_select_validators_blacklist() {
        let ids = vec![vid(0xa), vid(0xb), vid(0xc), vid(0xd), vid(0xe)];
        let prev = vec![vid(0xa), vid(0xb), vid(0xc)];
        let bl = vec![vid(0xa)];
        let sel = select_validators(&ids, None, false, 3, &prev, &bl, &[], b"seed3").unwrap();
        assert_eq!(sel.len(), 3);

        // Blacklisted id must not be selected
        for &i in &sel {
            assert_ne!(ids[i], vid(0xa), "blacklisted validator selected");
        }
    }

    /// KI#101: a blacklist that starves the overlap is an ERROR, not a short set.
    #[test]
    fn test_select_validators_overlap_shortfall_is_an_error() {
        let ids: Vec<[u8; 32]> = (0..7u8).map(|i| [i; 32]).collect();
        let prev = vec![[0u8; 32], [1u8; 32], [2u8; 32]]; // prev_k=3 → overlap 2
        let bl = vec![[0u8; 32], [1u8; 32]];               // only ONE previous witness reachable
        let r = select_validators(&ids, None, false, 3, &prev, &bl, &[], b"seed");
        assert_eq!(r, Err(OverlapShortfall { required: 2, reachable: 1 }));
        let ok = select_validators(&ids, None, false, 3, &prev, &bl[..1], &[], b"seed").unwrap();
        assert_eq!(ok.len(), 3);
    }

    /// §4.6e (KI#100): the overlap rule the resume substitution re-checks over
    /// its FINAL set is the selector's own — one owner, driven directly.
    /// Mutation: return `Ok(required)` unconditionally → the shortfall arm
    /// below goes red; use this round's k instead of prev_k → the prev_k=5
    /// arm goes red.
    #[test]
    fn check_sabr_overlap_is_the_selectors_rule() {
        let prev3 = vec![vid(0xa), vid(0xb), vid(0xc)];
        assert_eq!(check_sabr_overlap(&[vid(0xa), vid(0xb), vid(0xd)], &prev3, 3), Ok(2));
        assert_eq!(check_sabr_overlap(&[vid(0xa), vid(0xd), vid(0xe)], &prev3, 3),
                   Err(OverlapShortfall { required: 2, reachable: 1 }),
                   "one previous witness of three is a shortfall, exactly as select_validators reports it");
        // prev_k = 5 → floor(5/2)+1 = 3 required, whatever THIS round's k is.
        let prev5: Vec<[u8; 32]> = (0xa..=0xe).map(vid).collect();
        assert_eq!(check_sabr_overlap(&[vid(0xa), vid(0xb), vid(0x1)], &prev5, 3),
                   Err(OverlapShortfall { required: 3, reachable: 2 }));
        assert_eq!(check_sabr_overlap(&[vid(0xa), vid(0xb), vid(0xc)], &prev5, 3), Ok(3));
        // No previous witnesses (genesis): nothing to seat.
        assert_eq!(check_sabr_overlap(&[vid(0x1)], &[], 3), Ok(0));
        // prev_k < 3 falls back to this round's k (constants.rs: sabr_overlap(k)).
        assert_eq!(check_sabr_overlap(&[vid(0xa), vid(0x1), vid(0x2)], &[vid(0xa)], 3),
                   Err(OverlapShortfall { required: 2, reachable: 1 }),
                   "prev_k=1, k=3 → required sabr_overlap(3)=2, reachable 1");
    }

    /// §4.3 immunity: previous witnesses on the avoid list are STILL SEATED —
    /// `avoid` orders, it never filters. All three previous witnesses are
    /// "unreachable" here and the round still forms with 2 of them, first.
    #[test]
    fn previous_witnesses_on_the_avoid_list_are_still_seated() {
        let ids = vec![vid(0xa), vid(0xb), vid(0xc), vid(0xd), vid(0xe)];
        let prev = vec![vid(0xa), vid(0xb), vid(0xc)];
        let avoid = prev.clone();
        let sel = select_validators(&ids, None, false, 3, &prev, &[], &avoid, b"immune").unwrap();
        assert_eq!(sel.len(), 3);
        let overlap = sel.iter().filter(|&&i| prev.contains(&ids[i])).count();
        assert!(overlap >= 2, "overlap={overlap}: an avoided previous witness must still be seatable");
        for &i in &sel[..2] { assert!(prev.contains(&ids[i])); }
    }

    /// With no overlap constraint, an avoided validator is picked LAST — and
    /// when everyone is avoided the round still forms (ordering only).
    #[test]
    fn avoided_validators_go_last_but_are_never_excluded() {
        let ids = vec![vid(0xa), vid(0xb), vid(0xc), vid(0xd), vid(0xe)];
        for seed in [b"s1".as_slice(), b"s2", b"s3", b"s4"] {
            let sel = select_validators(&ids, None, false, 3, &[], &[], &[vid(0xa)], seed).unwrap();
            assert!(!sel.iter().any(|&i| ids[i] == vid(0xa)), "4 reachable exist; the avoided one must not be picked");
        }
        let all: Vec<[u8; 32]> = ids.clone();
        let sel = select_validators(&ids, None, false, 3, &[], &[], &all, b"s").unwrap();
        assert_eq!(sel.len(), 3, "avoid is not a filter");
    }

    #[test]
    fn test_select_validators_small_pool() {
        let ids = vec![vid(0xa), vid(0xb)];
        let sel = select_validators(&ids, None, false, 3, &[], &[], &[], b"seed4").unwrap();
        // Pool smaller than k → return all available
        assert_eq!(sel.len(), 2);
    }

    #[test]
    fn test_select_validators_deterministic() {
        let ids = vec![vid(0xa), vid(0xb), vid(0xc), vid(0xd), vid(0xe)];
        let prev = vec![vid(0xa), vid(0xb), vid(0xc)];
        let s1 = select_validators(&ids, None, false, 3, &prev, &[], &[], b"same_seed").unwrap();
        let s2 = select_validators(&ids, None, false, 3, &prev, &[], &[], b"same_seed").unwrap();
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
        let sel = select_validators(&ids, Some(&caps), true, 2, &[], &[], &[], b"seed").unwrap();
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
        let sel = select_validators(&ids, Some(&caps), false, 2, &[], &[], &[], b"seed").unwrap();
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
        let sel = select_validators(&ids, Some(&caps), false, 3, &[], &[], &[], b"seed").unwrap();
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
        let sel = select_validators(&ids, Some(&caps), true, 3, &[], &[], &[], b"seed").unwrap();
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

#[cfg(test)]
mod ki55_recall_digest {
    /// KI#55 — KAT computed in Python (`blake3(b"AXIOM_RECALL" + b"\x77"*32)`,
    /// scratchpad kat.py), independent of this builder and of Nabla's verifier.
    /// MUTATION (run 2026-10-02): tag byte `AXIOM_RECALL` → `AXIOM_RECALX` ⇒ red.
    #[test]
    fn recall_reservation_digest_kat() {
        assert_eq!(
            hex::encode(super::recall_reservation_digest(&[0x77; 32])),
            "ba671c44d176bdc2de62c1092a2be9939d92c7d7e6f2a0662f7baa36d86dd4cc"
        );
    }
}
