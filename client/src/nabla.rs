//! Nabla registration and query functions (Layer 2 API).
//!
//! Layer 1 (`send`, `redeem`) calls these automatically.
//! Developers can also call them directly for debugging,
//! custom flows, or manual recovery.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axiom_sdk_core::errors::{ErrorCode, SdkError, SdkResult};
use axiom_sdk_core::traits::{NablaTransport, Platform, Storage};
use axiom_sdk_core::Wallet;

// ── Last-observed Nabla tick ────────────────────────────────────────
//
// The host UI shows a "Last Nabla tick" indicator — a passive
// freshness signal proving the wallet is in contact with the Nabla
// mesh. Clients don't poll Nabla continuously (YPX-002: short bursts
// only), so the value is whatever the wallet last saw piggybacked on
// a real protocol op.
//
// The genuine *current* tick the SDK can observe is `committed_at_tick`
// — the TARDIS tick a Nabla node reports when it commits an SMT write,
// carried in the FactConfirmResponse `tick` field. It's captured on
// every successful register (genesis claim, every send, every heal).
// The verify/query flow only carries a *historical* `registration_tick`
// (when some past txid was registered) — that is deliberately NOT
// captured here; surfacing it as "last tick" would misrepresent the
// network's current height.
//
// Process-global: the wallet lock serialises broadcast ops, so a
// plain atomic pair needs no per-wallet plumbing.

static LAST_NABLA_TICK: AtomicU64 = AtomicU64::new(0);
static LAST_NABLA_SEEN_AT: AtomicU64 = AtomicU64::new(0);

/// Record a Nabla tick observed in a response. `tick == 0` (the
/// "absent" sentinel) is ignored. Updates both the tick and the
/// unix-seconds observation time.
pub fn note_nabla_tick(tick: u64) {
    if tick == 0 {
        return;
    }
    LAST_NABLA_TICK.store(tick, Ordering::Release);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    LAST_NABLA_SEEN_AT.store(now, Ordering::Release);
}

/// The most recent Nabla TARDIS tick the wallet observed, or 0 if it
/// has not yet completed a Nabla register this process.
pub fn last_nabla_tick() -> u64 {
    LAST_NABLA_TICK.load(Ordering::Acquire)
}

/// Unix-seconds time the wallet last observed a Nabla tick, or 0.
/// The UI renders this as a relative "seen N ago".
pub fn last_nabla_seen_at() -> u64 {
    LAST_NABLA_SEEN_AT.load(Ordering::Acquire)
}

// The previous `cbor_value_as_bytes` helper has been deleted: the
// type-unification refactor (2026-05-14) means `RegisterChequeClaim`
// response wires the typed `ChequeClaimProof` directly (serde-derive
// over ciborium), so byte fields encode as CBOR Bytes natively when
// produced via the typed encoder.  Both call sites now read the
// `proof` sub-Value and deserialize into `ChequeClaimProof` without
// manual field extraction.

/// Convention-based offset between a Nabla node's TCP CBOR listener
/// (e.g. 7300) and its HTTP listener (e.g. 6226). The dev / test env
/// pins this layout: HTTP = TCP - 1074. Production deployments that
/// use a different offset will need a config-driven override.
const TCP_TO_HTTP_PORT_OFFSET: i32 = 1074;

/// Derive a Nabla HTTP address (`host:http_port`) from the matching
/// TCP CBOR address (`host:tcp_port`). Returns the original address
/// unchanged if it doesn't have a parseable `host:port` shape — the
/// HTTP call will then fail at connect time, same as before this
/// helper existed, never silently corrupt anything.
pub(crate) fn derive_http_addr(tcp_addr: &str) -> String {
    let (host, port_str) = match tcp_addr.rsplit_once(':') {
        Some(parts) => parts,
        None => return tcp_addr.to_string(),
    };
    let tcp_port: i32 = match port_str.parse() {
        Ok(p) => p,
        Err(_) => return tcp_addr.to_string(),
    };
    let http_port = tcp_port - TCP_TO_HTTP_PORT_OFFSET;
    if http_port <= 0 || http_port > 65535 {
        return tcp_addr.to_string();
    }
    format!("{}:{}", host, http_port)
}

/// Why a Pending registration didn't complete. Lets the caller
/// decide whether retrying locally is sane (NetworkTimeout) or
/// whether the mesh genuinely can't grant the claim right now
/// (PoolCapMesh / PoolExhausted) so the wallet UI can surface the
/// correct prompt instead of a generic "try later".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingReason {
    /// Couldn't reach a Nabla, or the Nabla didn't ACK in time. The
    /// caller's retry loop should attempt this again.
    NetworkTimeout,
    /// Every Nabla we tried hit the per-Nabla cap. (After the
    /// per-Nabla rotation logic, we exhausted all of them.) Effectively
    /// equivalent to mesh-cap from the caller's perspective.
    AllPerNablaCapsHit { reset_tick: u64 },
    /// Mesh-wide cycle cap reached; no Nabla in the mesh can grant a
    /// claim until the cycle resets at `reset_tick`.
    MeshCapReached { reset_tick: u64 },
    /// Pool is permanently drained — no more claims will ever succeed
    /// for this class until some external refill (Airdrop / DevTreasury
    /// have no refill mechanism today).
    PoolExhausted,
}

/// Parse `reset_tick=NNN` out of a Nabla RegisterRejected `reason`
/// string formatted as `<E_CODE>|reset_tick=<N>|<human>` (see
/// `nabla/src/bin/nabla_node.rs` WireMessage::Register err branch).
/// Returns None if the reason doesn't carry a `reset_tick=` segment
/// (e.g. plain E_POOL_EXHAUSTED — no time to come back).
fn parse_reset_tick_from_reason(reason: &str) -> Option<u64> {
    reason.split('|')
        .find_map(|seg| seg.strip_prefix("reset_tick="))
        .and_then(|s| s.parse::<u64>().ok())
}

/// Registration status returned alongside send/redeem results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrationStatus {
    /// State change registered on Nabla, FACT confirmation obtained.
    Confirmed,
    /// Registration attempted but failed. The variant payload tells
    /// the caller WHY so the user-facing error / retry policy can be
    /// specific instead of generic ("try later").
    Pending(PendingReason),
    /// Registration not attempted (no Nabla addresses configured).
    Skipped,
    /// HARD refusal — Nabla's SMT cannot accept this register and never will.
    /// Distinct from `Pending` (transient/retryable). The register path does
    /// NOT currently emit this: a state-conflict (`StateMismatch` /
    /// `DoubleSpendDetected`) marks `needs_resync` + returns `Pending` for
    /// EVERY caller (byte-identical across send / redeem / HAL / heal /
    /// settlement), and the §12.3 Ark fork-loser is detected at the Ark settle
    /// layer via `needs_resync()` — NOT here in the shared register path. The
    /// variant + its match arms are retained for exhaustiveness (and a future
    /// caller that wants a hard-refusal signal). The String carries the reject
    /// detail if it is ever produced.
    Refused(String),
}

/// Classify a Nabla rejection `detail` string as a STATE DIVERGENCE — i.e.
/// the node refused the register because its SMT head is BEHIND the wallet
/// (`reg.old_state != smt.current`), not because of a pool cap or network
/// fault. The wallet holds a k-witnessed transition Nabla never committed
/// (e.g. a HAL re-anchor whose register round was killed mid-flight).
///
/// This is the load-bearing contract for the heal-burn SAFETY gate: a true
/// here marks `needs_resync`, which BLOCKS the Step-2 scar burn (burning
/// destroys funds and can NEVER re-align a divergence — the §1 treadmill
/// bug). Recovery is re-register / re-anchor, not burn. Nabla's
/// `StateMismatch` reject surfaces as `"state mismatch: registration does
/// not match receipt"`; match either phrasing defensively.
fn detail_is_state_divergence(d: &str) -> bool {
    d.contains("does not match receipt")
        || d.contains("state mismatch")
        || d.contains("StateMismatch")
}

/// Register a state change with Nabla after a successful send or redeem.
///
/// `txid` is the PROTOCOL txid (`Receipt.txid` = `compute_txid(tx)`, the value
/// the k validators fold into `receipt_commitment` and sign) — normative
/// 2026-07-07, ONE txid domain (see AXIOM_GUIDE_Nabla.md register flow). The
/// pre-unification derived `BLAKE3("AXIOM_TXHASH"||old||new)` state-hash is
/// DELETED here: validators never signed it, so no live seq proof could
/// verify and every YPX-022 terminal landed on a key nothing ever read.
///
/// Steps:
/// 1. Build k3_receipt from witness_sigs
/// 2. Send Register message (tx_hash = the protocol txid) to Nabla via TCP
/// 3. Get FACT confirmation signature via TCP FactConfirmRequest
/// 4. Update wallet's FACT chain nabla_confirmation on last link
///
/// Returns `Confirmed` on success, `Pending` on failure (non-fatal).
pub fn register_with_nabla<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    nabla_addresses: &[String],
    txid: &[u8],
    old_state: &[u8],
    new_state: &[u8],
    witness_sigs: &[ciborium::Value],
    tx_amount: u64,
    // The canonical Receipt the k signatures signed. Not optional since
    // ForkSettlement wave 2a: the "skeleton" receipt a `None` used to ship can
    // never pass Nabla's door step 5b′, so it is unrepresentable here.
    canonical_receipt: &axiom_core_logic::types::Receipt,
    // ForkSettlement wave 2a — the leg this register announces
    // (`LegPreimage::send_of(&tx)` for every send-shaped tx, `Redeem` for a
    // CL5 redeem). Nabla recomputes the k-signed commitment/txid from it.
    preimage: &axiom_core_logic::nabla_wire::LegPreimage,
    // YPX-001 §1.5.1a: Some(target) on the burn send's register.
    burn_target_tx_id: Option<[u8; 32]>,
) -> RegistrationStatus {
    register_with_nabla_inner(wallet, nabla, nabla_addresses, txid, old_state, new_state, witness_sigs, tx_amount, canonical_receipt, preimage, false, false, false, None, burn_target_tx_id, None)
}

/// Register with Nabla for a SUPPLEMENTAL (delayed) registration — the
/// pending-registration sweep's variant (YPX-018 supplemental / KI#22 family).
///
/// Differs from `register_with_nabla` in ONE way: the fetched
/// `NablaConfirmation` is attached to the FACT link matching `txid` via the
/// binding-verified by-txid splice, NEVER to the chain tip. The tip belongs
/// to a LATER transaction whenever a sweep drains an old entry; the previous
/// tip-write-then-relocate dance either lost the conf (tip splice refused a
/// non-binding conf — the whole set_fact_chain was rejected, and the conf
/// only ever existed in that refused write) or clobbered a newer conf on
/// restore. Root cause of `project_supplemental_conf_sig_failure`.
///
/// Returns `Confirmed` ONLY when the conf is attached to the target link.
/// A Nabla-side success whose conf could not be fetched or attached returns
/// `Pending` so the caller KEEPS the pending entry — the next sweep hits
/// Nabla's idempotent lost-ACK arm, which re-signs a fresh confirmation.
#[allow(clippy::too_many_arguments)]
/// KI#184 — soak chaos gate: force a register failure only on a transition's
/// FIRST attempt. `is_retry` is a supplemental re-register or a transition that
/// already has a pending entry; those must be allowed through so the
/// supplemental sweep can drain (the path `--reregister-rate` exists to test).
/// Pure so it is testable without the `chaos` feature.
#[cfg_attr(not(feature = "chaos"), allow(dead_code))]
fn chaos_should_force_fail(is_retry: bool, roll_hits: bool) -> bool {
    roll_hits && (!is_retry || chaos_fail_retries_too())
}

/// ⚠ TEST-ONLY, OFF BY DEFAULT, AND IT RE-CREATES A BUG ON PURPOSE.
///
/// `AXIOM_CHAOS_NABLA_REGISTER_FAIL_RETRIES=1` makes the register chaos hook
/// fail the sweep's RETRIES as well as the first attempt, so a link can be held
/// unresolved across later operations.
///
/// KI#184 exempted retries for a good reason: failing every one left a wallet
/// permanently unregisterable and wedged wallets whose scar was unaffordable to
/// burn (soak_r15, wallet 004). That protection stays ON for everything that
/// does not opt in.
///
/// WHY AN OPT-OUT EXISTS AT ALL (the owner's ruling 2026-09-17). The gate needs a
/// sender holding TWO unresolved links at once, to keep the TRANSITIVE clause
/// of YPX-001 §1.5.1a under test (the receiver inherits the sender's OLDER
/// unresolved link, not only the cheque's own origin). With retries exempt,
/// the sweep resolves link #1 while send #2 is in flight and the wallet never
/// holds two — measured 2026-09-17.
/// ~~"the cheque being redeemed is EXCLUDED from what it inherits, so the
/// sender needs a second, older unresolved link for anything to be
/// inherited"~~ — STALE since ForkSettlement (2026-09-28): Core's
/// `fact::cl5_inherited_scar_txids` → `compute_inherited_scar_txids` now
/// INCLUDES the cheque's own txid unless its origin is SETTLED
/// (`origin_settled_cl5`), so ONE force-failed send already gives the receiver
/// an inherited scar; the second link exists only for the transitive case.
///
/// Scope is deliberately narrow: only `tests/ypx001_inherited_scar_gate.py`
/// sets it, only for the window in which it needs the two links, and it is
/// compiled under the `chaos` feature that never ships in a release build.
#[cfg_attr(not(feature = "chaos"), allow(dead_code))]
fn chaos_fail_retries_too() -> bool {
    #[cfg(feature = "chaos")]
    {
        return std::env::var("AXIOM_CHAOS_NABLA_REGISTER_FAIL_RETRIES")
            .map(|v| v == "1")
            .unwrap_or(false);
    }
    #[cfg(not(feature = "chaos"))]
    false
}

pub fn register_with_nabla_supplemental<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    nabla_addresses: &[String],
    txid: &[u8],
    old_state: &[u8],
    new_state: &[u8],
    witness_sigs: &[ciborium::Value],
    is_genesis_claim: bool,
    // KI#185 — the canonical Receipt this transition's k=3 signatures signed,
    // carried on the queued entry. WITHOUT it the call shipped the legacy
    // skeleton K3Receipt (zeroed state_hash / commitment_hash / wallet_seq /
    // epoch) and Nabla refused every retry: "invalid k=3 receipt: signature
    // verification failed" (measured on every sweep of soak_r15 and soak_r16).
    canonical_receipt: &axiom_core_logic::types::Receipt,
    // KI#185 follow-on — the amount the FIRST attempt declared, carried on the
    // same queued entry. This used to be a hardcoded 0 with the comment "the
    // sweep carries no fee_breakdown"; once `canonical_receipt` started being
    // shipped, it carried the receipt's REAL fee slots, and Nabla's
    // `validate_fee_breakdown(amount, breakdown)` refused a 500-atom fee against
    // a zero amount — surfacing as the generic "invalid k=3 receipt: signature
    // verification failed" (KI#122). The two must come from the same register.
    tx_amount: u64,
    // ForkSettlement wave 2a — the leg stored with the queued entry
    // (`PendingRegistration::preimage`).
    preimage: &axiom_core_logic::nabla_wire::LegPreimage,
    // KI#232 — the anchor stored with the queued entry (`PendingRegistration::declared`).
    declared: axiom_sdk_core::wallet::DeclaredAnchor,
) -> RegistrationStatus {
    register_with_nabla_inner(
        wallet, nabla, nabla_addresses, txid, old_state, new_state, witness_sigs,
        tx_amount, canonical_receipt, preimage,
        is_genesis_claim, false, false, Some(txid),
        None, // v1: supplemental re-registers don't re-carry burn targets (noted in §1.5.1a)
        Some(declared),
    )
}

/// Register a heal / HAL re-anchor / recall-commit transition with Nabla.
/// (Was `register_with_nabla_bridged`, which also carried the KI#5
/// `PartialBridgeReceipt`; the bridge was RETIRED and DELETED 2026-10-02 —
/// a held head behind `old_state` is taken by Nabla's KI#68 adopt.)
///
/// `is_hal_reanchor` (YPX-020): set on a dead-overlap re-anchor so Nabla stamps
/// the wallet's `hibernation_until` and refuses its subsequent self-redeem until
/// the convergence window elapses. The heal/re-anchor path is the only caller.
pub fn register_with_nabla_heal<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    nabla_addresses: &[String],
    txid: &[u8],
    old_state: &[u8],
    new_state: &[u8],
    witness_sigs: &[ciborium::Value],
    tx_amount: u64,
    canonical_receipt: &axiom_core_logic::types::Receipt,
    preimage: &axiom_core_logic::nabla_wire::LegPreimage,
    is_hal_reanchor: bool,
    is_recall: bool,
) -> RegistrationStatus {
    register_with_nabla_inner(
        wallet, nabla, nabla_addresses, txid, old_state, new_state, witness_sigs,
        tx_amount, canonical_receipt, preimage, false, is_hal_reanchor, is_recall, None, None, None,
    )
}

/// Register with Nabla — genesis variant that triggers airdrop pool deduction.
pub fn register_with_nabla_genesis<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    nabla_addresses: &[String],
    txid: &[u8],
    old_state: &[u8],
    new_state: &[u8],
    witness_sigs: &[ciborium::Value],
    tx_amount: u64,
    canonical_receipt: &axiom_core_logic::types::Receipt,
    preimage: &axiom_core_logic::nabla_wire::LegPreimage,
) -> RegistrationStatus {
    register_with_nabla_inner(wallet, nabla, nabla_addresses, txid, old_state, new_state, witness_sigs, tx_amount, canonical_receipt, preimage, true, false, false, None, None, None)
}

/// What the inherited-scar sweep did and what it found (ForkSettlement §4 R3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepOutcome {
    /// Settled resolutions spliced into the chain (and persisted).
    pub applied: usize,
    /// The send pre-flight verdict: `Settling` = ≥ 1 origin registered but not
    /// yet settled by the nodes asked (R21: settled needs ≥ 2 answers, all agree).
    pub decision: axiom_sdk_core::inherited_sweep::SweepDecision,
}

/// YPX-001 §1.5.1a/§1.5.1b — resolve INHERITED scars (pull-based, send
/// pre-flight): for every (link, origin) Core still counts open
/// (`FactLink::inherited_unresolved_txids`), ask 3 Nabla nodes for the origin's
/// attestation, classify EVERY answer and select (R21 §9k: SETTLED only when
/// ≥ 2 answered and ALL agree, else the one settling soonest —
/// `axiom_sdk_core::inherited_sweep::select`), splice
/// the settled ones (Core pre-verified: `fact::txid_attestation_signature_valid`
/// + `origin_settled_link`), and report whether any origin is still SETTLING.
/// ~~Returns the number applied; "resolves when the origin is re-registered or
/// BURNED"~~ — superseded 2026-09-28 (KI#221, ForkSettlement §3.1 / wave 5).
/// The decision is the CALLER's to act on (`send_imperative` refuses a fresh
/// send with `ScarSettling`); the sweep itself never refuses anything.
pub fn resolve_inherited_scars<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    nabla_addresses: &[String],
) -> SweepOutcome {
    let _ = nabla_addresses; // the picker is the source of truth
    resolve_inherited_scars_via(
        wallet, nabla, &crate::runtime::runtime().nabla_picker,
        axiom_sdk_core::inherited_sweep::attestation_preverify,
        false, // not a burn: this entry reports the verdict of an ordinary send
    )
}

/// [`resolve_inherited_scars`] over an explicit picker and pre-verifier — the
/// unit-test seam (plan A8: an SDK test cannot mint an NBC-anchored
/// attestation). Production passes Core's verifier; nothing else.
pub(crate) fn resolve_inherited_scars_via<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    picker: &crate::nabla_picker::NablaPicker,
    verified: fn(&axiom_core_logic::types::NablaTxidAttestation) -> bool,
    // §9m — the send is a BURN (receiver `BURN_ADDRESS`): the exit never waits.
    is_burn: bool,
) -> SweepOutcome {
    use axiom_sdk_core::inherited_sweep as sweep;
    let proceed = SweepOutcome { applied: 0, decision: sweep::SweepDecision::Proceed };
    let wanted = match wallet.fact_chain() {
        Some(b) => match sweep::wanted_origins_from_cbor(b) {
            Ok(w) => w,
            Err(e) => {
                // A chain that does not decode cannot be swept; the send's own
                // CL1 decode surfaces it loudly — do not mask it here.
                eprintln!("[inherited-scars] {} — sweep skipped", e.message);
                return proceed;
            }
        },
        None => return proceed,
    };
    if wanted.is_empty() {
        return proceed;
    }

    // §9m — the wallet's OWN signal that separates a known HELD origin from an
    // honest WAIT (an unvouched origin the wallet does not know is held WAITS).
    // Since §9p (2026-09-30) a node's SIGNED `origin_status = Held` is the
    // second — `classify_verified` → `OriginAnswer::Held`, never waited on —
    // which covers the TRANSITIVE origins this list never names.
    let held: Option<Vec<[u8; 32]>> = wallet.provenance_held().map(|h| h.to_vec());
    let mut applied = 0usize;
    let mut per_origin: Vec<sweep::OriginAnswer> = Vec::with_capacity(wanted.len());
    for source in sweep::distinct_sources(&wanted) {
        // ONE fan-out per origin; every answer decoded once (§13, no fallback).
        let (addrs, answers): (Vec<String>, Vec<axiom_core_logic::types::NablaTxidAttestation>) =
            crate::redeem::query_nabla_txid_all_addressed_via(picker, nabla, &hex::encode(source))
                .into_iter()
                .filter_map(|(addr, r)| crate::redeem::attestation_of(&r).map(|a| (addr, a)))
                .unzip();
        let mut avoided: Vec<usize> = Vec::new(); // one mark per node per origin
        for w in wanted.iter().filter(|w| w.source_txid == source) {
            let sel = sweep::select_with_avoid(answers.iter().map(|a| {
                if verified(a) { sweep::classify_verified(a, &source, w.is_dev_class) }
                else { sweep::OriginAnswer::Unvouched }
            }));
            // F-4 (a) — a lone Held contradicted by a vouch: re-ask OTHER nodes
            // next round (the picker deprioritises it; convenience, RULE 5).
            for &i in sel.avoid.iter().filter(|i| !avoided.contains(i)).collect::<Vec<_>>() {
                avoided.push(i);
                eprintln!(
                    "[inherited-scars] source {} — node {} alone signed HELD against a vouch (F-4): \
                     set aside, avoided next round",
                    hex::encode(&source[..8]), addrs[i],
                );
                picker.mark_disagreeing(&addrs[i]);
            }
            let best = sweep::wait_unless_held(sel.answer, w, held.as_deref(),
                sweep::latest_verified_nabla_tick(&answers, verified));
            let answer = match best {
                sweep::OriginAnswer::Settled(att) => {
                    let spliced = wallet.fact_chain()
                        .ok_or_else(|| "chain vanished".to_string())
                        .and_then(|b| sweep::splice_inherited_resolution(b, &w.link_txid, &source, &att)
                            .map_err(|e| e.message))
                        .and_then(|out| wallet.set_fact_chain(Some(out)).map_err(|e| e.message));
                    match spliced {
                        Ok(()) => {
                            applied += 1;
                            eprintln!(
                                "[inherited-scars] source {} origin SETTLED on link {}",
                                hex::encode(&source[..8]), hex::encode(&w.link_txid[..8]),
                            );
                            sweep::OriginAnswer::Settled(att)
                        }
                        Err(m) => {
                            // Left scarred: the consent gate is the protocol's answer.
                            eprintln!("[inherited-scars] splice refused ({m}) — link {} left scarred",
                                hex::encode(&w.link_txid[..8]));
                            sweep::OriginAnswer::Unvouched
                        }
                    }
                }
                other => other,
            };
            if matches!(answer, sweep::OriginAnswer::Held) {
                eprintln!(
                    "[inherited-scars] source {} signed HELD (§9p; corroborated or uncontradicted, F-4) \
                     past the first settle window — a real scar: no wait (consent gate; `diagnose()` offers the burn)",
                    hex::encode(&source[..8]),
                );
            }
            if let sweep::OriginAnswer::Settling { remaining_secs, .. } = &answer {
                eprintln!(
                    "[inherited-scars] source {} not yet settled (settling or not yet vouched), retry in ~{} s \
                     (best of {} node answer(s))",
                    hex::encode(&source[..8]), remaining_secs, answers.len(),
                );
            }
            per_origin.push(answer);
        }
    }
    if applied > 0 {
        let _ = wallet.save();
    }
    SweepOutcome { applied, decision: sweep::decide(&per_origin, is_burn) }
}

/// KI#59 — submit a k-witnessed FACT link to a Nabla node for an OUT-OF-ORDER
/// scar-resolution confirmation. Mirrors `register_recall`: WireMessage over TCP,
/// parse `OooConfirmResponse`, typed-decode the attestation. The wallet submits
/// the whole link; Nabla verifies its k-witness quorum and signs (txid, new_state);
/// the wallet then VERIFIES what Nabla signed (KI#54 signer/verifier split).
pub fn register_ooo_confirm<N: NablaTransport>(
    nabla: &N,
    link: &axiom_core_logic::types::FactLink,
) -> Result<axiom_core_logic::types::OutOfOrderConfirmation, axiom_sdk_core::errors::SdkError> {
    let results = crate::nabla_picker::fan_out_nabla(
        &crate::runtime::runtime().nabla_picker,
        nabla,
        3,
        |nabla, tcp_addr| {
            let req = axiom_core_logic::nabla_wire::WireMessage::OooConfirmRequest(
                axiom_core_logic::wire_client::OooConfirmRequest { link: link.clone() },
            );
            let resp_body = nabla_wire_request(nabla, tcp_addr, &req, "OooConfirmResponse")?;
            let resp_map = resp_body.as_map().ok_or_else(|| axiom_sdk_core::errors::SdkError::fatal(
                axiom_sdk_core::errors::ErrorCode::InternalError,
                "Ooo confirm response is not a CBOR map".to_string(),
            ))?;
            let lookup = |key: &str| -> Option<&ciborium::Value> {
                resp_map.iter().find(|(k, _)| k.as_text() == Some(key)).map(|(_, v)| v)
            };
            let status = lookup("status").and_then(|v| v.as_text()).unwrap_or("");
            if status != "OK" {
                // UNDERWITNESSED / ERROR — fatal for this attempt; carry the sentence.
                let server_msg = lookup("error").and_then(|v| v.as_text()).unwrap_or("");
                return Err(axiom_sdk_core::errors::SdkError::fatal(
                    axiom_sdk_core::errors::ErrorCode::InternalError,
                    format!("ooo confirm refused ({status}): {server_msg}"),
                ));
            }
            let att_val = lookup("attestation").ok_or_else(|| axiom_sdk_core::errors::SdkError::fatal(
                axiom_sdk_core::errors::ErrorCode::InternalError,
                "Ooo confirm OK but attestation field missing".to_string(),
            ))?;
            let mut buf = Vec::new();
            ciborium::into_writer(att_val, &mut buf).map_err(|e| axiom_sdk_core::errors::SdkError::fatal(
                axiom_sdk_core::errors::ErrorCode::InternalError,
                format!("ooo attestation re-encode: {e}"),
            ))?;
            ciborium::from_reader::<axiom_core_logic::types::OutOfOrderConfirmation, _>(buf.as_slice())
                .map_err(|e| axiom_sdk_core::errors::SdkError::fatal(
                    axiom_sdk_core::errors::ErrorCode::InternalError,
                    format!("ooo attestation deserialize: {e}"),
                ))
        },
    );
    let mut first_err = None;
    for r in results {
        match r { Ok(a) => return Ok(a), Err(e) => { first_err.get_or_insert(e); } }
    }
    Err(first_err.unwrap_or_else(|| axiom_sdk_core::errors::SdkError::retryable(
        axiom_sdk_core::errors::ErrorCode::NetworkTimeout,
        "register_ooo_confirm: no Nabla node responded".to_string(),
    )))
}

/// KI#59 — clear the wallet's OWN scars OUT OF ORDER. ⚠ Wallet-INITIATED: the
/// client (UI / harness) calls this; the SDK NEVER auto-triggers it (RULE 5,
/// [[feedback_sdk_convenience_protocol_security]]). For each own-scarred link
/// (scarred, no confirmation/burn/recall/ooo attachment, and NOT held by inherited
/// taint — that needs the inherited path), submit the link to Nabla, pre-verify
/// EXACTLY what Core's `link_is_resolved` checks (splice discipline — never persist
/// an attachment Core would reject), and splice. Returns the number resolved.
pub fn resolve_own_scars_out_of_order<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
) -> usize {
    let fc_bytes = match wallet.fact_chain() { Some(b) => b.to_vec(), None => return 0 };
    let chain: axiom_core_logic::types::FactChain =
        match ciborium::from_reader(fc_bytes.as_slice()) { Ok(c) => c, Err(_) => return 0 };
    let wanted: Vec<axiom_core_logic::types::FactLink> = chain.links.iter().filter(|l| {
        axiom_core_logic::fact::link_is_scarred(l)
            && l.nabla_confirmation.is_none()
            && l.burn_proof.is_none()
            && l.recall_proof.is_none()
            && l.out_of_order_confirmation.is_none()
            && l.inherited_unresolved() == 0
    }).cloned().collect();
    if wanted.is_empty() { return 0; }
    let mut applied = 0usize;
    for link in wanted {
        let att = match register_ooo_confirm(nabla, &link) { Ok(a) => a, Err(_) => continue };
        // Pre-verify EXACTLY what Core checks: the state binding (txid+new_state)
        // and the Nabla Ed25519 + NBC anchor. Never splice what Core would reject.
        if att.txid != link.tx_id || att.new_state_id != link.new_state_id { continue; }
        if axiom_core_logic::validation::verify_ooo_confirmation(&att).is_err() { continue; }
        if apply_ooo_confirmation_to_link(wallet, &link.tx_id, &att) {
            applied += 1;
            eprintln!("[ooo-scars] resolved own scar on link {}", hex::encode(&link.tx_id[..8]));
        }
    }
    if applied > 0 { let _ = wallet.save(); }
    applied
}

/// Splice a pre-verified `OutOfOrderConfirmation` onto the matching link's
/// `out_of_order_confirmation` field. Chain-bytes edit + `set_fact_chain` (whose
/// gate is Core's STRUCTURAL continuity check only — the signature authority is
/// `verify_fact_link_internal` at CL1/CL2/CL3). Same shape as
/// `axiom_sdk_core::inherited_sweep::splice_inherited_resolution` (the former
/// `apply_inherited_resolution_to_link`, moved to sdk-core in ForkSettlement wave 5).
fn apply_ooo_confirmation_to_link<S: Storage, P: Platform>(
    wallet: &mut Wallet<S, P>,
    link_txid: &[u8; 32],
    att: &axiom_core_logic::types::OutOfOrderConfirmation,
) -> bool {
    use ciborium::Value;
    let fc_bytes = match wallet.fact_chain() { Some(b) => b.to_vec(), None => return false };
    let Ok(Value::Map(mut pairs)) = ciborium::from_reader::<Value, _>(fc_bytes.as_slice()) else {
        return false;
    };
    let mut att_val_buf = Vec::new();
    if ciborium::into_writer(att, &mut att_val_buf).is_err() { return false; }
    let Ok(att_val) = ciborium::from_reader::<Value, _>(att_val_buf.as_slice()) else { return false };
    let mut updated = false;
    for (k, v) in pairs.iter_mut() {
        if k.as_text() != Some("links") { continue; }
        let Value::Array(ref mut links) = v else { continue };
        for link in links.iter_mut() {
            let Value::Map(ref mut lp) = link else { continue };
            let tid = lp.iter().find(|(lk, _)| lk.as_text() == Some("tx_id"))
                .map(|(_, lv)| conf_value_to_bytes(lv));
            if tid.as_deref() != Some(link_txid.as_slice()) { continue; }
            match lp.iter_mut().find(|(lk, _)| lk.as_text() == Some("out_of_order_confirmation")) {
                Some((_, slot)) => { *slot = att_val.clone(); }
                None => lp.push((
                    Value::Text("out_of_order_confirmation".into()), att_val.clone(),
                )),
            }
            updated = true;
            break;
        }
    }
    if !updated { return false; }
    let mut out = Vec::new();
    if ciborium::into_writer(&Value::Map(pairs), &mut out).is_err() { return false; }
    match wallet.set_fact_chain(Some(out)) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("[ooo-scars] set_fact_chain refused splice: {} — left scarred", e);
            false
        }
    }
}

/// The wallet's sticky Nabla TCP address (YPX-002 §3.2), recorded by the
/// previous successful register. None if never registered / unparseable.
fn sticky_nabla_addr<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> Option<String> {
    // KI#242 (2026-10-02): CBOR of the Core `NablaHint` — the same bytes
    // `send.rs::build_witness_payload_cbor_v3` decodes for the payload. It WAS
    // JSON read through a `serde_json::Value` walk.
    let hint: axiom_core_logic::types::NablaHint = ciborium::from_reader(wallet.nabla_hint()?).ok()?;
    if hint.address.is_empty() { None } else { Some(hint.address) }
}

/// Decode a CBOR-encoded `NablaAddress` into the picker's `host:port`
/// string form. `NablaAddress` is a serde externally-tagged enum, so it
/// arrives as `{"V4": {"ip": [a,b,c,d], "port": p}}` (or `V6` with a
/// 16-byte `ip`). Best-effort — returns `None` on any shape mismatch;
/// the caller treats a failed decode as "nothing to learn," never an
/// error (the ingest is enrichment, not protocol).
fn nabla_address_to_host_port(v: &ciborium::Value) -> Option<String> {
    let (tag_v, body) = v.as_map()?.first()?;
    let tag = tag_v.as_text()?;
    let body_map = body.as_map()?;
    let field = |name: &str| {
        body_map
            .iter()
            .find(|(k, _)| k.as_text() == Some(name))
            .map(|(_, vv)| vv)
    };
    let port: u16 = field("port")?.as_integer()?.try_into().ok()?;
    let octets: Vec<u8> = field("ip")?
        .as_array()?
        .iter()
        .filter_map(|b| b.as_integer().and_then(|i| u8::try_from(i).ok()))
        .collect();
    match tag {
        "V4" if octets.len() == 4 => {
            Some(format!("{}.{}.{}.{}:{}", octets[0], octets[1], octets[2], octets[3], port))
        }
        "V6" if octets.len() == 16 => {
            let segs: Vec<String> = octets
                .chunks_exact(2)
                .map(|c| format!("{:x}", u16::from_be_bytes([c[0], c[1]])))
                .collect();
            Some(format!("[{}]:{}", segs.join(":"), port))
        }
        _ => None,
    }
}

/// KI#121 — extend a register walk's candidate queue after a `reader_redirect`.
///
/// `queue[..next_idx]` has been asked already; `queue[next_idx..]` is still to
/// come. Every address of `fresh` (a NEW `pick_n` taken AFTER the redirect's
/// `known_peers` were ingested) that is not already waiting in the untried
/// remainder is appended — addresses the picker did not know before the
/// redirect come FIRST, then the already-asked ones for a second pass, since a
/// reshuffle is transient and the node that redirected a moment ago may be the
/// writer now. Returns how many were appended. Pure so the rule is drivable by
/// a test (RULE 6 §3a); the caller enforces "once per walk".
fn extend_walk_after_redirect(queue: &mut Vec<String>, next_idx: usize, fresh: Vec<String>) -> usize {
    let next_idx = next_idx.min(queue.len());
    let (asked, waiting) = queue.split_at(next_idx);
    let asked: Vec<String> = asked.to_vec();
    let waiting: Vec<String> = waiting.to_vec();
    let mut appended: Vec<String> = Vec::new();
    let mut push = |a: &String| {
        if !waiting.contains(a) && !appended.contains(a) {
            appended.push(a.clone());
        }
    };
    // New-to-the-walk addresses first …
    for a in fresh.iter().filter(|a| !asked.contains(a)) {
        push(a);
    }
    // … then a second pass over the ones that were asked before the redirect.
    for a in fresh.iter().filter(|a| asked.contains(a)) {
        push(a);
    }
    let n = appended.len();
    queue.extend(appended);
    n
}

/// Ingest the `known_peers` field of a Nabla register response (RegisterAck
/// OR RegisterRejected) into the picker's known set. The Nabla node
/// populates `known_peers` from its gossip-learned `known_nodes` (up to 20)
/// precisely so a client discovers Nabla addresses it was never seeded with
/// — including a node that MOVED to a new address. The emitter has existed
/// since the RegistrationAck design ("hand back known_peers so the client
/// immediately retries against another node") but had NO reader in the SDK
/// until 2026-08-12; this closes that ghost (RULE 3). Nabla is where mesh
/// addresses are learned (for gossip); this hands that knowledge to the
/// client. Best-effort — every decode failure is skipped silently.
///
/// `response` is the outer CBOR value; `WireMessage` is an externally-tagged
/// enum, so the variant body (and thus `known_peers`) sits inside the first
/// entry's value.
fn ingest_known_peers(picker: &crate::nabla_picker::NablaPicker, response: &ciborium::Value) {
    let Some((_, body)) = response.as_map().and_then(|m| m.first()) else { return };
    let Some(body_map) = body.as_map() else { return };
    let Some((_, peers_v)) = body_map
        .iter()
        .find(|(k, _)| k.as_text() == Some("known_peers"))
    else {
        return;
    };
    let Some(peers) = peers_v.as_array() else { return };
    for p in peers {
        let Some(pm) = p.as_map() else { continue };
        let Some((_, addr_v)) = pm.iter().find(|(k, _)| k.as_text() == Some("address")) else {
            continue;
        };
        if let Some(host_port) = nabla_address_to_host_port(addr_v) {
            picker.add_hint(&host_port);
        }
    }
}

#[allow(clippy::too_many_arguments)]
/// KI#232 — the anchored state a register declares: the one stored with a
/// queued entry (a LATE retry — that transition's produced state) wins over the
/// wallet's current one (right only for an on-time register of the tip).
fn declared_for_register(
    stored: Option<axiom_sdk_core::wallet::DeclaredAnchor>,
    current: axiom_sdk_core::wallet::DeclaredAnchor,
) -> axiom_sdk_core::wallet::DeclaredAnchor {
    stored.unwrap_or(current)
}

/// ADVERSARY SIMULATION (test-only, feature `adversary-sim`, default OFF — see Cargo.toml):
/// env `AXIOM_ADVERSARY_REGISTER_DOOR=host:port` PINS every register and fact-confirm of this
/// process to that ONE Nabla node — no picker, no sticky node, no KI#121 re-pick. An
/// attacker's rewritten SDK chooses its door; the honest SDK never does (the picker is the
/// source of truth, gate_wallets RULE 0 note 3). Used ONLY by `double_spend_fork_test.py
/// --lost-flood / --honest-reorder` to place each redeem leg at a chosen door (two legs of one
/// cloned wallet otherwise share its sticky door and meet there — the in-process test A
/// shape, not the lost-flood shape record-AE exists for). A pinned door that refuses or
/// redirects leaves the registration Pending — the gate reads WHICH node holds each leg and
/// reports a wrong door as UNVERIFIED, never as a pass. `None` on every other build.
#[cfg(feature = "adversary-sim")]
fn adversary_pinned_door() -> Option<String> {
    let door = std::env::var("AXIOM_ADVERSARY_REGISTER_DOOR").ok()?;
    let door = door.trim().to_string();
    (!door.is_empty()).then_some(door)
}

fn register_with_nabla_inner<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    nabla_addresses: &[String],
    txid: &[u8],
    old_state: &[u8],
    new_state: &[u8],
    witness_sigs: &[ciborium::Value],
    tx_amount: u64,
    canonical_receipt: &axiom_core_logic::types::Receipt,
    preimage: &axiom_core_logic::nabla_wire::LegPreimage,
    is_genesis_claim: bool,
    is_hal_reanchor: bool,
    is_recall: bool,
    // Supplemental sweep (YPX-018): attach the fetched conf to the link
    // matching THIS txid (binding-verified splice) instead of the chain
    // tip. None = normal register (tip IS the registered link).
    supplemental_attach_txid: Option<&[u8]>,
    // YPX-001 §1.5.1a: Some(target) when the registered TX is a BURN —
    // Nabla records the target resolved-by-burn (downstream inherited-scar
    // resolution). None everywhere else.
    burn_target_tx_id: Option<[u8; 32]>,
    // KI#232: Some(the anchor stored with a queued entry) on a LATE retry — the
    // state THIS transition produced, not the wallet's current one. None = an
    // on-time register (the wallet IS at the produced state).
    declared: Option<axiom_sdk_core::wallet::DeclaredAnchor>,
) -> RegistrationStatus {
    // ── Soak chaos hook (off in production) ──
    //
    // `AXIOM_CHAOS_NABLA_REGISTER_FAIL_RATE=N` env var, when set to a
    // positive integer, makes 1-in-N register attempts return Pending
    // immediately WITHOUT contacting Nabla. Exercises:
    //   - PendingRegistration entry creation in send/redeem/heal
    //   - Auto-sweep drain on next outbound op
    //   - Nabla idempotent retry on subsequent successful contact
    //   - Receiver-side verify_cheque 2-of-N quorum under missing state
    //   - Heal-burn fallback when sweep can't recover
    //
    // Test-only — compiled ONLY under the `chaos` cargo feature (off in the
    // release build; see sdk/client Cargo.toml). The rate uses the same
    // 1-in-N convention as `--double-redeem-rate` / `--partial-rate` in
    // soak_test_v2.py.
    //
    // KI#184 (2026-09-16): the roll stays deterministic per `(old, new)` — WHICH
    // transition is hit must be stable — but it fires on the FIRST attempt only.
    // A supplemental retry, or a transition that already has a pending entry, is
    // let through, so the sweep this flag exists to exercise can actually drain.
    // Failing every retry made a transition permanently unregisterable, which
    // wedged wallets whose scar was unaffordable to burn (soak_r15, wallet 004).
    // KI#204 gate hook (test-only, `chaos` feature): fail EVERY register — first
    // attempt and retries alike — of the ONE transaction whose txid hex starts
    // with `AXIOM_CHAOS_NABLA_REGISTER_FAIL_TXID`, and nothing else. The rate hook
    // below cannot hold one link unregistered while a LATER link registers, and
    // that ordering is exactly the precondition of a Nabla register-door ADOPT
    // over an ancestor (tests/ki204_adopt_ancestor_gate.py).
    #[cfg(feature = "chaos")]
    if let Ok(prefix) = std::env::var("AXIOM_CHAOS_NABLA_REGISTER_FAIL_TXID") {
        let prefix = prefix.trim().to_ascii_lowercase();
        if !prefix.is_empty() && hex::encode(txid).starts_with(&prefix) {
            eprintln!(
                "[CHAOS] register_with_nabla force-failed for txid {}… (targeted hook, KI#204 gate)",
                &hex::encode(txid)[..prefix.len().min(16)],
            );
            return RegistrationStatus::Pending(PendingReason::NetworkTimeout);
        }
    }

    #[cfg(feature = "chaos")]
    if let Ok(rate_str) = std::env::var("AXIOM_CHAOS_NABLA_REGISTER_FAIL_RATE") {
        if let Ok(rate) = rate_str.parse::<u32>() {
            if rate > 0 {
                // Deterministic-per-tx roll using tx_hash so the same
                // (old, new) pair fails consistently across retries —
                // mirrors how the harness's other chaos hooks behave,
                // and gives a stable test signal (retry path can't
                // accidentally avoid the failure by re-rolling).
                let mut h = blake3::Hasher::new();
                h.update(b"AXIOM_CHAOS_NABLA_ROLL");
                h.update(old_state);
                h.update(new_state);
                let roll = u32::from_le_bytes([
                    h.finalize().as_bytes()[0],
                    h.finalize().as_bytes()[1],
                    h.finalize().as_bytes()[2],
                    h.finalize().as_bytes()[3],
                ]);
                let is_retry = supplemental_attach_txid.is_some()
                    || wallet.pending_registrations().iter()
                        .any(|e| e.txid.as_slice() == txid);
                if chaos_should_force_fail(is_retry, roll.is_multiple_of(rate)) {
                    eprintln!(
                        "[CHAOS] register_with_nabla force-failed ONCE (rate=1-in-{}, \
                         old_state[..8]={}, new_state[..8]={}). The caller queues a pending \
                         entry; the sweep's retry is NOT force-failed (KI#184).",
                        rate,
                        hex::encode(&old_state[..old_state.len().min(8)]),
                        hex::encode(&new_state[..new_state.len().min(8)]),
                    );
                    return RegistrationStatus::Pending(PendingReason::NetworkTimeout);
                }
            }
        }
    }

    // Address source: the unified NablaPicker, NOT the function's
    // `nabla_addresses` parameter (preserved for caller-compat only —
    // the picker is now the source of truth). Pick a generous list:
    // reader_redirects don't count as hard failures so we may walk
    // several before finding a writer.
    let _ = nabla_addresses;
    let picker = &crate::runtime::runtime().nabla_picker;
    let mut owned_addrs: Vec<String> = picker.pick_n(picker.alive_snapshot().len().max(3));
    // Sticky Nabla routing (YPX-002 §3.2): try the node that took this
    // wallet's PREVIOUS register first. That node already holds the
    // wallet's state lineage, so the next register (old = its stored
    // current_state) is accepted without waiting for gossip convergence —
    // registering at a picker-arbitrary node seconds after a prior
    // register races the mesh and lands "state mismatch" → Pending
    // (the send-#3 mesh-lag residual, 2026-07-12). Falls through to the
    // picker rotation when the sticky node is dead / redirects / lags.
    if let Some(sticky) = sticky_nabla_addr(wallet) {
        if supplemental_attach_txid.is_some() {
            // KI#127 (rotate-on-retry, 2026-09-12): a SUPPLEMENTAL walk is a
            // retry of an entry the sticky node already refused — pinning it
            // first made the head-of-queue target identical on every retry
            // (KI#124's jams: node 7309 every time). It goes LAST: the picker's
            // shuffled order leads, the sticky node still gets its turn.
            owned_addrs.retain(|a| *a != sticky);
            owned_addrs.push(sticky);
        } else if let Some(pos) = owned_addrs.iter().position(|a| *a == sticky) {
            owned_addrs.swap(0, pos);
        } else {
            owned_addrs.insert(0, sticky);
        }
    }
    #[cfg(feature = "adversary-sim")]
    let door_pinned = if let Some(door) = adversary_pinned_door() {
        eprintln!("[ADVERSARY-SIM] register door PINNED to {door} (picker, sticky and re-pick bypassed)");
        owned_addrs = vec![door];
        true
    } else {
        false
    };
    #[cfg(not(feature = "adversary-sim"))]
    let door_pinned = false;
    if owned_addrs.is_empty() {
        return RegistrationStatus::Skipped;
    }
    // KI#121: the queue is MUTABLE — on the first `reader_redirect` the walk
    // appends a fresh pick so it sees the post-reshuffle tree (see
    // `extend_walk_after_redirect`). Once per walk, so a reshuffle storm
    // cannot make it walk forever.
    // A pinned door (adversary-sim) never re-picks: a redirect must leave the leg Pending,
    // not silently register it at another node.
    let mut repicked_after_redirect = door_pinned;

    // ONE txid domain (2026-07-07): the registration key is the PROTOCOL
    // txid the validators signed — supplied by the caller, never derived.
    let tx_hash_arr: [u8; 32] = match txid.try_into() {
        Ok(a) => a,
        Err(_) => {
            eprintln!("[register_with_nabla] BUG: txid len {} != 32 — registration skipped", txid.len());
            return RegistrationStatus::Skipped;
        }
    };

    // Build k3_receipt Value (still needed by
    // `get_fact_confirmation`, which sends the receipt to Nabla via
    // TCP FactConfirmRequest for the FACT-specific signature). The TCP
    // register path no longer uses this — build_register_message
    // constructs its K3Receipt internally via the ONE faithful builder
    // `axiom_sdk_core::types::k3_receipt_from_canonical` (UMP-typed).
    let receipt = build_k3_receipt(old_state, new_state, witness_sigs);

    // Step 3: Register via TCP on first reachable Nabla node.
    //
    // FACT class isolation (`AXIOM_DESIGN_FactClassIsolation.md` §6):
    // compute the wallet's Standard-tier wallet_id string and the
    // matching `is_dev_claim` flag. Nabla cross-checks both at the
    // genesis-claim deduction site (pk_bind anchor + signal
    // agreement + pool routing). Both signals derive from the same
    // (email, pk) tuple, so a forging attacker can't desync them
    // without breaking pk_bind — closes leak in both directions.
    let pk_array: [u8; 32] = wallet.public_key().try_into().unwrap_or([0u8; 32]);
    let salt_hash = blake3::hash(&pk_array);
    let salt = &hex::encode(salt_hash.as_bytes())[..2];
    let claimant_wallet_id = axiom_core_logic::wallet_id::generate_wallet_id(
        wallet.email(), salt, &pk_array,
    ).unwrap_or_default();
    let is_dev_claim = axiom_core_logic::wallet_id::is_dev_wallet(&claimant_wallet_id);

    // Single pass-through builder. The K3Receipt witness extraction
    // (inside `k3_receipt_from_canonical`) pulls each witness's validator_id + slot_amount from the CBOR
    // map and writes them onto K3WitnessSig — Nabla derives
    // fee_breakdown locally on the register side. The SDK never names
    // a fee field.
    // KI#46 — sign the client state payload (bucket, new_state, tx_hash)
    // with the wallet key. This is what un-kills the gossip flood: with a
    // non-zero client_pk the mesh REQUIRES this sig to verify. A local
    // sign failure (corrupted wallet key) must NOT fall back to an empty
    // sig — that silently re-creates the dropped-flood bug; surface it as
    // a retryable Pending instead (nothing was sent).
    let client_state_sig = {
        let payload = compute_client_state_payload(
            wallet.public_key(), &wallet.address().unwrap_or_default(),
            new_state, &tx_hash_arr,
        );
        match wallet.sign(&payload) {
            Ok(sig) => sig,
            Err(e) => {
                eprintln!(
                    "[register_with_nabla] KI#46 client state-sig FAILED locally \
                     ({}) — register NOT sent (an unsigned flood is dropped \
                     mesh-wide anyway)", e.message,
                );
                return RegistrationStatus::Pending(PendingReason::NetworkTimeout);
            }
        }
    };

    // §10.0: take BEFORE the builder call (borrow rules — the builder holds
    // immutable borrows of the wallet for the duration of the call).
    let fob_claim = wallet.take_fob_claim_pending();
    let anchor = declared_for_register(declared, wallet.declared_anchor());
    let reg_msg = build_register_message(
        wallet.public_key(), &wallet.address().unwrap_or_default(), old_state, new_state,
        &tx_hash_arr, witness_sigs, tx_amount, canonical_receipt, preimage, is_genesis_claim, is_hal_reanchor,
        is_recall, claimant_wallet_id, is_dev_claim,
        burn_target_tx_id, client_state_sig,
        fob_claim,
        // KI#132: the state this registration is announcing. Same source as the
        // wallet's own anchor, so an honest wallet always matches its receipt —
        // for EVERY kind (KI#251): a genesis / stake claim's send leaves the
        // balance unchanged, exactly as the wallet commits it. ~~"EXCEPT the
        // balance of a genesis claim (§9m) … the CREDITED balance"~~ — that
        // branch mirrored Core's send-side credit, which was the defect.
        anchor.balance, anchor.hibernation_until, anchor.wall_clock_lock,
        anchor.emission_claimed_epoch, // §4.2a — the sixth anchored field
        anchor.stake_floor_until, // §6b.13
        anchor.wallet_format, // §6b.13
    );

    let mut ack: Option<HashMap<String, ciborium::Value>> = None;
    // Fork Settlement W7e — the ack's `provenance`, via the ONE parser.
    let mut ack_provenance: Option<axiom_sdk_core::types::NablaProvenance> = None;
    // KI#124: set when a SUPPLEMENTAL walk sees a state-mismatch refusal —
    // divergence handling is deferred to after the walk so an explicit
    // conflict verdict (PERMANENT_CONFLICT) from another node can win.
    let mut saw_supplemental_divergence = false;
    // Capture the address that actually produced the Ack — needed for
    // the nabla_hint we store on the wallet (so future verify_cheque
    // calls can query the Nabla our register really landed at, not a
    // random pick from the input list).
    let mut winning_addr: Option<String> = None;

    // Try Nabla nodes from the shuffled list. reader_redirect responses
    // don't count as attempts — skip to next node. Only hard failures
    // (network error, InvalidReceipt) count. This ensures we find a
    // writer even if most nodes are readers.
    let mut hard_failures = 0;
    let max_hard_failures = 3;
    // Tracked across the Nabla rotation: if EVERY Nabla we try reports
    // per-Nabla cap, we surface AllPerNablaCapsHit (with the most recent
    // reset_tick) on the final Pending so the wallet UI can prompt
    // "every Nabla in mesh is saturated this cycle — try after T".
    let mut last_per_nabla_reset_tick: Option<u64> = None;
    let mut next_idx = 0usize;
    while next_idx < owned_addrs.len() {
        let addr = owned_addrs[next_idx].clone();
        next_idx += 1;
        if hard_failures >= max_hard_failures {
            break;
        }
        match nabla.send_recv(&addr, &reg_msg) {
            Ok(resp_bytes) => {
                // Node responded — alive, whether it ACK'd or not.
                picker.mark_alive(&addr);
                match ciborium::from_reader::<ciborium::Value, _>(resp_bytes.as_slice()) {
                    Ok(val) => {
                        if let Some(map) = val.as_map() {
                            // Learn any Nabla peers this node handed back
                            // (`known_peers`, on ack AND on reject) — the client's
                            // path to a MOVED node's new address (RULE 3: the
                            // emitter existed with no reader). Best-effort.
                            ingest_known_peers(picker, &val);
                            // Happy path: RegisterAck. Detection goes through the
                            // canonical helper so the "what is a successful ack"
                            // definition can't drift from the WASM machines (the
                            // 2b2c648d false-scar bug was exactly that drift).
                            if let Some(pairs) =
                                axiom_sdk_core::machines::ack_parsers::register_ack_body(&val)
                            {
                                ack_provenance =
                                    axiom_sdk_core::machines::ack_parsers::provenance_of_ack_body(pairs);
                                let mut ack_map = HashMap::new();
                                for (k, v) in pairs {
                                    if let Some(key) = k.as_text() {
                                        ack_map.insert(key.to_string(), v.clone());
                                    }
                                }
                                ack = Some(ack_map);
                                winning_addr = Some(addr.clone());
                                break;
                            }
                            // Otherwise: Nabla rejected the register
                            // (e.g. InvalidReceipt). Log the variant
                            // tag + first error field so we don't
                            // silently swallow the cause. Variant tag
                            // is the first key in the outer map.
                            let variant = map.first()
                                .and_then(|(k, _)| k.as_text())
                                .unwrap_or("<unknown>");
                            let detail = map.first()
                                .and_then(|(_, v)| v.as_map())
                                .and_then(|m| m.iter().find(|(k, _)| {
                                    let key = k.as_text().unwrap_or("");
                                    key == "reason" || key == "error" || key == "message"
                                }))
                                .and_then(|(_, v)| v.as_text())
                                .map(|s| s.to_string());
                            eprintln!(
                                "[register_with_nabla] {} returned non-Ack variant={} detail={:?}",
                                addr, variant, detail,
                            );
                            // reader_redirect / rotation_drain: both are
                            // transient TARDIS states (not-a-writer-right-now
                            // or temporarily-rejecting-clients-while-rotating).
                            // Skip to next Nabla without counting as a hard
                            // failure — we'll find a writer eventually.
                            // Without exempting rotation_drain, a synchronized
                            // rotation wave (e.g. ~50min after rolling restart,
                            // when all writers' first rotation fires within
                            // their jitter window) trips max_hard_failures
                            // across many subprocesses → mass link-scar storm.
                            if matches!(detail.as_deref(), Some("reader_redirect") | Some("rotation_drain")) {
                                // KI#121 (2026-08-27 measured, fixed 2026-09-25): a TARDIS
                                // reshuffle can leave EVERY node in the PRE-reshuffle list
                                // authority-less at the moment it is asked; the tree
                                // re-parents within seconds. The old walk iterated the
                                // list it built before the first redirect to exhaustion and
                                // scarred the link (337 redirects / 336 walks / 1 scar).
                                // `ingest_known_peers` above has just taught the picker
                                // whatever the redirect carried; re-pick ONCE so the walk
                                // gets a second pass over the post-reshuffle tree, new
                                // addresses first.
                                if !repicked_after_redirect {
                                    repicked_after_redirect = true;
                                    let fresh = picker.pick_n(picker.alive_snapshot().len().max(3));
                                    let added = extend_walk_after_redirect(&mut owned_addrs, next_idx, fresh);
                                    eprintln!(
                                        "[register_with_nabla] {} redirected — re-picked once (KI#121): \
                                         {} more candidate(s) queued for a second pass",
                                        addr, added,
                                    );
                                }
                                continue;
                            }
                            // Phase A pool refusals carry a structured
                            // `E_CODE|key=val|human` prefix (see
                            // bin/nabla_node.rs WireMessage::Register
                            // err branch). Dispatch:
                            //   E_POOL_CAP_PER_NABLA → soft (try next Nabla)
                            //   E_POOL_CAP_MESH      → hard, return MeshCap with reset_tick
                            //   E_POOL_EXHAUSTED     → hard, return Exhausted
                            if let Some(d) = detail.as_deref() {
                                // ── STATE DIVERGENCE (safety — never burn) ──
                                // Nabla rejects because its SMT head is BEHIND
                                // the wallet: reg.old != smt.current, i.e. the
                                // wallet holds a k-witnessed transition Nabla
                                // never committed (e.g. a HAL re-anchor whose
                                // register round was killed mid-flight). This is
                                // NOT a pool/network failure and MUST NOT be
                                // scarred-then-burned: burning destroys funds and
                                // can never re-align a divergence (the heal-burn
                                // treadmill). Mark `needs_resync` so heal's Step 2
                                // burn is BLOCKED (it gates on needs_resync) and
                                // the divergence is surfaced for re-anchor/
                                // re-register recovery instead. Set it on the
                                // first node that reports the mismatch — a behind
                                // SMT is mesh-wide, and one authoritative reject
                                // is enough; do not keep rotating to find an Ack
                                // that cannot exist.
                                // ── KI#124 (2026-08-28, reviewed and approved carve-out) ──
                                // On the SUPPLEMENTAL path an explicit
                                // conflicting-transition verdict is PERMANENT: the
                                // entry's old_state was consumed by a DIFFERENT tx
                                // (typically the wallet's own successful retry). This
                                // is NOT divergence — the wallet's head advanced
                                // legitimately; only this dead-sibling entry can never
                                // register. Refused lets the sweep drop the entry
                                // (head-of-line unblock) and mark the scar
                                // burn-eligible. needs_resync is NOT set: nothing
                                // needs re-aligning.
                                if supplemental_attach_txid.is_some()
                                    && d.contains("conflicting state transition")
                                {
                                    eprintln!(
                                        "[register_with_nabla] {} PERMANENT-CONFLICT verdict \
                                         for supplemental {}: {} — dead sibling (state \
                                         consumed by another tx); burn-eligible",
                                        addr, hex::encode(&txid[..txid.len().min(4)]), d,
                                    );
                                    return RegistrationStatus::Refused(
                                        format!("PERMANENT_CONFLICT: {}", d));
                                }
                                if detail_is_state_divergence(d) {
                                    // KI#124: for a SUPPLEMENTAL entry a mismatch is the
                                    // EXPECTED refusal when the entry is a dead sibling —
                                    // do not conclude divergence from it. Keep walking so
                                    // a node holding the explicit conflict verdict can
                                    // answer; apply divergence handling after the walk
                                    // only if no verdict arrived.
                                    if supplemental_attach_txid.is_some() {
                                        saw_supplemental_divergence = true;
                                        hard_failures += 1;
                                        continue;
                                    }
                                    eprintln!(
                                        "[register_with_nabla] {} reports STATE DIVERGENCE \
                                         (Nabla SMT head behind the wallet): {} — marking \
                                         needs_resync; heal will NOT burn (burning cannot \
                                         re-align a divergence). Recovery is re-anchor / \
                                         re-register, not burn.",
                                        addr, d,
                                    );
                                    wallet.set_needs_resync(true);
                                    let _ = wallet.save();
                                    return RegistrationStatus::Pending(PendingReason::NetworkTimeout);
                                }
                                if d.starts_with("E_POOL_CAP_PER_NABLA") {
                                    last_per_nabla_reset_tick =
                                        parse_reset_tick_from_reason(d);
                                    eprintln!(
                                        "[register_with_nabla] {} reports per-Nabla cycle cap reached; \
                                         trying next Nabla. detail={}",
                                        addr, d,
                                    );
                                    continue;
                                }
                                // KI#224 — a witness key of this receipt is not (yet)
                                // in THAT node's R42 directory (fresh/wiped node, or a
                                // validator stamped elsewhere before directory AE
                                // reached it). Per-node and retryable, like the
                                // per-Nabla cap: try the next Nabla, no hard failure.
                                // A receipt witnessed by keys NO node admits is refused
                                // everywhere and ends Pending (re-offered later), never
                                // committed.
                                if d.starts_with("E_NABLA_WITNESS_NOT_IN_DIRECTORY") {
                                    eprintln!(
                                        "[register_with_nabla] {} has not admitted a witness key of \
                                         this receipt (KI#224, retryable); trying next Nabla. detail={}",
                                        addr, d,
                                    );
                                    continue;
                                }
                                if d.starts_with("E_POOL_CAP_MESH") {
                                    let reset_tick = parse_reset_tick_from_reason(d).unwrap_or(0);
                                    eprintln!(
                                        "[register_with_nabla] {} reports mesh cycle cap reached \
                                         (reset_tick={}) — no Nabla in mesh can grant; abandoning retry loop.",
                                        addr, reset_tick,
                                    );
                                    return RegistrationStatus::Pending(
                                        PendingReason::MeshCapReached { reset_tick },
                                    );
                                }
                                if d.starts_with("E_POOL_EXHAUSTED") {
                                    eprintln!(
                                        "[register_with_nabla] {} reports pool exhausted; permanent \
                                         until external refill. Abandoning retry loop.",
                                        addr,
                                    );
                                    return RegistrationStatus::Pending(
                                        PendingReason::PoolExhausted,
                                    );
                                }
                            }
                            hard_failures += 1;
                        } else {
                            eprintln!(
                                "[register_with_nabla] {} returned non-map CBOR ({} bytes)",
                                addr, resp_bytes.len(),
                            );
                            hard_failures += 1;
                        }
                    }
                    Err(e) => {
                        eprintln!(
                            "[register_with_nabla] {} returned non-CBOR response ({} bytes): {}",
                            addr, resp_bytes.len(), e,
                        );
                        hard_failures += 1;
                    }
                }
            }
            Err(e) => {
                eprintln!(
                    "[register_with_nabla] {} TCP send_recv failed: {:?}",
                    addr, e,
                );
                // Network-level failure — node is unreachable. Tell the
                // picker so the next call can skip it.
                picker.mark_dead(&addr);
                hard_failures += 1;
            }
        }
    }
    picker.maybe_persist();

    let ack = match ack {
        Some(a) => a,
        None => {
            // If we saw any per-Nabla cap during rotation, the most
            // recent reset_tick wins as the prompt for the caller.
            // Otherwise this is a generic network-level failure.
            let reason = if let Some(reset_tick) = last_per_nabla_reset_tick {
                eprintln!(
                    "[register_with_nabla] All Nablas in picker hit per-Nabla cycle cap; \
                     surfacing AllPerNablaCapsHit(reset_tick={}) so the caller can prompt the user.",
                    reset_tick,
                );
                PendingReason::AllPerNablaCapsHit { reset_tick }
            } else {
                if saw_supplemental_divergence {
                    // KI#124: no conflict verdict arrived — the mismatch may be a
                    // genuine mesh-behind divergence after all. Preserve the
                    // pre-fix conservative behavior for that case.
                    eprintln!(
                        "[register_with_nabla] supplemental walk saw state-mismatch and \
                         NO conflict verdict — marking needs_resync (conservative; \
                         burning cannot re-align a real divergence).",
                    );
                    wallet.set_needs_resync(true);
                    let _ = wallet.save();
                }
                eprintln!(
                    "[register_with_nabla] No Ack from any of {} walked nodes (re-picked after \
                     redirect: {}) — link will be scarred. See errors above.",
                    next_idx, repicked_after_redirect,
                );
                PendingReason::NetworkTimeout
            };
            return RegistrationStatus::Pending(reason);
        }
    };

    // Fork Settlement W7e (§9k ruling 3) — the hold is discovered HERE, at the
    // next Nabla interaction: record the ack's provenance (Held → diagnose()
    // offers the burn exit; Ok releases). Recorded, never acted on (RULE 5B).
    wallet.record_nabla_provenance(ack_provenance);

    // Step 4: Get FACT confirmation via TCP FactConfirmRequest.
    // The Step-3 register ack signature is a generic registration
    // sig; the FACT-specific signature comes from FactConfirmRequest.
    // §5.2.3 one-shot, the same mechanism as `take_fob_claim_pending` above:
    // the tier belongs to THIS claim operation, not to the wallet.
    let stake_claim_tier = wallet.take_stake_claim_pending().unwrap_or(0);
    let nabla_conf = get_fact_confirmation(
        nabla, nabla_addresses, wallet.public_key(),
        old_state, new_state, receipt, &ack, is_genesis_claim,
        stake_claim_tier,
        winning_addr.as_deref(),
    );

    // Step 5: Update wallet's FACT chain with nabla_confirmation.
    //
    // Normal register: the chain TIP is the link this register belongs to —
    // write it there. Supplemental sweep: the tip belongs to a LATER tx;
    // attach to the link matching the entry's txid via the binding-verified
    // splice, and DON'T report Confirmed unless the conf actually landed —
    // Confirmed makes the caller drop the pending entry, and a dropped entry
    // with no attached conf is a permanently-unresolvable link (the
    // supplemental-conf bug, 2026-07-11).
    match supplemental_attach_txid {
        None => {
            if let Some(conf) = nabla_conf {
                update_fact_chain_confirmation(wallet, conf);
            }
        }
        Some(target_txid) => {
            // Translate the RESPONSE-shaped Value into the canonical typed
            // conf, then re-serialize for the binding-verified splice —
            // both splice paths consume the same typed bytes (§12).
            let attached = nabla_conf
                .as_ref()
                .and_then(fact_confirm_response_to_conf)
                .and_then(|typed| nabla_confirmation_to_value(&typed))
                .map(|v| apply_nabla_confirmation_to_link_by_txid(wallet, target_txid, v))
                .unwrap_or(false);
            if !attached {
                eprintln!(
                    "[register_with_nabla] supplemental register landed at Nabla but the \
                     confirmation did not attach to link txid={} — keeping the entry \
                     Pending; the next sweep re-signs via Nabla's idempotent retry arm.",
                    hex::encode(&target_txid[..target_txid.len().min(8)]),
                );
                return RegistrationStatus::Pending(PendingReason::NetworkTimeout);
            }
        }
    }

    // Store nabla_hint for sticky routing.
    //
    // `winning_addr` is the Nabla that produced the Ack above — that's
    // the node our register actually landed at, and the one a future
    // verify_cheque should query first via the §4.6 fast-path.
    //
    // RegistrationAck has no `node_name` field — only `node_id` (BLAKE3)
    // and `node_pk`. node_name in NablaHint is informational ("permanent
    // identity, fallback when IP changes" per core/logic/src/types.rs);
    // verify_cheque only consumes `hint.address`. We store empty
    // node_name and let address carry the routing.
    if let Some(addr) = &winning_addr {
        // KI#242: CBOR of the Core type (was JSON); read by `sticky_nabla_addr`
        // and by `send.rs::build_witness_payload_cbor_v3`.
        let hint = axiom_core_logic::types::NablaHint { node_name: String::new(), address: addr.clone() };
        let mut buf = Vec::new();
        if ciborium::into_writer(&hint, &mut buf).is_ok() {
            wallet.set_nabla_hint(Some(buf));
        }
    }

    // YPX-021 §8.2 — cache the writer's OODS reading folded into the register
    // response, so the NEXT send/redeem carries it into Core (AXIOM Origin 2026-07-03:
    // the client never separately queries Nabla for the OODS value). Absent
    // key = the node had no NBC loaded → keep the prior cached reading (it is
    // point-in-time and tick-stamped, so a slightly older one is fine).
    if let Some(att_val) = ack.get("oods_attestation") {
        let mut buf = Vec::new();
        if ciborium::into_writer(att_val, &mut buf).is_ok() {
            wallet.set_last_oods_attestation(Some(buf));
        }
    }

    // YPX-021 §6 — cache the writer's informational OODS-tardis reference so the
    // wallet can display it next to the gossip OODS above (display only, not a gate).
    if let Some(sz) = ack
        .get("tardis_depth")
        .and_then(|v| v.as_integer())
        .and_then(|i| u32::try_from(i).ok())
    {
        wallet.set_last_tardis_depth(sz);
    }

    // Version handshake — record what the server reported so the wallet
    // UI (Mac, etc.) can prompt "update required" when the server's
    // min_client_protocol_version is newer than this SDK was built for.
    // Two stamps: server_protocol_version (informational, "what the
    // mesh speaks now") and min_client_protocol_version (the floor the
    // server still tolerates). See `crate::runtime::record_server_version`.
    let server_ver = ack.get("server_protocol_version")
        .and_then(|v| v.as_integer())
        .and_then(|i| u32::try_from(i).ok())
        .unwrap_or(1);
    let min_client_ver = ack.get("min_client_protocol_version")
        .and_then(|v| v.as_integer())
        .and_then(|i| u32::try_from(i).ok())
        .unwrap_or(1);
    crate::runtime::record_server_version(server_ver, min_client_ver);

    // A register that Nabla ACK'd means the wallet's head and Nabla's SMT are
    // back in agreement — clear any divergence flag a prior "does not match
    // receipt" set, so the burn path (heal Step 2) is no longer blocked and the
    // recovery loop terminates.
    if wallet.needs_resync() {
        wallet.set_needs_resync(false);
        let _ = wallet.save();
    }

    RegistrationStatus::Confirmed
}

/// Query Nabla for a txid's status (Layer 2).
///
/// Returns the FIRST OK attestation JSON of a 3-node fan-out, or None if
/// unreachable. One implementation: `redeem::query_nabla_txid` (this was a
/// line-for-line clone until ForkSettlement wave 5). ~~"every node's attestation
/// is equivalent"~~ — FALSE since each node signs its OWN
/// `sender_registered_at_tick` (wave 2b-i/3): for the ORIGIN question use
/// `redeem::query_nabla_txid_all` and rank with `inherited_sweep` (R21). This
/// first-answer form serves status questions (heal's consumed-check, FFI /
/// Python `query_txid`), where any node's signed status answers.
///
/// TCP CBOR wire (CLAUDE.md §8, Rule 2): `WireMessage::QueryTxidRequest`
/// → `QueryTxidResponse`. The browser's `NablaQueryTxidMachine` sends the same
/// request as `NablaTcp` through TOT's `/nabla/<n>` tunnel.
pub fn query_txid<N: NablaTransport>(
    nabla: &N,
    nabla_addresses: &[String],
    txid_hex: &str,
) -> Option<axiom_core_logic::wire_client::QueryTxidResponse> {
    crate::redeem::query_nabla_txid(nabla, nabla_addresses, txid_hex)
}

/// Ark L Phase 2 — fetch a fresh, Nabla-signed OODS reading (the live tick).
///
/// Sends the standalone `OodsReadingRequest` to each address until one returns a
/// signed `NablaOodsAttestation`. The reading is about the NODE (network size +
/// its NBC baseline), carrying a Nabla-signed and NBC/grandparent-anchored tick.
/// Returns the raw attestation; the CALLER must verify it
/// (`validation::verify_oods_attestation`) before trusting the tick. `None` when
/// no node is reachable or none has an NBC loaded.
pub fn fetch_oods_attestation<N: NablaTransport>(
    nabla: &N,
    nabla_addresses: &[String],
) -> Option<axiom_core_logic::types::NablaOodsAttestation> {
    let req = axiom_core_logic::nabla_wire::WireMessage::OodsReadingRequest(
        axiom_core_logic::wire_client::OodsReadingRequest {},
    );
    for addr in nabla_addresses {
        if let Ok(resp_body) = nabla_wire_request(nabla, addr, &req, "OodsReadingResponse") {
            if let Ok(resp) = resp_body
                .deserialized::<axiom_core_logic::wire_client::OodsReadingResponse>()
            {
                if let Some(att) = resp.attestation {
                    return Some(att);
                }
            }
        }
    }
    None
}

/// Ark L Phase 2 — the RECEIVER's accept decision on incoming Ark/scarred value,
/// with the liveness gate L firing on a REAL network measurement.
///
/// 1. Fetches a fresh, Nabla-signed OODS reading (the live tick).
/// 2. VERIFIES it (`verify_oods_attestation`: Ed25519 reading-sig + NBC anchor) —
///    an unverifiable reading is treated as "no measurement" (L neutral), never
///    trusted.
/// 3. Calls the real `ark::evaluate_ci` with `live_tick = Some(verified tick)`
///    when the network is reachable+attested, else `None` (receiver dark).
///
/// CoreID-NEUTRAL: `evaluate_ci` and `verify_oods_attestation` run NATIVELY here —
/// acceptance is the receiver's LOCAL decision, not a witnessed Core mode.
/// `sender_nabla_healthy`: the sender's carried Nabla health, read from the
/// presented k=3 receipt's `oods_flag.healthy` — TIGHTEN-ONLY (paper3 v0.18 §6);
/// pass `true` for a flagless receipt.
pub fn evaluate_ark_ci_live<N: NablaTransport>(
    nabla: &N,
    nabla_addresses: &[String],
    sender_ci: &axiom_core_logic::types::ConfidenceIndex,
    ark_amount: u64,
    now: u64,
    sender_nabla_healthy: bool,
) -> axiom_core_logic::ark::CIStatus {
    let live_tick: Option<u64> = fetch_oods_attestation(nabla, nabla_addresses).and_then(|att| {
        axiom_core_logic::validation::verify_oods_attestation(&att)
            .ok()
            .map(|_| att.tick)
    });
    axiom_core_logic::ark::evaluate_ci(sender_ci, now, ark_amount, live_tick, sender_nabla_healthy)
}


// Note: query_validator_earnings is intentionally NOT in the wallet SDK.
// YP §19.6 validator earnings query is an operator concern surfaced via
// the per-validator management dashboard / lambda admin endpoint, not
// a wallet feature. The wire types
// (QueryValidatorEarningsRequest/Response) live in core/logic/wire_client.rs
// and are consumed by Nabla's handler + Lambda's operator-side client
// (lambda/src/admin.rs). Wallet users (Mac UNCLE SAM, regular wallets)
// never need this.

/// Probe a single Nabla's YPX-014 settlement mode without going
/// through the picker fan-out.
///
/// Returns `"hashmap"` if the Nabla is in audit-grade exact-lookup
/// mode (UNCLE-routable for institutional traffic), `"bloom"` for
/// the consumer-grade probabilistic mode, or an empty string for a
/// pre-2026-05-30 Nabla binary that doesn't carry the field. The
/// caller decides how to display / route on the answer; the SDK does
/// not interpret it.
///
/// Implementation note: reuses the existing
/// `WireMessage::QueryTxidRequest` wire. Every response carries the
/// `txid_service` field whether the queried txid hit or missed, so
/// a query on a known-absent dummy txid is a free read of the mode.
/// This deliberately avoids adding a dedicated capability-probe wire
/// variant — the metadata is already on the line. Cost per probe is
/// one queryable miss + one Ed25519 signature on the Nabla side, both
/// negligible at UI-poll cadence.
///
/// Used by the Mac UNCLE SAM "Settings → Network → Nabla nodes" view
/// to flip the per-node "Provisional / Confirmed" badge from mock to
/// real, and by any institutional client that wants to refuse to
/// route settlement-grade queries through a bloom-mode Nabla.
pub fn probe_nabla_mode<N: NablaTransport>(
    nabla: &N,
    tcp_addr: &str,
) -> SdkResult<String> {
    // Known-non-existent txid — all-zeros. The Nabla will reply
    // `status: "NOT_REDEEMED"` and `txid_service: "<mode>"` either way.
    let req = axiom_core_logic::nabla_wire::WireMessage::QueryTxidRequest(
        axiom_core_logic::wire_client::QueryTxidRequest { txid: [0u8; 32] },
    );
    let body = nabla_wire_request(nabla, tcp_addr, &req, "QueryTxidResponse")?;

    // QueryTxidResponse carries `txid_service: String`. Pull it out
    // directly from the ciborium::Value — no need to round-trip the
    // whole envelope through serde.
    let map = body.as_map().ok_or_else(|| {
        SdkError::retryable(
            ErrorCode::InternalError,
            "probe_nabla_mode: QueryTxidResponse body not a map".to_string(),
        )
    })?;
    let mode = map
        .iter()
        .find_map(|(k, v)| {
            if k.as_text() == Some("txid_service") {
                v.as_text().map(|s| s.to_string())
            } else {
                None
            }
        })
        .unwrap_or_default();
    Ok(mode)
}

/// Register a cheque claim on Nabla nodes (§4.6 pre-redeem).
///
/// Tells Nabla that this receiver intends to redeem this cheque, and
/// captures the Nabla-writer-signed `ChequeClaimProof` that proves
/// the registration succeeded.  The proof is bound into the redeem's
/// CL5 PublicInputs so Core can verify it (see
/// `core/logic/src/modes.rs` Step 3.5b).
///
/// Returns `Some(proof)` if at least one node accepted the claim and
/// returned a complete signed proof; `None` otherwise (Nabla writer
/// unreachable, all nodes returned CONFLICT/CONFIRMED, or proof was
/// malformed).  A `None` outcome is the partition path: the redeem
/// will ship without a proof and the resulting FACT link will be
pub fn register_cheque_claim<N: NablaTransport>(
    nabla: &N,
    nabla_addresses: &[String],
    txid_hex: &str,
    // YPX-022 §2.1.2a (KI#205): the claim is AUTHENTICATED — the claimant's
    // key pair + own address, so the ONE builder can sign it.
    claimant: &axiom_sdk_core::redeem::ChequeClaimant<'_>,
) -> Option<axiom_core_logic::types::ChequeClaimProof> {
    // TCP CBOR wire (CLAUDE.md §8).  After the type-unification
    // refactor (2026-05-14) the Nabla `RegisterChequeClaimResponse`
    // carries an embedded `Option<ChequeClaimProof>` — no mirror
    // fields, no manual byte extraction.  We deserialize the typed
    // response struct directly and return the inner proof.
    let cheque_id_bytes = match hex::decode(txid_hex) {
        Ok(b) if b.len() == 32 => b,
        _ => return None,
    };
    if claimant.public_key.len() != 32 {
        return None;
    }
    // YP §16.14.12 v2.19.0 (KI#149) / §17.3.1.4 (KI#150): the claim registers
    // under the claimant's STATE CLASS (3 online, 0 Ark), derived from its
    // address — never a literal. No tier → no claim.
    let k_tier = axiom_sdk_core::wallet_id_state_class_k(claimant.wallet_address)?;
    let cheque_id: [u8; 32] = cheque_id_bytes
        .as_slice()
        .try_into()
        .expect("cheque_id_bytes len-checked == 32 above");
    // ONE builder (Pattern 1): address + claim_sig over Core's payload.
    let signed = axiom_sdk_core::redeem::build_signed_cheque_claim(claimant, cheque_id, k_tier).ok()?;

    let _ = nabla_addresses;
    let results = crate::nabla_picker::fan_out_nabla(
        &crate::runtime::runtime().nabla_picker,
        nabla,
        3,
        |nabla, tcp_addr| {
            let req = axiom_core_logic::nabla_wire::WireMessage::RegisterChequeClaimRequest(
                signed.clone(),
            );
            let resp_body = nabla_wire_request(
                nabla, tcp_addr,
                &req,
                "RegisterChequeClaimResponse",
            )?;
            // The wire is a CBOR map with two fields we care about:
            //   `status: String`, `proof: Option<ChequeClaimProof>`
            // We don't import the full RegisterChequeClaimResponse
            // type (that would pull axiom-nabla into the wallet
            // binary; see CLAUDE.md §8).  Instead read `status`
            // directly and deserialize just the `proof` sub-value
            // into the Core type both sides share.
            let resp_map = resp_body.as_map().ok_or_else(|| {
                axiom_sdk_core::errors::SdkError::fatal(
                    axiom_sdk_core::errors::ErrorCode::InternalError,
                    "RegisterChequeClaim response is not a CBOR map".to_string(),
                )
            })?;
            let lookup = |key: &str| -> Option<&ciborium::Value> {
                resp_map.iter().find(|(k, _)| k.as_text() == Some(key)).map(|(_, v)| v)
            };
            let status = lookup("status").and_then(|v| v.as_text()).unwrap_or("");
            if status != "OK" {
                return Err(axiom_sdk_core::errors::SdkError::fatal(
                    axiom_sdk_core::errors::ErrorCode::InternalError,
                    format!("RegisterChequeClaim status: {}", status),
                ));
            }
            let proof_val = lookup("proof").ok_or_else(|| {
                axiom_sdk_core::errors::SdkError::fatal(
                    axiom_sdk_core::errors::ErrorCode::InternalError,
                    "RegisterChequeClaim OK but proof field missing".to_string(),
                )
            })?;
            if proof_val.is_null() {
                return Err(axiom_sdk_core::errors::SdkError::fatal(
                    axiom_sdk_core::errors::ErrorCode::InternalError,
                    "RegisterChequeClaim OK but proof is null".to_string(),
                ));
            }
            let mut buf = Vec::new();
            ciborium::into_writer(proof_val, &mut buf).map_err(|e| {
                axiom_sdk_core::errors::SdkError::fatal(
                    axiom_sdk_core::errors::ErrorCode::InternalError,
                    format!("RegisterChequeClaim proof re-encode: {}", e),
                )
            })?;
            ciborium::from_reader::<axiom_core_logic::types::ChequeClaimProof, _>(buf.as_slice())
                .map_err(|e| axiom_sdk_core::errors::SdkError::fatal(
                    axiom_sdk_core::errors::ErrorCode::InternalError,
                    format!("RegisterChequeClaim proof deserialize: {}", e),
                ))
        },
    );
    results.into_iter().find_map(|r| r.ok())
}

/// YPX-022 §2.2.1 — open the recall RESERVATION at Nabla and return the
/// Nabla-stamped `RecallAttestation`. Nabla RECOMPUTES
/// `txid = compute_txid(failed_send_tx)` and gates on the repurposed
/// eligibility (YPX-022 §2.1): REQUIRE a completion registration, REFUSE a
/// redeemed txid, and enforce the `[LOW, HIGH]` initiation window. The
/// reservation is NOT the terminal — `C` stays redeemable until the recall
/// self-send's registration commits (hibernation-entry). Authorship-gated:
/// `sender_sig` is Ed25519 over `BLAKE3("AXIOM_RECALL" || txid)` by the
/// sender key (== `failed_send_tx.client_pk`). On refusal the FIRST node's
/// legible error is returned verbatim (already-redeemed / nothing-to-recall /
/// too-early / too-late / conflict).
pub fn register_recall<N: NablaTransport>(
    nabla: &N,
    failed_send_tx: &axiom_core_logic::types::Transaction,
    sender_pk: &[u8],
    sender_sig: &[u8],
) -> Result<axiom_core_logic::types::RecallAttestation, axiom_sdk_core::errors::SdkError> {
    let results = crate::nabla_picker::fan_out_nabla(
        &crate::runtime::runtime().nabla_picker,
        nabla,
        3,
        |nabla, tcp_addr| {
            let req = axiom_core_logic::nabla_wire::WireMessage::RecallRequest(
                axiom_core_logic::wire_client::RecallRequest {
                    failed_send_tx: failed_send_tx.clone(),
                    sender_pk: sender_pk.to_vec(),
                    sender_sig: sender_sig.to_vec(),
                },
            );
            let resp_body = nabla_wire_request(nabla, tcp_addr, &req, "RecallResponse")?;
            let resp_map = resp_body.as_map().ok_or_else(|| {
                axiom_sdk_core::errors::SdkError::fatal(
                    axiom_sdk_core::errors::ErrorCode::InternalError,
                    "Recall response is not a CBOR map".to_string(),
                )
            })?;
            let lookup = |key: &str| -> Option<&ciborium::Value> {
                resp_map.iter().find(|(k, _)| k.as_text() == Some(key)).map(|(_, v)| v)
            };
            let status = lookup("status").and_then(|v| v.as_text()).unwrap_or("");
            if status != "OK" {
                // CLAIMED (YPX-022 §2.1.2a, KI#205 — the authenticated claim
                // is the delivery terminal → typed RecallRefusedClaimed) /
                // REDEEMED / NOT_REGISTERED / TOO_EARLY / TOO_LATE / CONFLICT /
                // ALREADY_RECALLED — all fatal for this recall attempt; the
                // wallet keeps its (unchanged) state. ONE reader of the
                // vocabulary, shared with the WASM heal machine; the server's
                // legible sentence travels verbatim.
                let server_msg = lookup("error").and_then(|v| v.as_text()).unwrap_or("");
                return Err(axiom_sdk_core::machines::heal::recall_refusal_error(status, server_msg));
            }
            let att_val = lookup("attestation").ok_or_else(|| {
                axiom_sdk_core::errors::SdkError::fatal(
                    axiom_sdk_core::errors::ErrorCode::InternalError,
                    "Recall OK but attestation field missing".to_string(),
                )
            })?;
            if att_val.is_null() {
                return Err(axiom_sdk_core::errors::SdkError::fatal(
                    axiom_sdk_core::errors::ErrorCode::InternalError,
                    "Recall OK but attestation is null".to_string(),
                ));
            }
            let mut buf = Vec::new();
            ciborium::into_writer(att_val, &mut buf).map_err(|e| {
                axiom_sdk_core::errors::SdkError::fatal(
                    axiom_sdk_core::errors::ErrorCode::InternalError,
                    format!("Recall attestation re-encode: {}", e),
                )
            })?;
            ciborium::from_reader::<axiom_core_logic::types::RecallAttestation, _>(buf.as_slice())
                .map_err(|e| axiom_sdk_core::errors::SdkError::fatal(
                    axiom_sdk_core::errors::ErrorCode::InternalError,
                    format!("Recall attestation deserialize: {}", e),
                ))
        },
    );
    // First OK wins; else propagate the FIRST node's error verbatim — it
    // carries the server's legible refusal sentence (§2 "legible errors").
    let mut first_err = None;
    for r in results {
        match r {
            Ok(att) => return Ok(att),
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    Err(first_err.unwrap_or_else(|| axiom_sdk_core::errors::SdkError::retryable(
        axiom_sdk_core::errors::ErrorCode::NetworkTimeout,
        "register_recall: no Nabla node responded".to_string(),
    )))
}

/// Parse a `FobClaimAttestationResponse` body (already unwrapped from its
/// externally-tagged envelope by `nabla_wire_request`). Split out of the
/// fan-out closure so the wire-shape contract is unit-testable.
fn parse_fob_claim_attestation_response(
    resp_body: &ciborium::Value,
) -> Result<axiom_core_logic::types::FobClaimAttestation, axiom_sdk_core::errors::SdkError> {
    let resp_map = resp_body.as_map().ok_or_else(|| {
        axiom_sdk_core::errors::SdkError::fatal(
            axiom_sdk_core::errors::ErrorCode::InternalError,
            "FobClaimAttestation response is not a CBOR map".to_string(),
        )
    })?;
    let lookup = |key: &str| -> Option<&ciborium::Value> {
        resp_map.iter().find(|(k, _)| k.as_text() == Some(key)).map(|(_, v)| v)
    };
    let status = lookup("status").and_then(|v| v.as_text()).unwrap_or("");
    if status != "OK" {
        // NO_POOL (empty/absent — nothing to claim yet) / NOT_LINKED (no
        // registered pool linkage) / NOT_AUTHORITATIVE (bloom node — the
        // fan-out's other picks may still answer).
        return Err(axiom_sdk_core::errors::SdkError::fatal(
            axiom_sdk_core::errors::ErrorCode::InternalError,
            format!("fob claim attestation refused: {status}"),
        ));
    }
    let att_val = lookup("attestation").ok_or_else(|| {
        axiom_sdk_core::errors::SdkError::fatal(
            axiom_sdk_core::errors::ErrorCode::InternalError,
            "FobClaimAttestation OK but attestation field missing".to_string(),
        )
    })?;
    if att_val.is_null() {
        return Err(axiom_sdk_core::errors::SdkError::fatal(
            axiom_sdk_core::errors::ErrorCode::InternalError,
            "FobClaimAttestation OK but attestation is null".to_string(),
        ));
    }
    let mut buf = Vec::new();
    ciborium::into_writer(att_val, &mut buf).map_err(|e| {
        axiom_sdk_core::errors::SdkError::fatal(
            axiom_sdk_core::errors::ErrorCode::InternalError,
            format!("Fob claim attestation re-encode: {}", e),
        )
    })?;
    ciborium::from_reader::<axiom_core_logic::types::FobClaimAttestation, _>(buf.as_slice())
        .map_err(|e| axiom_sdk_core::errors::SdkError::fatal(
            axiom_sdk_core::errors::ErrorCode::InternalError,
            format!("Fob claim attestation deserialize: {}", e),
        ))
}

/// §10.0 FOB fee-claim, step 1: the stake wallet fetches the Nabla claim
/// attestation ("`BoundedFee[validator_id, is_dev]` is FULL at `amount`,
/// claimant = `linked_wallet_id`"). Mirrors `register_recall`'s fan-out —
/// first OK wins; a hashmap node answers authoritatively, bloom nodes
/// refuse NOT_AUTHORITATIVE and the fan-out moves on.
/// Contribution emission (YP §25.2.4): fetch this epoch's claim attestation
/// for `req` — same fan-out and the same response shape as the fee claim.
pub fn fetch_emission_claim_attestation<N: NablaTransport>(
    nabla: &N,
    req: axiom_core_logic::wire_client::EmissionClaimAttestationRequest,
) -> Result<axiom_core_logic::types::FobClaimAttestation, axiom_sdk_core::errors::SdkError> {
    // Only HASHMAP (recording) nodes serve pool attestations; the picker does not
    // know which those are, so a three-pick fan-out reads as NOT_AUTHORITATIVE
    // whenever it lands on bloom nodes (live gate 2026-09-14, twice in a row).
    // Ask every known node, take the first attestation, and if none came prefer
    // the answer of a node that WAS authoritative (a real refusal) over
    // NOT_AUTHORITATIVE, which says nothing about the claim.
    let results = crate::nabla_picker::fan_out_nabla(
        &crate::runtime::runtime().nabla_picker,
        nabla,
        16,
        |nabla, tcp_addr| {
            let msg = axiom_core_logic::nabla_wire::WireMessage::EmissionClaimAttestationRequest(req.clone());
            let resp_body = nabla_wire_request(nabla, tcp_addr, &msg, "FobClaimAttestationResponse")?;
            parse_fob_claim_attestation_response(&resp_body)
        },
    );
    let mut first_err = None;
    let mut authoritative_err = None;
    for r in results {
        match r {
            Ok(att) => return Ok(att),
            Err(e) => {
                // A refusal is FATAL-recovery ("the node did its job, the answer is
                // no"); a dead node is RETRY-recovery and NOT_AUTHORITATIVE is a
                // bloom node — neither says anything about the claim.
                use axiom_sdk_core::Recovery;
                let informative = matches!(e.recovery, Recovery::Fatal)
                    && !e.message.contains("NOT_AUTHORITATIVE");
                if informative && authoritative_err.is_none() {
                    authoritative_err = Some(e);
                } else if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    Err(authoritative_err.or(first_err).unwrap_or_else(|| axiom_sdk_core::errors::SdkError::retryable(
        axiom_sdk_core::errors::ErrorCode::NetworkTimeout,
        "fetch_emission_claim_attestation: no Nabla node responded".to_string(),
    )))
}

pub fn fetch_fob_claim_attestation<N: NablaTransport>(
    nabla: &N,
    validator_id: [u8; 32],
    is_dev: bool,
) -> Result<axiom_core_logic::types::FobClaimAttestation, axiom_sdk_core::errors::SdkError> {
    let results = crate::nabla_picker::fan_out_nabla(
        &crate::runtime::runtime().nabla_picker,
        nabla,
        3,
        |nabla, tcp_addr| {
            let req = axiom_core_logic::nabla_wire::WireMessage::FobClaimAttestationRequest(
                axiom_core_logic::wire_client::FobClaimAttestationRequest {
                    validator_id,
                    is_dev,
                },
            );
            let resp_body = nabla_wire_request(nabla, tcp_addr, &req, "FobClaimAttestationResponse")?;
            parse_fob_claim_attestation_response(&resp_body)
        },
    );
    // First OK wins; else the FIRST node's error verbatim (§2 legible errors).
    let mut first_err = None;
    for r in results {
        match r {
            Ok(att) => return Ok(att),
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    Err(first_err.unwrap_or_else(|| axiom_sdk_core::errors::SdkError::retryable(
        axiom_sdk_core::errors::ErrorCode::NetworkTimeout,
        "fetch_fob_claim_attestation: no Nabla node responded".to_string(),
    )))
}

/// §4.6 Pre-redeem cheque verification.
///
/// Queries Nabla nodes (sender's `nabla_hint` first if available, then
/// random picks), registers cheque claim, checks for sender ban, waits
/// Timer A (5s), re-checks, counts scars, checks maturity (Timer B).
///
/// **Quorum thresholds (asymmetric — YP §17.9.4.3):**
/// - **Negative signals** (`BANNED`, cheque-claim `CONFLICT`): **1-of-N**.
///   Any one Nabla node reporting the signal trips the gate. Fail-closed
///   bias — any concrete negative evidence stops the redeem.
/// - **Positive signals** (sender state known, registration_tick mature):
///   **2-of-N**. At least two responding nodes must agree before the
///   redeem proceeds. Strengthens the prior 1-of-N policy so a single
///   compromised or stale node cannot greenlight a redeem the rest of
///   the network hasn't yet observed.
/// - **Claim proof**: first valid OK still wins — the proof is signed
///   by a single Nabla writer's key, so the concept of "2 agreeing" doesn't
///   apply; the proof either verifies (Core CL5 anchor) or it doesn't.
///
/// **Node selection:** if `cheque_nabla_hint` is present (sender's
/// designated sticky Nabla node from `ValidatorCheque.nabla_hint`,
/// YPX-003 §2.16.5), the hint's address is tried FIRST — that node is
/// the one the sender's register actually landed at and is most likely
/// to have the state. The remaining slots are filled from the unified
/// `nabla_picker` to total **3 distinct addresses**. If the hint is
/// dead/unreachable the picker fills all 3 slots normally.
///
/// Returns: `{"status": "CLEAN"|"SCARRED"|"WAIT"|"REJECT", "scar_count": N, "reason": "..."}`
/// KI#34 — build the §4.6 consultation set per the receiver's
/// `NablaSelectionMode`. `hint` is the sender's `nabla_hint` address (already
/// trimmed / non-empty), used ONLY in `Default`. In `Secure` the "own" node is
/// one of the receiver's CONSTRUCTION-SEED Nablas (its own configured nodes,
/// never the sender's hint), so a malicious sender cannot steer the check at its
/// own fake node; `Random` trusts nothing pre-supplied. Downstream, 2-of-`cap`
/// agreement is still the trust signal — this only decides WHO is asked, never
/// blesses a node. Free fn so the policy is unit-testable with a test picker.
pub fn build_consultation_set(
    mode: crate::runtime::NablaSelectionMode,
    hint: Option<&str>,
    picker: &crate::nabla_picker::NablaPicker,
    cap: usize,
) -> Vec<String> {
    use crate::runtime::NablaSelectionMode;
    let mut pick: Vec<String> = Vec::new();
    // Secure + Random fully avoid the sender's hint (in the seed slot AND the
    // random fill); Default may include it.
    let avoid_hint = !matches!(mode, NablaSelectionMode::Default);

    match mode {
        NablaSelectionMode::Default => {
            if let Some(h) = hint {
                pick.push(h.to_string());
            }
        }
        NablaSelectionMode::Secure => {
            // 1 of the receiver's OWN seed nodes, never the sender's hint.
            let own = picker
                .pick_anchor()
                .filter(|a| Some(a.as_str()) != hint)
                .or_else(|| {
                    picker
                        .anchor_addrs()
                        .into_iter()
                        .find(|a| Some(a.as_str()) != hint)
                });
            if let Some(a) = own {
                pick.push(a);
            }
        }
        NablaSelectionMode::Random => {}
    }

    // Fill remaining slots with random picks — skip duplicates and (when
    // avoiding) the sender's hint. Over-draw so a few collisions still fill cap.
    for addr in picker.pick_n(cap + 4) {
        if pick.len() >= cap {
            break;
        }
        if pick.iter().any(|a| a == &addr) {
            continue;
        }
        if avoid_hint && Some(addr.as_str()) == hint {
            continue;
        }
        pick.push(addr);
    }
    pick
}

/// §4.6 verdict of [`verify_cheque`] — the typed result (KI#242: it was a
/// `serde_json::Value` assembled with `json!`). The Serialize keys are the ones
/// that Value carried, so the Python / FFI surfaces that `serde_json` it at THEIR
/// boundary emit the same object: `claim_proof_b64` and `sender_registered` are
/// present only on the outcomes that used to carry them.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ChequeVerdict {
    pub status: ChequeVerdictStatus,
    pub scar_count: u32,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_proof_b64: Option<String>,
    /// YPX-010 §14 — set (to the fail-closed readiness bit) on CLEAN / SCARRED.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_registered: Option<bool>,
}

/// The four §4.6 outcomes, serialized as the UPPERCASE strings the untyped
/// result used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ChequeVerdictStatus { Clean, Scarred, Wait, Reject }

impl ChequeVerdict {
    fn new(status: ChequeVerdictStatus, scar_count: u32, reason: impl Into<String>) -> Self {
        ChequeVerdict { status, scar_count, reason: reason.into(), claim_proof_b64: None, sender_registered: None }
    }
    fn wait(reason: impl Into<String>) -> Self { Self::new(ChequeVerdictStatus::Wait, 0, reason) }
    fn reject(reason: impl Into<String>) -> Self { Self::new(ChequeVerdictStatus::Reject, 0, reason) }
}

/// §4.6 FAIL-CLOSED negative signal (1-of-N). If ANY consulted node reports the
/// sender wallet as `BANNED` / `FROZEN` / `TAINTED`, the receiver HARD-BLOCKS the
/// redeem (returns a REJECT result). One honest detector beats any number of
/// substrate-blind nodes serving a fork as NORMAL — the KI#34 (T2.6) defense: the
/// receiver is fail-closed, not optimistic, and consults EQUAL nodes it chose
/// (Secure/Random), so the attacker must eclipse the WHOLE consultation, not just
/// land 2 blind nodes in it. No node is trusted — a frozen verdict can only be
/// WITHHELD by a hostile node, never forged onto an honest sender (an honest
/// sender's wallet is never Frozen/Banned/Tainted).
///
/// CASING: the Nabla node emits `wallet_status` UPPERCASE ("BANNED"/"FROZEN"/
/// "TAINTED"/"NORMAL" — `nabla_node.rs` query handler). The prior inline check
/// matched PascalCase "Banned" and therefore NEVER FIRED — the §4.6 BANNED gate was
/// silently dead until this fix.
fn fail_closed_negative_signal(
    responses: &[axiom_core_logic::wire_client::QueryWalletStateResponse],
    where_suffix: &str,
) -> Option<ChequeVerdict> {
    // Adversary simulation (test-only feature, default OFF): a rewritten SDK simply
    // does not ask. Everything after this point must hold without the warning.
    #[cfg(feature = "adversary-sim")]
    if std::env::var("AXIOM_ADVERSARY_SKIP_BAN_PRECHECK").as_deref() == Ok("1") {
        eprintln!("[ADVERSARY-SIM] §4.6 BANNED/FROZEN warning SKIPPED{where_suffix} — \
                   behaving like a rewritten SDK; the protocol must hold without it");
        return None;
    }
    for r in responses {
        match r.wallet_status.as_str() {
            "BANNED" => {
                return Some(ChequeVerdict::reject(format!("sender BANNED{where_suffix}")));
            }
            "FROZEN" | "TAINTED" => {
                return Some(ChequeVerdict::reject(format!(
                    "sender FROZEN/TAINTED{where_suffix} — a consulted Nabla detected a \
                     fork/dispute (KI#34 fail-closed)"
                )));
            }
            _ => {}
        }
    }
    None
}

/// §4.6 FAIL-CLOSED EXPANSION — "the receiver can always ask other Nabla".
///
/// Before accepting a redeem, widen the negative-signal search to MORE of the
/// receiver's OWN equal nodes (random `pick_n`, beyond the initial pick_set). A
/// detector (BANNED/FROZEN/TAINTED) ANYWHERE in the wider set blocks the accept.
/// This is the KI#34 (T2.6) lever: the attacker now has to keep EVERY node the
/// receiver might ask blind (full eclipse), not just land 2 blind nodes in the
/// first 3 picked. No node is special or trusted — these are equal nodes the
/// receiver chose, queried only for the (un-forgeable, withhold-only) negative
/// signal. Bounded by `extra_cap` to keep §4.6 cost sane. Returns a REJECT result
/// if a detector is found in the widened set, else None (proceed to the positive
/// quorum).
fn widen_for_detectors<N: NablaTransport>(
    nabla: &N,
    picker: &crate::nabla_picker::NablaPicker,
    already: &[String],
    wallet_pk_hex: &str,
    extra_cap: usize,
) -> Option<ChequeVerdict> {
    if extra_cap == 0 {
        return None;
    }
    let mut extra: Vec<String> = Vec::new();
    for addr in picker.pick_n(extra_cap + already.len() + 4) {
        if extra.len() >= extra_cap {
            break;
        }
        if already.contains(&addr) || extra.contains(&addr) {
            continue;
        }
        extra.push(addr);
    }
    let responses: Vec<axiom_core_logic::wire_client::QueryWalletStateResponse> = extra
        .iter()
        .filter_map(|a| {
            let r = query_wallet_state(nabla, a, wallet_pk_hex);
            if r.is_some() { picker.mark_alive(a); } else { picker.mark_dead(a); }
            r
        })
        .collect();
    fail_closed_negative_signal(&responses, " (widened consultation)")
}

pub fn verify_cheque<N: NablaTransport>(
    nabla: &N,
    nabla_addresses: &[String],
    sender_wallet_pk: &[u8],
    cheque_txid_hex: &str,
    // The RECEIVER's own identity — the claim below registers under its class
    // and, since YPX-022 §2.1.2a (KI#205), is SIGNED by its key over its
    // address; `claimant.wallet_address` is the address the cheque names.
    claimant: &axiom_sdk_core::redeem::ChequeClaimant<'_>,
    fact_chain_scar_count: u32,
    cheque_nabla_hint: Option<&axiom_core_logic::types::NablaHint>,
) -> ChequeVerdict {
    let claimant_wallet_id = claimant.wallet_address;
    const TICK_INTERVAL_SECS: u64 = 5;
    const TIMER_A_WAIT_SECS: u64 = TICK_INTERVAL_SECS;
    const MATURITY_TICKS_MIN: u64 = 5;
    /// 2-of-N quorum for positive signals (sender state known, maturity).
    /// Lifted from 1-of-N per KI#7 v2 to defend against a single
    /// compromised / stale node greenlighting a redeem.
    const POSITIVE_QUORUM: usize = 2;

    if nabla_addresses.is_empty() {
        return ChequeVerdict::wait("no Nabla nodes");
    }
    // YP §16.14.12 v2.19.0 (KI#149) / §17.3.1.4 (KI#150): the claim registers
    // under the claimant's STATE CLASS (3 online, 0 Ark), derived from its
    // address — never a literal. Fail closed: no tier, no claim.
    let claimant_k_tier = match axiom_sdk_core::wallet_id_state_class_k(claimant_wallet_id) {
        Some(k) => k,
        None => return ChequeVerdict::reject("claimant wallet id decodes no tier"),
    };

    let wallet_pk_hex = hex::encode(sender_wallet_pk);

    let _ = nabla_addresses;
    let picker = &crate::runtime::runtime().nabla_picker;

    // ── Pick set: KI#34 receiver-CHOICE selection (Default / Secure / Random) ──
    // Which Nablas check an incoming payment is the receiver's call, not a
    // protocol gate — a double-spend is always caught with zero economic damage;
    // only this receiver can take a temporary hit. See WI2/WI5 in
    // AXIOM_DESIGN_KI34_Closure.md + feedback_doublespend_caught_receiver_choice.
    let hint_addr = cheque_nabla_hint
        .map(|h| h.address.trim().to_string())
        .filter(|a| !a.is_empty());
    let pick_set = build_consultation_set(
        crate::runtime::get_nabla_selection_mode(),
        hint_addr.as_deref(),
        picker,
        3,
    );

    if pick_set.is_empty() {
        return ChequeVerdict::wait("no Nabla nodes");
    }
    // No more http_addrs derivation — query_wallet_state is TCP CBOR
    // post-migration. `register_cheque_claim` (below) was already
    // TCP-only, so this routine is now fully TCP end-to-end.

    // ── Step 3: Query sender state on the picked nodes ───────
    let mut responses_1 = Vec::new();
    for tcp_addr in pick_set.iter() {
        match query_wallet_state(nabla, tcp_addr, &wallet_pk_hex) {
            Some(r) => {
                picker.mark_alive(tcp_addr);
                responses_1.push(r);
            }
            None => {
                // query_wallet_state returns None on either connect failure
                // or parse failure; we treat both as "node unreliable".
                picker.mark_dead(tcp_addr);
            }
        }
    }

    if responses_1.is_empty() {
        return ChequeVerdict::wait("all Nabla nodes unreachable");
    }

    // ── FAIL-CLOSED negative signal (1-of-N): any consulted node reporting the
    //    sender as Banned/Frozen/Tainted HARD-BLOCKS the redeem ──────────────
    // KI#34 (T2.6): the HAL-revival race is won by a forged head reaching a clean
    // 2-of-N *optimistic* confirmation on substrate-blind nodes before the freeze
    // propagates. The receiver's defense is to be FAIL-CLOSED, not optimistic: a
    // SINGLE consulted node that has detected the fork (check-3 froze the wallet)
    // is sufficient to refuse — one honest detector beats any number of blind
    // nodes serving the fork as NORMAL. This is why "the receiver can always ask
    // other Nabla": it consults EQUAL nodes (Secure/Random selection) and blocks on
    // ANY dissent, so the attacker must eclipse the receiver's WHOLE self-chosen
    // consultation (the bounded eclipse vector), not just land 2 blind nodes in it.
    // No node is trusted — a frozen verdict is a negative signal a hostile node can
    // only WITHHOLD, never forge onto an honest sender (an honest sender's wallet is
    // never Frozen/Banned). Fail-closed favours safety: a false freeze just makes the
    // sender re-issue; accepting forged value is unrecoverable.
    if let Some(reject) = fail_closed_negative_signal(&responses_1, "") {
        return reject;
    }

    // Register cheque claim on the same 3 nodes via TCP CBOR
    // (CLAUDE.md §8). Counts CONFLICT responses — anything else
    // (OK / CONFIRMED / network error / decode error) is treated
    // as "not a conflict" so a single unreachable node doesn't
    // block the verify path.
    let cheque_id_bytes = hex::decode(cheque_txid_hex).unwrap_or_default();
    let mut claim_conflicts = 0;
    // The first OK response is captured here; redeem CL5 requires it
    // (Core verifies the signature and NBC trust chain).  Stored as the
    // CBOR-encoded `ChequeClaimProof`, base64'd for JSON-friendly
    // round-trip through the verify_result map.
    // YPX-010 §14 — readiness travels with the claim. Fail closed: this stays
    // false unless a node explicitly tells us the sender's tx IS registered.
    let mut sender_registered = false;
    let mut claim_proof_b64: Option<String> = None;
    // ⚠ SEMANTIC CHANGE 2026-09-25 (KI#205, YPX-022 §2.1.2a) — read before
    // "fixing" either side. Until this build the claim this loop registered
    // carried `client_pk: sender_wallet_pk` — the SENDER's key — on purpose:
    // Core CL5 Step 3.5b documents it as the "legacy semantic" and explicitly
    // does NOT bind the proof's `client_pk` to `receiver_pk` because of it
    // (`core/logic/src/modes.rs`, the NB above the claim_sig check); the
    // asymmetry was also what turned the soak's replay redeem into a claim
    // CONFLICT (attacker claims under receiver_pk, hits the sender_pk entry).
    // An AUTHENTICATED claim cannot keep that: `claim_sig` is verified by
    // Nabla AND by Core under the proof's own `client_pk`, and the address it
    // binds is the claimant's, so `client_pk` MUST now be the RECEIVER's key —
    // the one that signs. The ONE builder makes a sender-keyed claim
    // unbuildable here; a replay claim from another key is now refused by
    // signature (CLAIM_UNAUTHENTICATED), not by CONFLICT. The proof this loop
    // captures is the one the redeem ships to CL5 (`claim_proof_b64`).
    let signed_claim = if cheque_id_bytes.len() == 32 {
        let cheque_id: [u8; 32] = cheque_id_bytes
            .as_slice()
            .try_into()
            .expect("cheque_id_bytes len-checked == 32 above");
        // §14 — the class is the claimant's, derived above.
        axiom_sdk_core::redeem::build_signed_cheque_claim(claimant, cheque_id, claimant_k_tier).ok()
    } else {
        None
    };
    if let Some(signed) = signed_claim {
        for tcp_addr in &pick_set {
            let req = axiom_core_logic::nabla_wire::WireMessage::RegisterChequeClaimRequest(
                signed.clone(),
            );
            if let Ok(resp_body) = nabla_wire_request(
                nabla, tcp_addr,
                &req,
                "RegisterChequeClaimResponse",
            ) {
                let resp_map = match resp_body.as_map() {
                    Some(m) => m,
                    None => continue,
                };
                let lookup = |key: &str| -> Option<&ciborium::Value> {
                    resp_map.iter().find(|(k, _)| k.as_text() == Some(key))
                        .map(|(_, v)| v)
                };
                let status = lookup("status").and_then(|v| v.as_text()).unwrap_or("");
                if status == "CONFLICT" {
                    claim_conflicts += 1;
                    continue;
                }
                // Capture readiness BEFORE the status filter: a CONFLICT or
                // non-OK answer still tells us whether the sender registered,
                // and a receiver deciding what to redeem wants that either way.
                if let Some(ciborium::Value::Bool(b)) = lookup("sender_registered") {
                    if *b { sender_registered = true; }
                }
                if status != "OK" {
                    continue;
                }
                // OK response — deserialize the `proof` sub-value
                // directly into the Core type both sides share
                // (type-unification refactor 2026-05-14).  First OK
                // proof wins; subsequent OKs are skipped.
                if claim_proof_b64.is_some() { continue; }
                let proof_val = match lookup("proof") {
                    Some(v) if !v.is_null() => v,
                    _ => continue,
                };
                let mut buf = Vec::new();
                if ciborium::into_writer(proof_val, &mut buf).is_err() {
                    continue;
                }
                let proof: axiom_core_logic::types::ChequeClaimProof =
                    match ciborium::from_reader(buf.as_slice()) {
                        Ok(p) => p,
                        Err(_) => continue,
                    };
                let mut proof_buf = Vec::new();
                if ciborium::into_writer(&proof, &mut proof_buf).is_ok() {
                    use base64::Engine;
                    claim_proof_b64 = Some(
                        base64::engine::general_purpose::STANDARD.encode(&proof_buf),
                    );
                }
            }
        }
    }
    if claim_conflicts > 0 {
        return ChequeVerdict::wait(format!("cheque claim CONFLICT on {}/3 nodes", claim_conflicts));
    }

    // ── Sender state agreement (positive signal — 2-of-N) ───
    //
    // Each responding node reports a `current_state` for the sender.
    // Group identical non-zero states and find the most common. We
    // require at least POSITIVE_QUORUM=2 nodes agreeing on the same
    // non-zero state before trusting "sender is known to Nabla."
    //
    // A 1-of-N policy (the prior implementation) trusted the first
    // valid response. That made a single lying/stale node sufficient
    // to greenlight the redeem. Under 2-of-N a rogue node alone
    // cannot certify a state Nabla hasn't broadly accepted.
    //
    // Tradeoff: legitimate redeems where only 1 node has seen the
    // sender's register (lost-ACK + slow gossip) now WAIT for one
    // Timer A cycle to give gossip time to converge. The Nabla
    // idempotent retry path + supplemental registration design
    // (YP §17.9.4.3) keeps this window short in practice.
    // KI#242: `current_state` is read from the typed answer (the `Value` walk
    // this replaced also accepted a hex STRING; the node sends `Vec<u8>`).
    //
    // ⚠ READ BEFORE "FIXING" (KI#242 rewrite, 2026-10-02 — behaviour PRESERVED,
    // not endorsed): a NOT_FOUND answer carries `current_state: []`
    // (`nabla_node.rs` query handler), and `[]` is not the 32-zero sentinel, so
    // NOT_FOUND answers DO form a "state group" here — exactly as the JSON walk
    // did (it only mapped a MISSING key to zeros). All-NOT_FOUND therefore reaches
    // the maturity step and ends SCARRED (with the claim proof attached) rather
    // than WAIT ("sender not registered yet"). Excluding `[]` would turn a
    // never-registering sender's cheque into a redeem that can never capture its
    // claim proof (WAIT carries none) — contrary to "reported, not enforced"
    // below. Changing it is a ruling, not a refactor.
    let zero_state = vec![0u8; 32];
    let mut state_groups: std::collections::HashMap<Vec<u8>, usize> = std::collections::HashMap::new();
    for r in &responses_1 {
        if r.current_state != zero_state {
            *state_groups.entry(r.current_state.clone()).or_insert(0) += 1;
        }
    }
    let majority_state = state_groups.iter()
        .max_by_key(|&(_, count)| count)
        .map(|(s, c)| (s.clone(), *c));

    match majority_state {
        None => {
            return ChequeVerdict::wait(
                "sender not registered yet — no node has state (waiting for propagation)");
        }
        Some((_, count)) if count < POSITIVE_QUORUM => {
            return ChequeVerdict::wait(format!(
                "sender state agreement insufficient — only {}/{} nodes report a known state \
                 (need {} for positive quorum, waiting for propagation)",
                count, responses_1.len(), POSITIVE_QUORUM,
            ));
        }
        Some(_) => {} // ≥ POSITIVE_QUORUM agree — proceed
    }

    // ── Step 4: Timer A — wait 1 TARDIS tick ─────────────────
    std::thread::sleep(std::time::Duration::from_secs(TIMER_A_WAIT_SECS));

    // ── Step 5: Second query (same nodes per YPX-002 §4) ─────
    let mut responses_2 = Vec::new();
    for tcp_addr in &pick_set {
        if let Some(r) = query_wallet_state(nabla, tcp_addr, &wallet_pk_hex) {
            responses_2.push(r);
        }
    }
    picker.maybe_persist();

    if let Some(reject) = fail_closed_negative_signal(&responses_2, " on second check") {
        return reject;
    }

    // ── FAIL-CLOSED EXPANSION (KI#34 T2.6): before any positive accept, widen the
    //    detector search to MORE of the receiver's equal nodes. "Always ask other
    //    Nabla": a single detector anywhere blocks the accept, so the attacker must
    //    eclipse the receiver's WHOLE expandable consultation, not just the first
    //    pick_set. extra_cap=5 keeps the cost bounded (~one more query wave). ──
    if let Some(reject) = widen_for_detectors(nabla, picker, &pick_set, &wallet_pk_hex, 5) {
        return reject;
    }

    // ── Step 7: Maturity check (Timer B, positive signal — 2-of-N) ──
    //
    // Each responding node reports a `registration_tick`. We count
    // how many agree the registration is at least MATURITY_TICKS_MIN
    // ticks old. Need POSITIVE_QUORUM=2 to certify maturity. The
    // previous implementation took the FIRST node's registration_tick
    // alone — a stale node reporting an old tick could prematurely
    // certify maturity. 2-of-N defends against that.
    //
    // We use the second wave (responses_2) so the maturity threshold
    // is checked against state Nabla nodes have STABILIZED on after
    // Timer A — same propagation-aware semantics as before, applied
    // across the quorum.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
    let mature_count = responses_2.iter()
        .map(|r| r.registration_tick)
        .filter(|&tick| tick > 0 && now.saturating_sub(tick) / TICK_INTERVAL_SECS >= MATURITY_TICKS_MIN)
        .count();
    // Fall back to responses_1 for nodes that didn't answer the second
    // wave — preserves the existing "use whatever we have" semantics
    // when the second poll loses nodes to transient connectivity.
    let mature_count_fallback = responses_1.iter()
        .map(|r| r.registration_tick)
        .filter(|&tick| tick > 0 && now.saturating_sub(tick) / TICK_INTERVAL_SECS >= MATURITY_TICKS_MIN)
        .count();
    let effective_mature_count = mature_count.max(mature_count_fallback);

    // Pick the registration_tick we'll report in messages — use the
    // most-common one from responses_1 for stable diagnostics. This
    // mirrors the prior implementation's "responses_1[0].registration_tick"
    // but agnostic to which node responded first.
    let registration_tick = responses_1.iter()
        .map(|r| r.registration_tick).find(|&t| t > 0)
        .unwrap_or(0);

    // Build the verdict, attaching the captured claim_proof_b64
    // (if any) so the redeem flow can lift it into its CL5 payload.
    let with_proof = |status: ChequeVerdictStatus, reason: String| -> ChequeVerdict {
        let mut v = ChequeVerdict::new(status, fact_chain_scar_count, reason);
        v.claim_proof_b64 = claim_proof_b64.clone();
        // YPX-010 §14 — surface per-txid readiness on EVERY outcome.
        //
        // Distinct from the sender-state quorum above: that asks "does any node
        // know this sender at all?", this asks "is THIS cheque's transaction
        // registered?". A sender can be well known and this particular send
        // still unregistered, which is precisely the cheque that produces a
        // link the receiver can never register.
        //
        // Reported, not enforced — Core allows scarred money and leaves the
        // choice to the receiver. A wallet holding a backlog should skip these;
        // a wallet redeeming one cheque from a trusted party may proceed.
        v.sender_registered = Some(sender_registered);
        v
    };

    // 2-of-N maturity quorum check.
    if effective_mature_count >= POSITIVE_QUORUM {
        return with_proof(ChequeVerdictStatus::Clean, "ok".to_string());
    }

    // Below quorum — distinguish "we have data but it's immature" from
    // "we have no data at all". Both end as SCARRED under the
    // RequireConfirmed acceptance policy; under AcceptScarred the
    // caller proceeds with a scarred link.
    if registration_tick > 0 {
        let age_secs = now.saturating_sub(registration_tick);
        let age_ticks = age_secs / TICK_INTERVAL_SECS;
        let remaining = if age_ticks < MATURITY_TICKS_MIN {
            (MATURITY_TICKS_MIN - age_ticks) * TICK_INTERVAL_SECS
        } else {
            0
        };
        return with_proof(ChequeVerdictStatus::Scarred, format!(
            "maturity quorum insufficient — {}/{} nodes report mature \
             (need {}); ~{}s until any single node reaches maturity",
            effective_mature_count, responses_2.len().max(responses_1.len()),
            POSITIVE_QUORUM, remaining,
        ));
    }

    with_proof(ChequeVerdictStatus::Scarred,
               "no registration_tick from any node — maturity unknown".to_string())
}

/// Query a single Nabla node for wallet state. Closes the 6th of 7
/// grandfathered HTTP sites from CLAUDE.md §8 — pre-migration this
/// issued `GET /query?wallet_pk=<hex>` against the Nabla HTTP port;
/// now it sends `WireMessage::QueryWalletStateRequest { wallet_pk:
/// [u8;32] }` over TCP and decodes the `QueryWalletStateResponse`
/// variant directly.
///
/// `tcp_addr` is the picker's TCP address (e.g. "axiom-dev.mooo.com:7300"),
/// not the HTTP-derived form. The CBOR body decodes straight into the Core
/// type the node serializes ([`QueryWalletStateResponse`]).
///
/// ⚠ KI#242 (2026-10-02): this WAS `cbor_to_json(&resp_body)` → `Value`, read
/// by key. That second codec silently DROPPED any map entry whose value it
/// could not convert (a tag, a float) and any non-text key — a `wallet_status`
/// arriving tagged vanished and read as "absent", i.e. NOT fail-closed. The
/// typed decode either yields the field or refuses the answer
/// (`ki242_tagged_wallet_status_is_not_dropped`).
///
/// [`QueryWalletStateResponse`]: axiom_core_logic::wire_client::QueryWalletStateResponse
fn query_wallet_state<N: NablaTransport>(
    nabla: &N,
    tcp_addr: &str,
    wallet_pk_hex: &str,
) -> Option<axiom_core_logic::wire_client::QueryWalletStateResponse> {
    let wallet_pk_bytes = hex::decode(wallet_pk_hex).ok()?;
    if wallet_pk_bytes.len() != 32 {
        return None;
    }
    let wallet_pk: [u8; 32] = wallet_pk_bytes
        .as_slice()
        .try_into()
        .expect("wallet_pk_bytes len-checked == 32 above");
    let req = axiom_core_logic::nabla_wire::WireMessage::QueryWalletStateRequest(
        axiom_core_logic::wire_client::QueryWalletStateRequest { wallet_pk },
    );
    let resp_body = nabla_wire_request(
        nabla, tcp_addr,
        &req,
        "QueryWalletStateResponse",
    ).ok()?;
    decode_wallet_state_answer(&resp_body)
}

/// The ONE decode of a `QueryWalletStateResponse` body (the unit-test seam).
fn decode_wallet_state_answer(
    body: &ciborium::Value,
) -> Option<axiom_core_logic::wire_client::QueryWalletStateResponse> {
    body.deserialized().ok()
}

// ── Internal helpers ───────────────────────────────────────────

/// Build the typed `RegisterReceipt` Nabla's FactConfirm path
/// deserializes. The narrow `axiom_core_logic::wire_client::
/// RegisterReceipt` carries only `tick`, `consumed_state_id`,
/// `produced_state_id`, and the k=3 `signatures` — Nabla's
/// FactConfirm deserialize never reads amount / program_digest /
/// execution_proof / proof_type, so those are dropped here.
///
/// Nabla's k=3 receipt expects each signature to be the Ed25519 sig
/// over `wallet_id || consumed || produced || tick_le` (see
/// nabla/src/crypto.rs::receipt_sign_payload). The SDK's input
/// `witness_sigs` are Core's WitnessSig CBOR maps, which carry:
///   - signature          → Ed25519 over commitment_hash (consensus)
///   - fact_signature     → Dilithium over FACT commitment (audit)
///   - receipt_signature  → Ed25519 over receipt_sign_payload (Nabla)
///
/// We extract THIS receipt_signature for the Nabla register receipt.
/// The other sigs are correct for their layers but Nabla rejects
/// them as "invalid k=3 receipt: signature verification failed".
///
/// Bytes-OR-Array extraction mirrors the (now private) witness extractor
/// behind `axiom_core_logic::nabla_wire::K3Receipt::from_witness_values_with_fees`.
fn build_k3_receipt(
    old_state: &[u8],
    new_state: &[u8],
    witness_sigs: &[ciborium::Value],
) -> axiom_core_logic::wire_client::RegisterReceipt {
    use axiom_core_logic::wire_client::{RegisterReceipt, RegisterReceiptSig};
    use ciborium::Value;

    let signatures: Vec<RegisterReceiptSig> = witness_sigs
        .iter()
        .filter_map(|ws| {
            let map = ws.as_map()?;
            let get = |k: &str| -> Option<&Value> {
                map.iter().find(|(kk, _)| kk.as_text() == Some(k)).map(|(_, v)| v)
            };
            let validator_pk = match get("validator_pk")? {
                Value::Bytes(b) => {
                    let mut arr = [0u8; 32];
                    let n = b.len().min(32);
                    arr[..n].copy_from_slice(&b[..n]);
                    arr
                }
                Value::Array(a) => {
                    let mut arr = [0u8; 32];
                    for (i, v) in a.iter().take(32).enumerate() {
                        if let Some(n) = v.as_integer() {
                            if let Ok(b) = u8::try_from(i128::from(n)) {
                                arr[i] = b;
                            }
                        }
                    }
                    arr
                }
                _ => return None,
            };
            // Pull `receipt_signature` out of the WitnessSig — that's
            // the Ed25519 sig over Nabla's receipt_sign_payload.
            let signature = match get("receipt_signature")? {
                Value::Bytes(b) => b.clone(),
                Value::Array(a) => a
                    .iter()
                    .filter_map(|v| v.as_integer().and_then(|i| u8::try_from(i128::from(i)).ok()))
                    .collect(),
                _ => return None,
            };
            Some(RegisterReceiptSig { validator_pk, signature })
        })
        .collect();

    let consumed_state_id: [u8; 32] = old_state.try_into().unwrap_or([0u8; 32]);
    let produced_state_id: [u8; 32] = new_state.try_into().unwrap_or([0u8; 32]);

    RegisterReceipt {
        tick: 0,
        consumed_state_id,
        produced_state_id,
        signatures,
    }
}

/// Pre-flight reachability check for Nabla TCP CBOR endpoints.
///
/// Sends a read-only `Query` message for the wallet's own public key
/// to each address in `nabla_tcp_addresses` until one responds. Returns
/// `true` if at least one node:
///   - Accepts the TCP connection
///   - Speaks the CBOR wire protocol (response decodes as a Map)
///
/// The query is idempotent and doesn't mutate any state — it just asks
/// Nabla what it has stored for this wallet_id. A response (even a
/// "not found" / empty response) proves the node is up and protocol-
/// compatible.
///
/// Used by `fund_genesis` as a fail-fast guard before kicking off the
/// witness round. Genesis claims that commit at validators but then
/// can't register with Nabla leave wallets in a permanent stuck state
/// (validator-committed state_id with no Nabla index entry). Catching
/// "no Nabla reachable" before the validator round means the wallet
/// stays at `wallet_seq=0` on failure and the user can simply retry —
/// no orphan state to recover from.
pub fn verify_nabla_reachable<N: NablaTransport>(
    nabla: &N,
    nabla_tcp_addresses: &[String],
    wallet_pk: &[u8],
) -> bool {
    if nabla_tcp_addresses.is_empty() {
        return false;
    }

    // Build the typed `WireMessage::Query { wallet_id }` — externally
    // tagged, so `into_writer` produces the same `{"Query": {...}}`
    // envelope the hand-built `Value::Map` did. See Nabla
    // bin/nabla_node.rs for the matching handler.
    let wallet_id: [u8; 32] = match wallet_pk.try_into() {
        Ok(arr) => arr,
        Err(_) => return false,
    };
    let query = axiom_core_logic::nabla_wire::WireMessage::Query { wallet_id };
    let mut buf = Vec::new();
    if ciborium::into_writer(&query, &mut buf).is_err() {
        return false;
    }

    // Pre-flight reachability: we only need ONE node to respond to
    // prove the mesh is up. Pick from the unified picker (which gives
    // us its current alive list, randomly ordered); fall back to the
    // passed-in addresses if the picker is empty (e.g. setup() not yet
    // run — fund_genesis can be called pre-setup in some tests).
    let picked = crate::runtime::runtime().nabla_picker.pick_n(
        nabla_tcp_addresses.len().max(3),
    );
    let try_list: Vec<String> = if picked.is_empty() {
        nabla_tcp_addresses.to_vec()
    } else {
        picked
    };

    let picker = &crate::runtime::runtime().nabla_picker;
    for addr in &try_list {
        match nabla.send_recv(addr, &buf) {
            Ok(resp) => {
                // Any well-formed CBOR map response counts as proof
                // the node is up and speaking the protocol.
                if ciborium::from_reader::<ciborium::Value, _>(resp.as_slice()).is_ok() {
                    picker.mark_alive(addr);
                    return true;
                }
            }
            Err(_) => {
                picker.mark_dead(addr);
            }
        }
    }
    false
}


#[allow(clippy::too_many_arguments)]
// KI#46 — the client state-sig helpers live in ONE home:
// `axiom_sdk_core::state_sig` (shared with the machine-path builder; the
// nabla side mirrors them with pinned vectors — see that module's docs).
pub(crate) use axiom_sdk_core::state_sig::compute_client_state_payload;

fn build_register_message(
    wallet_pk: &[u8],
    // TIER-ENCODED wallet address ("email/hex10") — the Nabla SMT key
    // derives from THIS, not the pk (see `nabla_wallet_key`).
    wallet_address: &str,
    old_state: &[u8],
    new_state: &[u8],
    tx_hash: &[u8],
    witness_sigs: &[ciborium::Value],
    // TX amount — only consumed by Nabla's fee-cap check on fee-carrying
    // (redeem/genesis) registers; inert when fee_breakdown is empty.
    tx_amount: u64,
    // ONE txid domain / faithful receipts (2026-07-07, "Step 7"): the
    // canonical Lambda/Core Receipt for THIS transition. The K3Receipt ships
    // the REAL commitment inputs (state_hash, wallet_seq, commitment_hash,
    // epoch, fees, oods_flag, is_dev_class) so Nabla's commitment-chain verify
    // and `verify_seq_proof` can verify the k signatures.
    // ⚠ ForkSettlement wave 2a (2026-09-28): NOT optional any more. The `None`
    // arm shipped the legacy SKELETON K3Receipt (zeroed commitment inputs);
    // Nabla's door step 5b′ refuses every such register (its zero
    // commitment_hash reproduces no preimage and carries no witness quorum),
    // and the wire now refuses to even DECODE a receipt without those fields.
    // A caller that has no canonical receipt cannot register — it errors at its
    // own site (`registration.rs::complete_registration`, the sweep).
    canonical_receipt: &axiom_core_logic::types::Receipt,
    // ForkSettlement wave 2a — the leg (`Registration::preimage`).
    preimage: &axiom_core_logic::nabla_wire::LegPreimage,
    is_genesis_claim: bool,
    is_hal_reanchor: bool,
    is_recall: bool,
    claimant_wallet_id: String,
    is_dev_claim: bool,
    // YPX-001 §1.5.1a: Some(target) on a burn send's register.
    burn_target_tx_id: Option<[u8; 32]>,
    // KI#46 — the wallet's Ed25519 sig over `compute_client_state_payload`.
    // The flood/AE verify it against (bucket, new_state, tx_hash); an empty
    // sig with the non-zero pk below made every node drop the flood.
    client_state_sig: Vec<u8>,
    // §10.0 FOB fee-claim: Some ONLY on the claim tx's register (taken
    // one-shot from `wallet.fob_claim_pending` by the caller). Nabla
    // verify #1 gates the register on it and sweeps the pool on ACCEPT.
    fob_claim: Option<axiom_core_logic::types::FobClaimAttestation>,
    // §5.2.2c KI#132 — the three preimage fields of `compute_state_hash` a
    // Registration did not already carry. DECLARED, never trusted: Nabla
    // recomputes the hash and compares it to the k-signed `receipt.state_hash`.
    // They MUST be the same values the wallet committed for THIS transition, or
    // the honest wallet fails its own check.
    declared_balance: u64,
    declared_hibernation_until: u64,
    declared_wall_clock_lock: u64,
    declared_emission_claimed_epoch: u64, // §4.2a — the sixth §15 field, same rule as the lock
    declared_stake_floor_until: u64, // ValidatorJoin §6b.13 — the seventh §15 field, same rule
    declared_wallet_format: axiom_core_logic::types::WalletFormat, // §6b.13 — the format block
) -> Vec<u8> {
    use axiom_core_logic::nabla_wire::{DeedTransaction, Registration, WireMessage};

    // UMP-typed construction end-to-end (matches the machine path at
    // `sdk/core/src/machines/genesis_claim.rs::build_register_message`). Both
    // construct the K3Receipt via `k3_receipt_from_canonical` — which pulls
    // `receipt_signature` off each WitnessSig (the Ed25519 sig over Nabla's
    // receipt_sign_payload), NOT the consensus `signature`.

    // Faithful receipt: every commitment input comes from the canonical
    // Receipt the k validators actually signed. ONE builder (KI#38): this site
    // and the genesis_claim machine both hand-copied fields and both missed
    // `confidence_index` when P3.6 landed — every k=3 send shipped ci=None, so
    // seq proofs failed CARRIED-BUT-FAILED mesh-wide. Never copy fields here
    // again; extend `k3_receipt_from_canonical` instead. The SIGNED
    // `r.is_dev_class` lands through it (Rule R1: it agrees with the derived
    // `is_dev_claim` below for honest wallets; Nabla cross-checks).
    let receipt_typed = axiom_sdk_core::types::k3_receipt_from_canonical(
        old_state, new_state, witness_sigs, tx_amount, canonical_receipt,
    );

    // Option-C ruling (2026-07-19): `wallet_id` IS the pk — the signed
    // identity (`receipt_sign_payload` binds it) and the §10.4 ban key. The
    // single-keypair tier collision is solved by `k_tier` below: Nabla
    // buckets its sequential SMT by (pk, tier), so each tier keys its own
    // chain while the pair stays ONE banable identity.
    let wallet_id: [u8; 32] = wallet_pk.try_into().unwrap_or([0u8; 32]);
    // Fail-closed to Standard (3): a mangled own-address should never
    // invent a novel bucket.
    let k_tier: u8 = axiom_core_logic::wallet_id::extract_security_level(wallet_address)
        .map(|(k, _)| k)
        .unwrap_or(3);
    let old_state_arr: [u8; 32] = old_state.try_into().unwrap_or([0u8; 32]);
    let new_state_arr: [u8; 32] = new_state.try_into().unwrap_or([0u8; 32]);
    let tx_hash_arr: [u8; 32] = tx_hash.try_into().unwrap_or([0u8; 32]);

    let reg = Registration {
        declared_balance,
        declared_hibernation_until,
        declared_wall_clock_lock,
        declared_emission_claimed_epoch,
        declared_stake_floor_until, // §6b.13
        declared_wallet_format, // §6b.13
        wallet_id,
        k_tier,
        // §10.0: Some only on the claim tx's register (see param doc).
        fob_claim,
        old_state: old_state_arr,
        new_state: new_state_arr,
        tx_hash: tx_hash_arr,
        receipt: receipt_typed,
        // The registrant's REAL Ed25519 key. Was [0u8; 32] (the known
        // YPX-009 zero-pk gap) — harmless while the class defense bound
        // against `wallet_id` (then bytes-equal to the pk), FATAL once the
        // SMT key became tier-derived and the class anchor moved to
        // `client_pk` (every genesis claim rejected ClassSignalMismatch).
        client_pk: wallet_pk.try_into().unwrap_or([0u8; 32]),
        // KI#46: MUST be a real sig — "non-zero pk + empty sig" made the
        // gossip flood drop every SDK register mesh-wide for months
        // ("Gossip: invalid client sig … — dropping"), leaving entries only
        // on direct register targets while AE refused the proofless heads.
        client_sig: client_state_sig,
        is_genesis_claim,
        is_hal_reanchor,
        is_recall,
        // FACT class isolation: SDK passes BOTH the wallet_id string
        // and the derived class. Nabla cross-checks both at the
        // genesis-claim deduction site (defense in depth).
        claimant_wallet_id,
        is_dev_claim,
        burn_target_tx_id, // §1.5.1a — Some only on the burn send's register
        preimage: preimage.clone(), // ForkSettlement wave 2a — door step 5b′ recomputes it
    };

    let deed_tx = DeedTransaction {
        sender_wallet_id: wallet_id,
        receiver_wallet_id: [0xDE; 32],
        amount: 1000,
        signature: vec![0xFF; 64],
    };

    let msg = WireMessage::Register(reg, deed_tx);
    let mut buf = Vec::new();
    ciborium::into_writer(&msg, &mut buf).expect("CBOR encode register");
    buf
}

fn get_fact_confirmation<N: NablaTransport>(
    nabla: &N,
    nabla_addresses: &[String],
    wallet_pk: &[u8],
    old_state: &[u8],
    new_state: &[u8],
    receipt: axiom_core_logic::wire_client::RegisterReceipt,
    _ack: &HashMap<String, ciborium::Value>,
    is_genesis_claim: bool,
    // §5.2.3 subsidy tier: 0 = not a stake claim, 2 = Foundation, 3 = Community.
    stake_claim_tier: u8,
    // Sticky Nabla (YPX-002 §3.2): the node whose Ack the register just
    // collected — its SMT provably holds (old→new), so its fact-confirm
    // signature binds without racing gossip. Tried first when Some.
    sticky_addr: Option<&str>,
) -> Option<ciborium::Value> {
    use ciborium::Value;

    // TCP-CBOR `WireMessage::FactConfirmRequest` (2026-05-15 migration —
    // CLAUDE.md Upcoming Task #3, closes the last grandfathered HTTP
    // site in axiom-sdk).  UMP Phase 2b: the request is the typed
    // `WireMessage::FactConfirmRequest(RegisterRequest { .. })` —
    // `into_writer` serializes it byte-identically to the hand-built
    // map, with the compiler enforcing field shapes.
    let wallet_pk_arr: [u8; 32] = wallet_pk.try_into().unwrap_or([0u8; 32]);
    let new_state_arr: [u8; 32] = new_state.try_into().unwrap_or([0u8; 32]);
    let old_state_arr: [u8; 32] = old_state.try_into().unwrap_or([0u8; 32]);
    let req = axiom_core_logic::nabla_wire::WireMessage::FactConfirmRequest(
        axiom_core_logic::wire_client::RegisterRequest {
            wallet_pk: wallet_pk_arr,
            new_state: new_state_arr,
            old_state: old_state_arr,
            supplemental: true,
            is_genesis_claim,
            // §5.2.3 — THIS is the leg that carries the subsidy tier. The pool
            // grant fires in Nabla's `fact_confirm_core`, the same handler that
            // grants the airdrop claim; the primary `Registration` only gossips
            // pool state afterwards. An earlier version of this line hardcoded
            // 0 with the comment "supplemental fact-confirm, never a subsidy
            // claim" — WRONG, and it would have made every claim a silent
            // no-op at the pool while the transaction itself succeeded.
            stake_claim_tier,
            receipt: Some(receipt),
        },
    );

    // Reader/writer skip semantics — mirror register_with_nabla above:
    //   1. Use the unified picker for address selection.
    //   2. status==REDIRECT (reader_redirect) → skip, do NOT count as a
    //      hard failure.  Readers are common (TARDIS sub/sub-sub tier);
    //      counting them toward the cap silently scars every link in a
    //      reader-dominated mesh.
    //   3. Cap hard failures (network error, non-matching variant /
    //      non-success response) at 3 — same as the TCP register path.
    //
    // Soak s2r46713 (pre-HTTP-fix) hit the reader-redirect bug: 142
    // successful TCP registrations but 0 links with nabla_confirmation,
    // every chain links==scars, hitting operator max_fact_links=16
    // within 30m.  Preserved here verbatim for the TCP migration.
    let _ = nabla_addresses;
    let picker = &crate::runtime::runtime().nabla_picker;
    let mut owned_addrs: Vec<String> = picker.pick_n(picker.alive_snapshot().len().max(3));
    if let Some(sticky) = sticky_addr {
        if let Some(pos) = owned_addrs.iter().position(|a| a == sticky) {
            owned_addrs.swap(0, pos);
        } else {
            owned_addrs.insert(0, sticky.to_string());
        }
    }
    // adversary-sim: the fact-confirm goes to the pinned door too (see `adversary_pinned_door`).
    #[cfg(feature = "adversary-sim")]
    if let Some(door) = adversary_pinned_door() {
        owned_addrs = vec![door];
    }

    let mut hard_failures = 0;
    let max_hard_failures = 3;
    for addr in &owned_addrs {
        if hard_failures >= max_hard_failures {
            break;
        }
        match nabla_wire_request(
            nabla, addr,
            &req,
            "FactConfirmResponse",
        ) {
            Ok(val) => {
                let map = match val.as_map() {
                    Some(m) => m,
                    None => {
                        hard_failures += 1;
                        picker.mark_dead(addr);
                        continue;
                    }
                };
                let get = |k: &str| map.iter().find(|(kk, _)| kk.as_text() == Some(k)).map(|(_, v)| v);
                if get("status").and_then(|v| v.as_text()) == Some("REDIRECT") {
                    picker.mark_alive(addr);
                    continue;
                }
                // Bytes vs Array tolerance: Nabla emits these fields
                // via serde (Vec<u8> → CBOR Array of ints by default),
                // but the in-Value byte-empty check is the same as the
                // HTTP path used to do — match "non-null && non-empty".
                let has_sig = match get("nabla_signature") {
                    Some(Value::Bytes(b)) => !b.is_empty(),
                    Some(Value::Array(a)) => !a.is_empty(),
                    _ => false,
                };
                let has_pk = match get("nabla_node_pk") {
                    Some(Value::Bytes(b)) => !b.is_empty(),
                    Some(Value::Array(a)) => !a.is_empty(),
                    _ => false,
                };
                if has_sig && has_pk {
                    picker.mark_alive(addr);
                    picker.maybe_persist();
                    return Some(val);
                }
                hard_failures += 1;
                picker.mark_dead(addr);
            }
            Err(_) => {
                // Mismatch / Rejected / network — all count as hard.
                // nabla_wire_request maps non-matching variants
                // (FactConfirmMismatch / FactConfirmRejected) to Err
                // with the reason extracted; the caller's picker
                // semantics treat those the same as HTTP 4xx used to.
                hard_failures += 1;
                picker.mark_dead(addr);
            }
        }
    }
    picker.maybe_persist();
    None
}

/// Read the last FACT link's `tx_id` from a wallet's stored fact_chain.
/// Used when adding a `PendingRegistration` entry — the registration
/// retry needs to know which link to apply its nabla_confirmation to,
/// and that's always the most recently appended link (the one whose
/// register just failed).
///
/// Returns `None` if the chain bytes don't deserialize, the links array
/// is empty, or the last link doesn't have a `tx_id` field.
///
/// Accepts both Value::Bytes and Value::Array(integers) for the tx_id
/// encoding — same forgiving pattern as the link finder.
pub(crate) fn extract_last_link_tx_id(fc_bytes: &[u8]) -> Option<Vec<u8>> {
    use ciborium::Value;
    let top = ciborium::from_reader::<Value, _>(fc_bytes).ok()?;
    let pairs = top.as_map()?;
    let links = pairs.iter()
        .find(|(k, _)| k.as_text() == Some("links"))
        .and_then(|(_, v)| v.as_array())?;
    let last = links.last()?;
    let link_pairs = last.as_map()?;
    let tx_id_val = link_pairs.iter()
        .find(|(k, _)| k.as_text() == Some("tx_id"))
        .map(|(_, v)| v)?;
    match tx_id_val {
        Value::Bytes(b) => Some(b.clone()),
        Value::Array(arr) => Some(arr.iter()
            .filter_map(|item| item.as_integer()
                .and_then(|i| u8::try_from(i128::from(i)).ok()))
            .collect()),
        _ => None,
    }
}

/// Pure-bytes core of `apply_nabla_confirmation_to_link_by_txid`:
/// decodes the FACT chain CBOR, finds the link with matching `tx_id`,
/// replaces its `nabla_confirmation` in-place (or appends the key if
/// missing), re-encodes the chain. Returns `Some(new_chain_bytes)` if
/// a matching link was found, `None` otherwise (no link matched, or
/// the input wasn't a well-formed FACT chain CBOR).
///
/// Decoupled from `Wallet` so it's unit-testable without the wallet's
/// Storage/Platform generics. Wallet-level wrapper is below.
fn apply_conf_to_link_by_txid_bytes(
    fc_bytes: &[u8],
    txid: &[u8],
    confirmation: &ciborium::Value,
) -> Option<Vec<u8>> {
    use ciborium::Value;

    let mut pairs = match ciborium::from_reader::<Value, _>(fc_bytes) {
        Ok(Value::Map(p)) => p,
        _ => return None,
    };

    let mut updated = false;
    for (k, v) in pairs.iter_mut() {
        if k.as_text() != Some("links") {
            continue;
        }
        let Value::Array(ref mut links) = v else { continue };
        for link in links.iter_mut() {
            let Value::Map(ref mut link_pairs) = link else { continue };
            // Find the link's tx_id field. Serde-CBOR encodes
            // `tx_id: [u8; 32]` as a byte string (Value::Bytes), but
            // legacy encoders may emit it as Value::Array of integers —
            // accept both, same forgiving pattern as `cbor_to_bytes`.
            let link_txid: Option<Vec<u8>> = link_pairs.iter()
                .find(|(lk, _)| lk.as_text() == Some("tx_id"))
                .and_then(|(_, lv)| match lv {
                    Value::Bytes(b) => Some(b.clone()),
                    Value::Array(arr) => Some(arr.iter()
                        .filter_map(|item| item.as_integer()
                            .and_then(|i| u8::try_from(i128::from(i)).ok()))
                        .collect()),
                    _ => None,
                });
            if link_txid.as_deref() != Some(txid) {
                continue;
            }
            // Match — decode the relocated conf back to the typed
            // NablaConfirmation and re-verify it binds to THIS link's
            // (prev, new) state-ids before splicing (CLAUDE.md §12 — same
            // single-authority gate the tip-splice uses). The conf was
            // moved here from a different link (supplemental-registration
            // relocate), so its binding must be re-checked against the
            // target; a non-binding conf is left off, keeping the link
            // valid-but-scarred (burnable) rather than wedged.
            let typed: axiom_core_logic::types::NablaConfirmation =
                match ciborium_value_to_conf(confirmation) {
                    Some(c) => c,
                    None => break, // not a decodable conf — don't splice garbage
                };
            if verify_and_splice_conf(link_pairs, &typed) {
                updated = true;
                break; // spliced where it binds — done
            }
            // KI#188 (2026-09-16) — KEEP SCANNING. This line used to be an
            // unconditional `break` reading "tx_id is unique per chain — no
            // point scanning more links". THAT PREMISE IS FALSE and is now
            // refuted normatively in YPX-001 §1.2.1: a SELF-SEND (genesis
            // claim, heal, burn, RECALL, HAL) writes TWO links under ONE txid
            // — its send leg and its self-redeem leg — and a txid therefore
            // identifies a TRANSACTION, never a LINK.
            //
            // Measured live (soak_r18, wallet s2r89548146_004): the claim's
            // send leg db9c1fb2→867dba1a sat at index 0 already confirmed, the
            // scarred redeem leg 867dba1a→37a394b6 at index 1. The supplemental
            // confirmation, signed for the REDEEM leg, was tested against the
            // SEND leg, failed to bind, and the `break` guaranteed the right
            // link was never reached — so the entry retried forever and the
            // wallet could not compress out of it (a scar blocks compression,
            // §1.5). Same first-match family as KI#183's burn proof.
            //
            // The disambiguator is the BINDING, not the position:
            // `verify_and_splice_conf` accepts only the link whose
            // (prev, new) the conf was signed over, so scanning the rest
            // cannot mis-splice — it only lets a valid conf reach its own
            // link. RULE 5: this is bookkeeping, not a defence. Core's
            // `verify_fact_link` re-checks the binding on every presentation
            // and is what actually stops a forged or misplaced confirmation.
        }
    }

    if !updated {
        return None;
    }
    let mut fc_buf = Vec::new();
    ciborium::into_writer(&Value::Map(pairs), &mut fc_buf).ok()?;
    Some(fc_buf)
}

/// Apply a `nabla_confirmation` to the FACT chain link whose `tx_id`
/// matches the given txid. Used by supplemental-registration
/// (YP §17.9.4.3 / YP-SDK §8.4) to retroactively confirm a previously-
/// scarred link after `complete_registration(txid)` or the auto-sweep
/// successfully retries the Nabla register.
///
/// Returns `true` if a link with matching `tx_id` was found and updated,
/// `false` otherwise (no FACT chain on wallet, or no link matches).
///
/// In-place replace the link's `nabla_confirmation` value when the key
/// is already present (Lambda emits each link with `nabla_confirmation:
/// null`), append the key if absent. Same semantics as
/// `update_fact_chain_confirmation` — see that fn's comment for why
/// REPLACE-in-place matters.
///
/// Caller is responsible for `wallet.save()` afterward; this fn only
/// mutates the in-memory chain.
pub(crate) fn apply_nabla_confirmation_to_link_by_txid<S: Storage, P: Platform>(
    wallet: &mut Wallet<S, P>,
    txid: &[u8],
    confirmation: ciborium::Value,
) -> bool {
    let fc_bytes = match wallet.fact_chain() {
        Some(b) => b.to_vec(),
        None => return false,
    };
    match apply_conf_to_link_by_txid_bytes(&fc_bytes, txid, &confirmation) {
        Some(new_fc) => {
            // set_fact_chain's structural gate rejects a continuity-
            // broken chain. A confirmation update should never break
            // continuity (it only adds `nabla_confirmation` to an
            // existing link), so an Err here is evidence the prior
            // chain was already corrupt — surface to caller as
            // "could not apply" so the supplemental retry sees the
            // failure instead of silently moving on.
            if let Err(e) = wallet.set_fact_chain(Some(new_fc)) {
                eprintln!(
                    "[apply_nabla_confirmation_to_link_by_txid] set_fact_chain refused: {} \
                     — prior chain preserved; supplemental retry will see this txid as \
                     scarred",
                    e,
                );
                return false;
            }
            true
        }
        None => false,
    }
}

/// Coerce a CBOR `Value` to `Vec<u8>`, accepting CBOR Bytes (major type 2),
/// Array-of-int (major type 4 — what serde emits for a bare `[u8; N]` / `Vec<u8>`
/// without a byte-serde shim), or hex Text. Same forgiving coercion the
/// `get_bytes` closure in `update_fact_chain_confirmation` uses; hoisted to a
/// free fn so the typed builder and the splice helpers share ONE coercion.
fn conf_value_to_bytes(v: &ciborium::Value) -> Vec<u8> {
    use ciborium::Value;
    match v {
        Value::Bytes(b) => b.clone(),
        Value::Array(arr) => arr
            .iter()
            .filter_map(|item| item.as_integer().and_then(|i| u8::try_from(i128::from(i)).ok()))
            .collect(),
        Value::Text(t) => hex::decode(t).unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// Coerce a `[u8; 32]` out of a CBOR `Value`. Returns zeros if absent/short —
/// callers that care (e.g. the verify-gate) treat a zeroed state-id as a hard
/// non-binding case and refuse to splice.
fn conf_value_to_arr32(v: &ciborium::Value) -> [u8; 32] {
    let bytes = conf_value_to_bytes(v);
    let mut out = [0u8; 32];
    if bytes.len() == 32 {
        out.copy_from_slice(&bytes);
    }
    out
}

/// Read a named `[u8; 32]` field out of a FACT-chain link's CBOR map.
fn link_arr32_field(link_pairs: &[(ciborium::Value, ciborium::Value)], key: &str) -> Option<[u8; 32]> {
    link_pairs
        .iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| conf_value_to_arr32(v))
}

/// Serialize a typed `NablaConfirmation` to a `ciborium::Value` — the ONE
/// canonical encoding path (CLAUDE.md §12). Both splice sites store the conf
/// through this, so the on-disk bytes always match what Core's typed
/// `FactLink::nabla_confirmation` decode expects. Replaces the old hand-rolled
/// `Value::Map(conf_pairs)`.
fn nabla_confirmation_to_value(
    conf: &axiom_core_logic::types::NablaConfirmation,
) -> Option<ciborium::Value> {
    let mut buf = Vec::new();
    ciborium::into_writer(conf, &mut buf).ok()?;
    ciborium::from_reader(buf.as_slice()).ok()
}

/// Decode a `ciborium::Value` (a conf already stored on the chain) back to the
/// typed `NablaConfirmation`. Used by the by-txid relocate path so it can
/// re-run the binding gate against the target link. The stored conf was written
/// by `nabla_confirmation_to_value` (canonical Bytes), but the serde shims on
/// `NablaConfirmation` also tolerate the Array-of-int encoding from older
/// binaries, so a legacy-encoded conf still decodes.
fn ciborium_value_to_conf(
    value: &ciborium::Value,
) -> Option<axiom_core_logic::types::NablaConfirmation> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf).ok()?;
    ciborium::from_reader(buf.as_slice()).ok()
}

/// Verify a typed confirmation binds to the target link's (prev, new) state-ids
/// via Core's single authority, then splice it onto that link in `link_pairs`
/// (replace `nabla_confirmation` in-place if present, append if absent).
///
/// Returns `true` if spliced, `false` if the confirmation does not bind (left
/// unchanged → the link stays scarred, which is valid-but-burnable; a present
/// invalid conf would PERMANENTLY wedge the wallet at heal→burn re-verify).
fn verify_and_splice_conf(
    link_pairs: &mut Vec<(ciborium::Value, ciborium::Value)>,
    conf: &axiom_core_logic::types::NablaConfirmation,
) -> bool {
    use ciborium::Value;

    let prev = link_arr32_field(link_pairs, "previous_state_id").unwrap_or([0u8; 32]);
    let new = link_arr32_field(link_pairs, "new_state_id").unwrap_or([0u8; 32]);

    if let Err(e) =
        axiom_core_logic::fact::verify_nabla_confirmation(&prev, &new, conf)
    {
        // Match the codebase logging convention (eprintln!, not the `log`
        // crate which the SDK doesn't depend on). Message text per spec.
        eprintln!(
            "[conf-ingest] refusing non-binding nabla_confirmation prev={} new={} ({:?}) — left scarred",
            hex::encode(&prev[..8]),
            hex::encode(&new[..8]),
            e,
        );
        return false;
    }

    let value = match nabla_confirmation_to_value(conf) {
        Some(v) => v,
        None => {
            eprintln!("[conf-ingest] failed to CBOR-encode bound nabla_confirmation — left scarred");
            return false;
        }
    };

    let mut replaced = false;
    for (lk, lv) in link_pairs.iter_mut() {
        if lk.as_text() == Some("nabla_confirmation") {
            *lv = value.clone();
            replaced = true;
            break;
        }
    }
    if !replaced {
        link_pairs.push((Value::Text("nabla_confirmation".into()), value));
    }
    true
}

/// Translate a raw `FactConfirmResponse` wire Value (keys:
/// `nabla_signature`, `nabla_node_pk`, `tick`, `root_hash`, `nbc_*`) into
/// the ONE canonical typed `NablaConfirmation` (CLAUDE.md §12). Shared by
/// the tip splice (normal register) and the by-txid splice (supplemental
/// sweep) — the 2026-07-12 supplemental fix: feeding the RESPONSE-shaped
/// Value straight into the chain-shaped decoder silently failed, so the
/// sweep's conf never attached.
fn fact_confirm_response_to_conf(
    confirmation: &ciborium::Value,
) -> Option<axiom_core_logic::types::NablaConfirmation> {
    use ciborium::Value;

    let map = confirmation.as_map()?;
    // Coerce a CBOR Value to Vec<u8>. Nabla's wire types use bare
    // `Vec<u8>` / `[u8; N]` without `#[serde(with = "serde_bytes")]`, so
    // serde+ciborium emits them as CBOR Array (major type 4) of u8
    // integers — NOT CBOR Bytes. Pre-2026-05-14 this branch was missing,
    // so every Vec<u8> field in the Nabla register response was silently
    // read as empty; nabla_node_id ended up zero-length in the FactChain
    // and Core CL1 rejected the next send with
    // "invalid length 0, expected an array of length 32".
    let get_bytes = |key: &str| -> Vec<u8> {
        map.iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .map(|(_, v)| match v {
                Value::Bytes(b) => b.clone(),
                Value::Array(arr) => arr
                    .iter()
                    .filter_map(|item| item.as_integer()
                        .and_then(|i| u8::try_from(i128::from(i)).ok()))
                    .collect(),
                Value::Text(t) => hex::decode(t).unwrap_or_default(),
                _ => Vec::new(),
            })
            .unwrap_or_default()
    };

    let nabla_sig = get_bytes("nabla_signature");
    let nabla_pk = get_bytes("nabla_node_pk");
    let mut root_hash = get_bytes("root_hash");
    if root_hash.is_empty() {
        root_hash = vec![0u8; 32];
    }

    // committed_at_tick (V2 — 2026-05-15): the writer's TARDIS tick
    // at SMT commit, baked into the FACT confirm signature payload.
    // Core's verify_fact_link recomputes BLAKE3 with this tick
    // appended; Core CL5 redeem enforces `current_tick > tick + 1`
    // (YP §17.10.5.3).  Source: the FactConfirmResponse `tick` field.
    let committed_at_tick: u64 = map.iter()
        .find(|(k, _)| k.as_text() == Some("tick"))
        .and_then(|(_, v)| v.as_integer())
        .and_then(|i| u64::try_from(i128::from(i)).ok())
        .unwrap_or(0);

    // Record the observed tick for the host UI's "Last Nabla tick"
    // freshness indicator. This is the genuine current Nabla height
    // (the node's TARDIS tick at SMT commit), seen on every register.
    note_nabla_tick(committed_at_tick);

    // NBC trust-anchor (KI#8 — 2026-05-15).  Forward the three NBC
    // fields the Nabla FactConfirmResponse carries (`nbc_*`,
    // populated from the issuing node's own_nbc_bytes) into
    // the FACT link's `nabla_confirmation`.  Core's CL2
    // `verify_fact_link` calls `verify_nbc_for_nabla_confirmation`
    // when these are non-empty, anchoring the confirmation signer to
    // NABLA_ROOT_AUTHORITY_PKS via SPHINCS+ — a stolen Nabla Ed25519
    // key alone can't forge a confirmation.
    //
    // Empty when the Nabla node hasn't been issued its NBC yet (rare,
    // dev / pre-genesis-only); `verify_nbc_for_nabla_confirmation`
    // treats all-empty as "no NBC presented" and skips the check,
    // matching the wire `skip_serializing_if = "Vec::is_empty"`
    // convention on the Nabla side.
    let nbc_issuer_pk = get_bytes("nbc_issuer_pk");
    let nbc_signature = get_bytes("nbc_signature");
    let nbc_commitment = get_bytes("nbc_commitment");

    // Build the typed NablaConfirmation — the ONE canonical shape
    // (CLAUDE.md §12). Replaces the hand-rolled `Value::Map(conf_pairs)`;
    // `nabla_node_id` / `root_hash` are `[u8;32]`, the rest `Vec<u8>` /
    // `u64`. `nabla_confirmation_to_value` serializes it via ciborium for
    // the splice — both this site and the by-txid relocate path go through
    // the same typed bytes so they can never drift.
    let mut nabla_node_id = [0u8; 32];
    if nabla_pk.len() == 32 {
        nabla_node_id.copy_from_slice(&nabla_pk);
    }
    let mut root_hash_arr = [0u8; 32];
    if root_hash.len() == 32 {
        root_hash_arr.copy_from_slice(&root_hash);
    }
    Some(axiom_core_logic::types::NablaConfirmation {
        nabla_node_id,
        nabla_signature: nabla_sig,
        root_hash: root_hash_arr,
        synced_to_tick: 0,
        committed_at_tick,
        nbc_issuer_pk,
        nbc_signature,
        nbc_commitment,
    })
}

fn update_fact_chain_confirmation<S: Storage, P: Platform>(
    wallet: &mut Wallet<S, P>,
    confirmation: ciborium::Value,
) {
    use ciborium::Value;

    let conf = match fact_confirm_response_to_conf(&confirmation) {
        Some(c) => c,
        None => return,
    };

    // Splice onto the chain TIP — but ONLY if the confirmation
    // cryptographically binds to that link's state transition. Under
    // fork/divergence a conf from a DIFFERENT op can arrive for this
    // (scarred) tip; storing a present-but-non-binding conf permanently
    // wedges the wallet (heal→burn re-verify returns FactInvalidSignature,
    // the scar never clears). Leaving the conf off (None / null) keeps the
    // link valid-but-scarred = burnable. The gate is Core's single
    // authority `verify_nabla_confirmation`, evaluated against the tip's
    // OWN prev/new state-ids inside `verify_and_splice_conf`.
    //
    // Lambda emits each link with `nabla_confirmation: null` (key present,
    // value null) — `verify_and_splice_conf` replaces that null in-place
    // when binding, appends only if the key is absent.
    if let Some(fc_bytes) = wallet.fact_chain() {
        if let Ok(Value::Map(mut pairs)) = ciborium::from_reader::<Value, _>(fc_bytes) {
            let mut mutated = false;
            for (k, v) in pairs.iter_mut() {
                if k.as_text() == Some("links") {
                    if let Value::Array(ref mut links) = v {
                        if let Some(Value::Map(ref mut link_pairs)) = links.last_mut() {
                            mutated = verify_and_splice_conf(link_pairs, &conf);
                        }
                    }
                }
            }
            if mutated {
                let mut fc_buf = Vec::new();
                if ciborium::into_writer(&Value::Map(pairs), &mut fc_buf).is_ok() {
                    // set_fact_chain's structural gate rejects a continuity-
                    // broken chain. A confirmation update only adds
                    // `nabla_confirmation` to the tip link — should never
                    // break continuity. An Err here means the prior chain
                    // was already corrupt; eprintln + swallow so the
                    // caller's surrounding retry/skip logic still runs
                    // (matching pre-2026-06-08 behaviour at this site).
                    if let Err(e) = wallet.set_fact_chain(Some(fc_buf)) {
                        eprintln!(
                            "[update_fact_chain_confirmation] set_fact_chain refused: {} \
                             — prior chain preserved",
                            e,
                        );
                    }
                }
            }
        }
    }
}

/// Send one typed `WireMessage` request variant to a Nabla TCP node
/// and decode the matching `*Response` variant. Returns the inner
/// response body as a `ciborium::Value` for the caller to walk.
///
/// Used by the HTTP→TCP migration paths (CLAUDE.md §8). The
/// `WireMessage` enum (`axiom_core_logic::nabla_wire::WireMessage`)
/// uses serde's external tagging (default), which encodes a variant
/// as `{"VariantName": <inner-cbor>}`. The SDK constructs the typed
/// variant directly — `ciborium::into_writer` then produces the
/// byte-identical envelope the hand-built `Value::Map` used to,
/// with the compiler enforcing variant naming + field shapes (UMP
/// Phase 2b — closes the last hand-built request envelopes).
///
/// Non-matching response variant is treated as retryable; the caller
/// can fan out to another node.
pub(crate) fn nabla_wire_request<N: NablaTransport>(
    nabla: &N,
    address: &str,
    request: &axiom_core_logic::nabla_wire::WireMessage,
    expected_response_variant: &str,
) -> SdkResult<ciborium::Value> {
    use ciborium::Value;

    let mut buf = Vec::new();
    ciborium::into_writer(request, &mut buf).map_err(|e| {
        SdkError::fatal(
            ErrorCode::InternalError,
            format!("CBOR encode WireMessage request: {}", e),
        )
    })?;

    let resp_bytes = nabla.send_recv(address, &buf)?;

    let resp_envelope: Value = ciborium::from_reader(resp_bytes.as_slice()).map_err(|e| {
        SdkError::retryable(
            ErrorCode::InternalError,
            format!("Nabla {} response CBOR decode: {}", expected_response_variant, e),
        )
    })?;

    let map = resp_envelope.as_map().ok_or_else(|| {
        SdkError::retryable(
            ErrorCode::InternalError,
            format!("Nabla {} response not a map", expected_response_variant),
        )
    })?;
    let (variant_key, body) = map.first().ok_or_else(|| {
        SdkError::retryable(
            ErrorCode::InternalError,
            format!("Nabla {} response empty", expected_response_variant),
        )
    })?;
    let actual = variant_key.as_text().unwrap_or("<non-text>");

    if actual != expected_response_variant {
        // Probably an error variant (RegisterRejected, etc.) — extract
        // any reason/error field so the caller sees what happened.
        let detail = body.as_map()
            .and_then(|m| m.iter().find(|(k, _)| {
                let key = k.as_text().unwrap_or("");
                key == "reason" || key == "error" || key == "message" || key == "error_reason"
            }))
            .and_then(|(_, v)| v.as_text())
            .map(|s| s.to_string())
            .unwrap_or_default();
        return Err(SdkError::retryable(
            ErrorCode::InternalError,
            format!(
                "Nabla returned {} expecting {}: {}",
                actual, expected_response_variant, detail
            ),
        ));
    }

    Ok(body.clone())
}

// (client state-sig tests live with the helpers: axiom_sdk_core::state_sig)

#[cfg(test)]
mod tests {
    use super::*;
    use super::derive_http_addr;
    use axiom_sdk_core::errors::SdkResult;
    use axiom_sdk_core::traits::NablaTransport;

    /// A real-shaped node `QueryWalletStateResponse` (REGISTERED).
    fn ws(status: &str) -> axiom_core_logic::wire_client::QueryWalletStateResponse {
        axiom_core_logic::wire_client::QueryWalletStateResponse {
            status: "REGISTERED".into(), wallet_id: [0xA1; 32], current_state: vec![0x42; 32],
            tx_hash: vec![0x43; 32], root_hash: vec![0x44; 32], synced_to_tick: 1_700_000_050,
            registration_tick: 1_700_000_000, wallet_status: status.into(), node_id: [0x45; 32],
            nbc_issuer_pk: vec![0x46; 64], role: "writer".into(),
        }
    }

    // KI#242: on TYPED answers. Mutation: drop the `"BANNED"` arm ⇒ RED.
    #[test]
    fn fail_closed_negative_signal_fires_on_uppercase_wire_strings() {
        // The Nabla node emits wallet_status UPPERCASE. Each negative status
        // hard-blocks (1-of-N). NORMAL / unknown / absent → no block.
        for bad in ["BANNED", "FROZEN", "TAINTED"] {
            let out = fail_closed_negative_signal(&[ws("NORMAL"), ws(bad)], "");
            let v = out.expect("must REJECT on a single bad node (fail-closed 1-of-N)");
            assert_eq!(v.status, ChequeVerdictStatus::Reject, "{bad} must REJECT");
            assert_eq!(serde_json::to_value(&v).unwrap()["status"], "REJECT", "Python sees the old string");
        }
        // The PascalCase strings the OLD broken check used must NOT match the real
        // wire — proving why the prior gate was silently dead, and that we now use
        // the right casing.
        for stale in ["Banned", "Frozen", "Tainted"] {
            assert!(
                fail_closed_negative_signal(&[ws(stale)], "").is_none(),
                "PascalCase {stale} is NOT what the node emits; must not falsely match"
            );
        }
        // All-clean → no block.
        assert!(fail_closed_negative_signal(&[ws("NORMAL"), ws("NORMAL")], "").is_none());
        // Empty (a NOT_FOUND answer) → no block (handled elsewhere as no-data).
        assert!(fail_closed_negative_signal(&[ws("")], "").is_none());
        // suffix is surfaced in the reason.
        let v = fail_closed_negative_signal(&[ws("FROZEN")], " on second check").unwrap();
        assert!(v.reason.contains("on second check"));
    }

    // KI#242 — the wallet-state answer, encoded exactly as the node encodes it,
    // decodes typed to what the old `cbor_to_json` walk read (`wallet_status`,
    // `current_state`, `registration_tick`) — for BANNED, FROZEN, and a NOT_FOUND
    // answer. Mutation: `decode_wallet_state_answer` → `None` ⇒ RED.
    #[test]
    fn ki242_wallet_state_typed_decode_equals_legacy_json_decode() {
        use crate::redeem::txid_mock::{legacy_cbor_to_json, node_reply_body};
        let mut not_found = ws("");
        not_found.status = "NOT_FOUND".into();
        not_found.current_state = Vec::new();
        not_found.tx_hash = Vec::new();
        not_found.registration_tick = 0;
        for ans in [ws("BANNED"), ws("FROZEN"), ws("NORMAL"), not_found] {
            let body = node_reply_body("QueryWalletStateResponse", &ans);
            let old = legacy_cbor_to_json(&body).unwrap();
            let new = decode_wallet_state_answer(&body).expect("typed decode");
            assert_eq!(serde_json::to_value(&new).unwrap(), old, "every field identical");
            // The three reads verify_cheque makes, old (by key) vs new (typed).
            assert_eq!(old.get("wallet_status").and_then(|v| v.as_str()), Some(new.wallet_status.as_str()));
            assert_eq!(old.get("registration_tick").and_then(|v| v.as_u64()), Some(new.registration_tick));
            let old_state: Vec<u8> = old["current_state"].as_array().unwrap().iter()
                .map(|x| x.as_u64().unwrap() as u8).collect();
            assert_eq!(old_state, new.current_state);
        }
    }

    // KI#242 — the defect class the JSON hop carried: `cbor_to_json` silently
    // DROPPED a map value it could not convert (here a CBOR tag around the
    // text), so a BANNED node's `wallet_status` read as ABSENT and the 1-of-N
    // fail-closed gate let the redeem through. The typed decode carries the
    // field (ciborium reads through the tag) and the gate fires. Measured, not
    // inferred: the first assert pins the old loss.
    // Mutation: decode through `legacy_cbor_to_json` + `from_value` instead ⇒ RED.
    #[test]
    fn ki242_tagged_wallet_status_is_not_dropped() {
        use crate::redeem::txid_mock::{legacy_cbor_to_json, node_reply_body};
        let mut body = node_reply_body("QueryWalletStateResponse", &ws("BANNED"));
        if let ciborium::Value::Map(m) = &mut body {
            for (k, v) in m.iter_mut() {
                if k.as_text() == Some("wallet_status") {
                    *v = ciborium::Value::Tag(0, Box::new(v.clone()));
                }
            }
        }
        let old = legacy_cbor_to_json(&body).unwrap();
        assert!(old.get("wallet_status").is_none(), "the old codec DROPPED the tagged field");
        let old_typed: axiom_core_logic::wire_client::QueryWalletStateResponse =
            serde_json::from_value(old).unwrap();
        assert!(fail_closed_negative_signal(&[old_typed], "").is_none(),
                "…so the old path read BANNED as absent — the gate stayed open");

        let new = decode_wallet_state_answer(&body).expect("typed decode reads through the tag");
        assert_eq!(new.wallet_status, "BANNED");
        assert_eq!(fail_closed_negative_signal(&[new], "").map(|v| v.status),
                   Some(ChequeVerdictStatus::Reject), "the typed answer fails closed");
    }

    // KI#242 — the verdict's JSON at the Python/FFI boundary has exactly the old
    // keys: no `claim_proof_b64` / `sender_registered` on WAIT/REJECT, both on a
    // CLEAN/SCARRED that captured a proof.
    #[test]
    fn ki242_verdict_json_shape_matches_the_old_value() {
        let w = serde_json::to_value(ChequeVerdict::wait("no Nabla nodes")).unwrap();
        assert_eq!(w, serde_json::json!({"status": "WAIT", "scar_count": 0, "reason": "no Nabla nodes"}));
        let mut c = ChequeVerdict::new(ChequeVerdictStatus::Clean, 2, "ok");
        c.claim_proof_b64 = Some("cA==".into());
        c.sender_registered = Some(false);
        assert_eq!(serde_json::to_value(&c).unwrap(), serde_json::json!({
            "status": "CLEAN", "scar_count": 2, "reason": "ok",
            "claim_proof_b64": "cA==", "sender_registered": false}));
    }

    // ── state-divergence detection (heal-burn safety gate) ────
    //
    // The classifier is what stands between a killed-mid-round HAL and
    // the §1 heal-burn treadmill: a true here marks `needs_resync`, which
    // blocks the irreversible Step-2 scar burn. Pin both the positive
    // contract (the exact Nabla `StateMismatch` phrasing) and the negative
    // (pool-cap / network rejects must NOT be misclassified as divergence,
    // or a transient cap would wedge the wallet into the no-burn path).
    #[test]
    fn state_divergence_detection_matches_nabla_phrasing_only() {
        // The authoritative Nabla StateMismatch reject the client receives.
        assert!(detail_is_state_divergence(
            "state mismatch: registration does not match receipt"
        ));
        // Defensive alternate phrasings.
        assert!(detail_is_state_divergence("StateMismatch[SMT_VS_REG]"));
        assert!(detail_is_state_divergence(
            "registration does not match receipt"
        ));

        // Pool caps and network faults are NOT divergence — they must stay
        // on the retry/next-Nabla path, never trip the no-burn safety gate.
        assert!(!detail_is_state_divergence("E_POOL_CAP_PER_NABLA reset_tick=42"));
        assert!(!detail_is_state_divergence("E_POOL_CAP_MESH reset_tick=99"));
        assert!(!detail_is_state_divergence("E_POOL_EXHAUSTED"));
        assert!(!detail_is_state_divergence("connection refused"));
        assert!(!detail_is_state_divergence(""));
    }

    // ── KI#34 WI2/WI5 — receiver-CHOICE Nabla selection modes ──
    #[test]
    fn consultation_set_honors_selection_mode() {
        use crate::nabla_picker::NablaPicker;
        use crate::runtime::NablaSelectionMode;
        use std::path::PathBuf;

        // The receiver's OWN seed nodes (its configured Nablas).
        let picker = NablaPicker::new_from_addrs(
            vec!["own-a:1".into(), "own-b:2".into(), "own-c:3".into()],
            PathBuf::from("/tmp/consultation_test_unused"),
        );
        let hint = "SENDER-HINT:9"; // the sender's suggested node (not one of ours)

        // Default — the sender hint IS included (fast; adversary isn't majority).
        let d = build_consultation_set(NablaSelectionMode::Default, Some(hint), &picker, 3);
        assert!(d.contains(&hint.to_string()), "Default uses the sender hint");
        assert!(d.len() <= 3 && !d.is_empty());

        // Secure — sender hint is NEVER included; one of the receiver's OWN seed
        // nodes IS — so the sender cannot steer the check at its own node.
        let s = build_consultation_set(NablaSelectionMode::Secure, Some(hint), &picker, 3);
        assert!(!s.contains(&hint.to_string()), "Secure must ignore the sender hint");
        assert!(
            s.iter().any(|a| picker.anchor_addrs().contains(a)),
            "Secure must include one of the receiver's own nodes"
        );
        assert!(s.len() <= 3 && !s.is_empty());

        // Random — sender hint never included; just random own-knowns here.
        let r = build_consultation_set(NablaSelectionMode::Random, Some(hint), &picker, 3);
        assert!(!r.contains(&hint.to_string()), "Random ignores the sender hint");
        assert!(r.len() <= 3 && !r.is_empty());

        // Every mode returns DISTINCT addresses (no node consulted twice).
        for set in [&d, &s, &r] {
            let mut u = set.clone();
            u.sort();
            u.dedup();
            assert_eq!(u.len(), set.len(), "consultation set must be distinct");
        }
    }

    #[test]
    fn selection_mode_runtime_setting_roundtrips() {
        use crate::runtime::{get_nabla_selection_mode, set_nabla_selection_mode, NablaSelectionMode};
        // Default out of the box.
        assert_eq!(get_nabla_selection_mode(), NablaSelectionMode::Default);
        set_nabla_selection_mode(NablaSelectionMode::Secure);
        assert_eq!(get_nabla_selection_mode(), NablaSelectionMode::Secure);
        // restore so other tests in the process see the default.
        set_nabla_selection_mode(NablaSelectionMode::Default);
    }

    // ── probe_nabla_mode tests ────────────────────────────────

    /// A Nabla mock that decodes the incoming CBOR `WireMessage`,
    /// confirms it's a QueryTxidRequest, and replies with a
    /// QueryTxidResponse whose `txid_service` is the value passed
    /// to the constructor. Locks down the wire shape end-to-end
    /// without standing up a real Nabla.
    struct ModeMock {
        mode: String,
    }
    impl NablaTransport for ModeMock {
        fn send_recv(&self, _address: &str, payload: &[u8]) -> SdkResult<Vec<u8>> {
            use axiom_core_logic::nabla_wire::WireMessage;
            use axiom_core_logic::wire_client::QueryTxidRequest;
            use ciborium::Value;

            // Verify probe sent a QueryTxidRequest with the all-zeros
            // dummy txid the contract promises.
            let req: WireMessage = ciborium::from_reader(payload).expect("decode request");
            match req {
                WireMessage::QueryTxidRequest(QueryTxidRequest { txid }) => {
                    assert_eq!(txid, [0u8; 32], "probe must use the all-zeros dummy txid");
                }
                other => panic!("probe sent unexpected variant: {other:?}"),
            }

            // The client-facing `WireMessage` enum only carries REQUEST
            // variants (responses live on the server-side enum), so we
            // hand-build the externally-tagged envelope
            // `{"QueryTxidResponse": {…}}` matching what a real Nabla
            // emits — same shape the probe parses.
            let body = Value::Map(vec![
                (Value::Text("txid".into()), Value::Bytes(vec![0u8; 32])),
                (Value::Text("status".into()), Value::Text("NOT_REDEEMED".into())),
                (Value::Text("registered_by".into()), Value::Bytes(vec![])),
                (Value::Text("nabla_node_pk".into()), Value::Bytes(vec![])),
                (Value::Text("nabla_signature".into()), Value::Bytes(vec![])),
                (Value::Text("nabla_tick".into()), Value::Integer(0u64.into())),
                (Value::Text("txid_service".into()), Value::Text(self.mode.clone())),
                (Value::Text("nbc_issuer_pk".into()), Value::Bytes(vec![])),
                (Value::Text("nbc_signature".into()), Value::Bytes(vec![])),
                (Value::Text("nbc_commitment".into()), Value::Bytes(vec![])),
                (Value::Text("claim_status".into()), Value::Text("UNCLAIMED".into())),
            ]);
            let envelope = Value::Map(vec![(Value::Text("QueryTxidResponse".into()), body)]);
            let mut buf = Vec::new();
            ciborium::into_writer(&envelope, &mut buf).unwrap();
            Ok(buf)
        }

        fn http_request(
            &self,
            _: &str, _: &str, _: &str, _: &[u8],
        ) -> SdkResult<Vec<u8>> {
            panic!("probe_nabla_mode must NOT hit HTTP — wire is TCP CBOR only");
        }
    }

    #[test]
    fn probe_returns_hashmap_when_nabla_advertises_hashmap() {
        let mode = probe_nabla_mode(&ModeMock { mode: "hashmap".into() }, "ignored")
            .expect("probe ok");
        assert_eq!(mode, "hashmap");
    }

    #[test]
    fn probe_returns_bloom_when_nabla_advertises_bloom() {
        let mode = probe_nabla_mode(&ModeMock { mode: "bloom".into() }, "ignored")
            .expect("probe ok");
        assert_eq!(mode, "bloom");
    }

    #[test]
    fn probe_returns_empty_string_for_pre_2026_05_30_nabla() {
        // Older Nabla binaries omit the field — the response decodes
        // with txid_service defaulting to "". UNCLE Sam interprets
        // empty as "not audit-grade" identically to bloom.
        let mode = probe_nabla_mode(&ModeMock { mode: "".into() }, "ignored")
            .expect("probe ok");
        assert_eq!(mode, "");
    }


    #[test]
    fn derives_http_port_minus_1074() {
        assert_eq!(derive_http_addr("127.0.0.1:7300"), "127.0.0.1:6226");
        assert_eq!(derive_http_addr("127.0.0.1:7309"), "127.0.0.1:6235");
        assert_eq!(derive_http_addr("nabla-a.local:7300"), "nabla-a.local:6226");
    }

    #[test]
    fn passes_through_unparseable_addresses() {
        // No port: returned unchanged so http_request fails the same
        // way it would have without this helper.
        assert_eq!(derive_http_addr("127.0.0.1"), "127.0.0.1");
        assert_eq!(derive_http_addr(""), "");
    }

    #[test]
    fn rejects_underflow_returning_unchanged() {
        // tcp_port < 1074 → HTTP port would be <= 0 → reject and
        // return original (caller logs an HTTP failure rather than
        // silently connecting to port 0).
        assert_eq!(derive_http_addr("127.0.0.1:1000"), "127.0.0.1:1000");
        assert_eq!(derive_http_addr("127.0.0.1:1074"), "127.0.0.1:1074");
    }

    // ── apply_conf_to_link_by_txid_bytes tests ─────────────────
    //
    // Post-2026-06 verify-gate: the by-txid relocate path now decodes the
    // moved conf to the typed `NablaConfirmation` and re-verifies it binds
    // to the TARGET link's (prev, new) state-ids via Core's single
    // authority `verify_nabla_confirmation` before splicing. So link
    // fixtures carry real prev/new state-ids and the conf fixtures sign the
    // real V2 payload.

    use super::{apply_conf_to_link_by_txid_bytes, nabla_confirmation_to_value};
    use ciborium::Value;

    /// Sign a real V2 NablaConfirmation that binds to (prev, new) and
    /// return it as a ciborium::Value via the canonical typed encoder.
    fn binding_conf_value(prev: &[u8; 32], new: &[u8; 32]) -> Value {
        use ed25519_dalek::{Signer, SigningKey};
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key();
        let committed_at_tick: u64 = 0;
        let tx_hash = {
            let mut h = blake3::Hasher::new();
            h.update(b"AXIOM_TXHASH");
            h.update(prev);
            h.update(new);
            *h.finalize().as_bytes()
        };
        let mut h = blake3::Hasher::new();
        h.update(b"AXIOM_FACT_CONFIRM");
        h.update(&tx_hash);
        h.update(new);
        h.update(&committed_at_tick.to_le_bytes());
        let sig = sk.sign(h.finalize().as_bytes());
        let conf = axiom_core_logic::types::NablaConfirmation {
            nabla_node_id: pk.to_bytes(),
            nabla_signature: sig.to_bytes().to_vec(),
            root_hash: [0u8; 32],
            synced_to_tick: 0,
            committed_at_tick,
            nbc_issuer_pk: Vec::new(),
            nbc_signature: Vec::new(),
            nbc_commitment: Vec::new(),
        };
        nabla_confirmation_to_value(&conf).unwrap()
    }

    /// Build a 2-link FACT chain CBOR for tests, each link with real
    /// `previous_state_id` / `new_state_id` so the verify-gate can bind.
    /// Both links start with `nabla_confirmation: null`.
    fn build_two_link_chain(tx_id_a: [u8; 32], tx_id_b: [u8; 32]) -> Vec<u8> {
        let mk_link = |tx_id: [u8; 32], prev: [u8; 32], new: [u8; 32]| -> Value {
            Value::Map(vec![
                (Value::Text("tx_id".into()), Value::Bytes(tx_id.to_vec())),
                (Value::Text("previous_state_id".into()), Value::Bytes(prev.to_vec())),
                (Value::Text("new_state_id".into()), Value::Bytes(new.to_vec())),
                (Value::Text("nabla_confirmation".into()), Value::Null),
            ])
        };
        let chain = Value::Map(vec![
            (Value::Text("links".into()),
             Value::Array(vec![
                mk_link(tx_id_a, [0x10; 32], [0x11; 32]),
                mk_link(tx_id_b, [0x11; 32], [0x12; 32]),
             ])),
        ]);
        let mut buf = Vec::new();
        ciborium::into_writer(&chain, &mut buf).unwrap();
        buf
    }

    /// Read whether link[idx] has a non-null nabla_confirmation.
    fn link_has_conf(chain_bytes: &[u8], idx: usize) -> bool {
        let top: Value = ciborium::from_reader(chain_bytes).unwrap();
        let pairs = top.as_map().unwrap();
        let links = pairs.iter()
            .find(|(k, _)| k.as_text() == Some("links"))
            .and_then(|(_, v)| v.as_array()).unwrap();
        let link_pairs = links[idx].as_map().unwrap();
        let conf = link_pairs.iter()
            .find(|(k, _)| k.as_text() == Some("nabla_confirmation"))
            .map(|(_, v)| v);
        !matches!(conf, Some(Value::Null) | None)
    }

    #[test]
    fn a_self_send_pair_splices_the_conf_into_the_leg_it_binds() {
        // KI#188 — THE SELF-SEND SHAPE (YPX-001 §1.2.1). A genesis claim,
        // heal, burn, RECALL or HAL writes TWO links under ONE txid: the send
        // leg and the self-redeem leg. This is the live shape measured on
        // wallet s2r89548146_004 (soak_r18):
        //
        //   link 0  tx=T  0x10 -> 0x11   (send leg,   already confirmed)
        //   link 1  tx=T  0x11 -> 0x12   (redeem leg, SCARRED)
        //
        // The supplemental conf is signed for the REDEEM leg. Before the fix
        // the scan stopped at the first txid match (link 0), tested the conf
        // against 0x10->0x11, failed to bind, and `break` guaranteed link 1
        // was never reached — the scar could never clear and, because a scar
        // blocks compression (§1.5), the wallet wedged.
        //
        // MUTATION-TESTED: restoring the unconditional `break` after the
        // binding check makes exactly THIS test fail (the two asserts on
        // link 1 / the return value), and no other.
        let tx = [0xCC; 32];
        let chain = build_two_link_chain(tx, tx); // SAME txid on both legs
        let conf = binding_conf_value(&[0x11; 32], &[0x12; 32]); // binds the REDEEM leg

        let updated = apply_conf_to_link_by_txid_bytes(&chain, &tx, &conf)
            .expect("a conf that binds the second leg MUST still be spliced");
        assert!(link_has_conf(&updated, 1),
                "the conf MUST land on link 1 — the leg whose transition it was signed over");
        assert!(!link_has_conf(&updated, 0),
                "link 0 MUST stay untouched: the conf does not bind its transition");
    }

    #[test]
    fn a_self_send_pair_still_refuses_a_conf_that_binds_neither_leg() {
        // The widened scan must not become permissive: a conf signed over a
        // transition neither leg has is refused on BOTH, exactly as before.
        // RULE 5 — the splice is bookkeeping, but it must not weaken the
        // binding gate Core independently re-checks (`verify_fact_link`).
        let tx = [0xCC; 32];
        let chain = build_two_link_chain(tx, tx);
        let conf = binding_conf_value(&[0x77; 32], &[0x88; 32]); // binds nothing here
        let result = apply_conf_to_link_by_txid_bytes(&chain, &tx, &conf);
        assert!(result.is_none(),
                "a non-binding conf MUST NOT be spliced into either leg");
    }

    #[test]
    fn link_by_txid_targets_correct_link() {
        // 2-link chain, both unconfirmed. Apply a BINDING conf to link 0's
        // tx_id (signed over link 0's [0x10]→[0x11] transition). Link 0
        // gets the conf, link 1 stays null.
        let tx_a = [0xAA; 32];
        let tx_b = [0xBB; 32];
        let chain = build_two_link_chain(tx_a, tx_b);
        let conf = binding_conf_value(&[0x10; 32], &[0x11; 32]);
        let updated = apply_conf_to_link_by_txid_bytes(&chain, &tx_a, &conf).unwrap();
        assert!(link_has_conf(&updated, 0), "link 0 (matching tx_id) MUST get conf");
        assert!(!link_has_conf(&updated, 1), "link 1 (non-matching) MUST stay null");
    }

    #[test]
    fn link_by_txid_targets_middle_link() {
        // Apply a conf binding to link 1's [0x11]→[0x12] transition.
        // Link 1 gets conf; link 0 stays null. (Regression guard: doesn't
        // always update the last link like the legacy tip-splice.)
        let tx_a = [0xAA; 32];
        let tx_b = [0xBB; 32];
        let chain = build_two_link_chain(tx_a, tx_b);
        let conf = binding_conf_value(&[0x11; 32], &[0x12; 32]);
        let updated = apply_conf_to_link_by_txid_bytes(&chain, &tx_b, &conf).unwrap();
        assert!(!link_has_conf(&updated, 0));
        assert!(link_has_conf(&updated, 1));
    }

    #[test]
    fn link_by_txid_refuses_non_binding_conf_leaves_scarred() {
        // The CORE of the fix: a conf that's valid for SOME transition but
        // signed over the WRONG state-ids (here link 1's [0x11]→[0x12])
        // must NOT splice onto link 0 ([0x10]→[0x11]). Storing it would
        // wedge the wallet at heal→burn re-verify. Gate refuses → updated
        // is None → link 0 stays null (valid-but-scarred, burnable).
        let tx_a = [0xAA; 32];
        let tx_b = [0xBB; 32];
        let chain = build_two_link_chain(tx_a, tx_b);
        let wrong_conf = binding_conf_value(&[0x11; 32], &[0x12; 32]); // link 1's transition
        let result = apply_conf_to_link_by_txid_bytes(&chain, &tx_a, &wrong_conf);
        assert!(result.is_none(), "non-binding conf MUST NOT splice (gate refuses)");
    }

    #[test]
    fn link_by_txid_returns_none_on_no_match() {
        // Non-matching txid → None (caller treats as "no link found,
        // don't update wallet").
        let chain = build_two_link_chain([0xAA; 32], [0xBB; 32]);
        let conf = binding_conf_value(&[0x10; 32], &[0x11; 32]);
        let result = apply_conf_to_link_by_txid_bytes(&chain, &[0xFF; 32], &conf);
        assert!(result.is_none());
    }

    #[test]
    fn link_by_txid_returns_none_on_malformed_chain() {
        // Defensive: garbage bytes shouldn't panic. None signals
        // "could not apply" — caller falls through to the legacy path
        // or no-op.
        let garbage = vec![0xFF, 0xFE, 0xFD];
        let conf = binding_conf_value(&[0x10; 32], &[0x11; 32]);
        let result = apply_conf_to_link_by_txid_bytes(&garbage, &[0xAA; 32], &conf);
        assert!(result.is_none());
    }

    #[test]
    fn link_by_txid_accepts_array_encoded_tx_id() {
        // Legacy encoders emit `[u8;32]` as Value::Array(integers) instead
        // of Value::Bytes. The finder accepts both. prev/new are likewise
        // Array-encoded here to prove the gate's arr32 coercion is forgiving.
        let tx_a = [0xAA; 32];
        let int_arr = |b: &[u8; 32]| -> Value {
            Value::Array(b.iter().map(|&x| Value::Integer(x.into())).collect())
        };
        let chain = Value::Map(vec![
            (Value::Text("links".into()), Value::Array(vec![
                Value::Map(vec![
                    (Value::Text("tx_id".into()), int_arr(&tx_a)),
                    (Value::Text("previous_state_id".into()), int_arr(&[0x10; 32])),
                    (Value::Text("new_state_id".into()), int_arr(&[0x11; 32])),
                    (Value::Text("nabla_confirmation".into()), Value::Null),
                ]),
            ])),
        ]);
        let mut chain_bytes = Vec::new();
        ciborium::into_writer(&chain, &mut chain_bytes).unwrap();

        let conf = binding_conf_value(&[0x10; 32], &[0x11; 32]);
        let updated = apply_conf_to_link_by_txid_bytes(&chain_bytes, &tx_a, &conf);
        assert!(updated.is_some(), "MUST accept Array-of-integers tx_id + state-ids");
        assert!(link_has_conf(&updated.unwrap(), 0));
    }

    #[test]
    fn link_by_txid_replaces_existing_conf_in_place() {
        // A link already carries a (binding) conf; applying another binding
        // conf overwrites in-place — exactly ONE nabla_confirmation key, no
        // duplicate append.
        let tx_a = [0xAA; 32];
        let old_conf = binding_conf_value(&[0x10; 32], &[0x11; 32]);
        let chain = Value::Map(vec![
            (Value::Text("links".into()), Value::Array(vec![
                Value::Map(vec![
                    (Value::Text("tx_id".into()), Value::Bytes(tx_a.to_vec())),
                    (Value::Text("previous_state_id".into()), Value::Bytes([0x10; 32].to_vec())),
                    (Value::Text("new_state_id".into()), Value::Bytes([0x11; 32].to_vec())),
                    (Value::Text("nabla_confirmation".into()), old_conf),
                ]),
            ])),
        ]);
        let mut chain_bytes = Vec::new();
        ciborium::into_writer(&chain, &mut chain_bytes).unwrap();

        let new_conf = binding_conf_value(&[0x10; 32], &[0x11; 32]);
        let updated = apply_conf_to_link_by_txid_bytes(&chain_bytes, &tx_a, &new_conf).unwrap();

        // Decode and check: link 0 has exactly ONE nabla_confirmation key
        // (not two — replace-in-place, not append-duplicate).
        let top: Value = ciborium::from_reader(updated.as_slice()).unwrap();
        let pairs = top.as_map().unwrap();
        let links = pairs.iter()
            .find(|(k, _)| k.as_text() == Some("links"))
            .and_then(|(_, v)| v.as_array()).unwrap();
        let link_pairs = links[0].as_map().unwrap();
        let conf_count = link_pairs.iter()
            .filter(|(k, _)| k.as_text() == Some("nabla_confirmation"))
            .count();
        assert_eq!(conf_count, 1, "MUST replace in-place, NOT append duplicate");
    }

    // ── NBC trust-anchor passthrough (KI#8 — 2026-05-15) ──
    //
    // The Nabla FactConfirmResponse now ships
    // three NBC fields (`nbc_issuer_pk`, `nbc_signature`,
    // `nbc_commitment`). The SDK must surface them on the FACT link's
    // `nabla_confirmation` so Core's `verify_fact_link` can run the
    // SPHINCS+ trust-anchor check via
    // `verify_nbc_for_nabla_confirmation`. These tests exercise the
    // extraction logic in `update_fact_chain_confirmation` against a
    // hand-built map (we don't go through the wire for this unit test —
    // that's what soak is for).

    /// Replicates the `get_bytes` closure inside
    /// `update_fact_chain_confirmation` so the test exercises the
    /// exact same coercion (CBOR Bytes / CBOR Array-of-int both
    /// accepted — Nabla emits one shape today but the SDK has to
    /// stay forgiving for legacy server versions).
    fn extract_bytes(map: &[(Value, Value)], key: &str) -> Vec<u8> {
        map.iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .map(|(_, v)| match v {
                Value::Bytes(b) => b.clone(),
                Value::Array(arr) => arr
                    .iter()
                    .filter_map(|item| item.as_integer()
                        .and_then(|i| u8::try_from(i128::from(i)).ok()))
                    .collect(),
                _ => Vec::new(),
            })
            .unwrap_or_default()
    }

    #[test]
    fn nbc_fields_extracted_from_register_response_map() {
        // Build a fake /register response shape — exactly what
        // get_fact_confirmation returns when nbc_* are present.
        let response = Value::Map(vec![
            (Value::Text("nabla_node_pk".into()), Value::Bytes(vec![0x11; 32])),
            (Value::Text("nabla_signature".into()), Value::Bytes(vec![0x22; 64])),
            (Value::Text("root_hash".into()), Value::Bytes(vec![0x33; 32])),
            (Value::Text("nbc_issuer_pk".into()), Value::Bytes(vec![0xAA; 32])),
            (Value::Text("nbc_signature".into()), Value::Bytes(vec![0xBB; 64])),
            (Value::Text("nbc_commitment".into()), Value::Bytes(vec![0xCC; 128])),
        ]);
        let map = response.as_map().unwrap();
        assert_eq!(extract_bytes(map, "nbc_issuer_pk"), vec![0xAA; 32]);
        assert_eq!(extract_bytes(map, "nbc_signature"), vec![0xBB; 64]);
        assert_eq!(extract_bytes(map, "nbc_commitment"), vec![0xCC; 128]);
    }

    #[test]
    fn nbc_fields_absent_returns_empty_and_does_not_panic() {
        // Pre-NBC Nabla servers — and dev nodes without an issued NBC
        // yet — omit nbc_* entirely. `get_bytes` must return Vec::new()
        // and the build path skips the field (proven by the conditional
        // pushes in update_fact_chain_confirmation).
        let response = Value::Map(vec![
            (Value::Text("nabla_node_pk".into()), Value::Bytes(vec![0x11; 32])),
            (Value::Text("nabla_signature".into()), Value::Bytes(vec![0x22; 64])),
        ]);
        let map = response.as_map().unwrap();
        assert!(extract_bytes(map, "nbc_issuer_pk").is_empty());
        assert!(extract_bytes(map, "nbc_signature").is_empty());
        assert!(extract_bytes(map, "nbc_commitment").is_empty());
    }

    #[test]
    fn nbc_fields_accept_cbor_array_encoding() {
        // Defense against the "Vec<u8> serialized as CBOR Array of
        // integers" case (sdk/src/nabla.rs:1276-1283 comment). If a
        // legacy Nabla server emits NBC bytes as CBOR Array instead of
        // CBOR Bytes, the SDK must still pick them up — same coercion
        // as nabla_node_id/nabla_signature.
        let arr_value: Vec<Value> = (0..32u8).map(|b| Value::Integer(b.into())).collect();
        let response = Value::Map(vec![
            (Value::Text("nbc_issuer_pk".into()), Value::Array(arr_value)),
        ]);
        let map = response.as_map().unwrap();
        let bytes = extract_bytes(map, "nbc_issuer_pk");
        assert_eq!(bytes.len(), 32);
        assert_eq!(bytes[0], 0);
        assert_eq!(bytes[31], 31);
    }

    // ── §10.0 FOB fee-claim: attestation response parsing ─────────────

    /// Round-trip a full attestation through the wire shape the Nabla
    /// handler emits (`{"status": "OK", "attestation": {...}}` body after
    /// envelope unwrap). Fails if the parser and the server-side struct
    /// drift on any field name.
    #[test]
    fn fob_claim_attestation_response_ok_roundtrips() {
        let att = axiom_core_logic::types::FobClaimAttestation {
            pool: axiom_core_logic::types::FOB_CLAIM_POOL_BOUNDED_FEE,
            validator_id: [7u8; 32],
            is_dev: true,
            amount: 123_456,
            linked_wallet_id: "dev@axiom.internal/abc123def0-P".to_string(),
            claim_tick: 42,
            epoch: 0,
            nabla_node_pk: [1u8; 32],
            nabla_signature: vec![2u8; 64],
            nbc_issuer_pk: vec![3u8; 32],
            nbc_signature: vec![4u8; 64],
            nbc_commitment: vec![5u8; 32],
        };
        let mut att_buf = Vec::new();
        ciborium::into_writer(&att, &mut att_buf).unwrap();
        let att_val: Value = ciborium::from_reader(att_buf.as_slice()).unwrap();
        let body = Value::Map(vec![
            (Value::Text("status".into()), Value::Text("OK".into())),
            (Value::Text("attestation".into()), att_val),
        ]);
        let parsed = parse_fob_claim_attestation_response(&body).expect("OK body must parse");
        assert_eq!(parsed.validator_id, [7u8; 32]);
        assert!(parsed.is_dev);
        assert_eq!(parsed.amount, 123_456);
        assert_eq!(parsed.linked_wallet_id, "dev@axiom.internal/abc123def0-P");
        assert_eq!(parsed.claim_tick, 42);
    }

    /// A refusal status must surface as an error carrying the status token
    /// (legible errors, §2) — and NEVER parse into an attestation.
    #[test]
    fn fob_claim_attestation_response_refusals_error() {
        for status in ["NO_POOL", "NOT_LINKED", "NOT_AUTHORITATIVE"] {
            let body = Value::Map(vec![
                (Value::Text("status".into()), Value::Text(status.into())),
                (Value::Text("attestation".into()), Value::Null),
            ]);
            let err = parse_fob_claim_attestation_response(&body)
                .expect_err("refusal must not parse");
            assert!(err.message.contains(status), "error must carry {status}: {}", err.message);
        }
    }

    /// "OK" with a null/missing attestation is a malformed server reply,
    /// not a success — the parser must refuse it rather than fabricate.
    #[test]
    fn fob_claim_attestation_response_ok_without_attestation_errors() {
        let null_att = Value::Map(vec![
            (Value::Text("status".into()), Value::Text("OK".into())),
            (Value::Text("attestation".into()), Value::Null),
        ]);
        assert!(parse_fob_claim_attestation_response(&null_att).is_err());
        let missing = Value::Map(vec![
            (Value::Text("status".into()), Value::Text("OK".into())),
        ]);
        assert!(parse_fob_claim_attestation_response(&missing).is_err());
    }

    // ── known_peers ingest (client learns Nabla addresses from responses) ──

    fn cbor_nabla_addr_v4(ip: [u8; 4], port: u16) -> Value {
        Value::Map(vec![(
            Value::Text("V4".into()),
            Value::Map(vec![
                (
                    Value::Text("ip".into()),
                    Value::Array(ip.iter().map(|b| Value::from(*b)).collect()),
                ),
                (Value::Text("port".into()), Value::from(port)),
            ]),
        )])
    }

    #[test]
    fn nabla_address_v4_and_v6_decode_to_host_port() {
        // Shape confirmed against scripts/pmc.py::_nabla_address_to_str +
        // the real ciborium encoding of NablaAddress (externally-tagged).
        assert_eq!(
            nabla_address_to_host_port(&cbor_nabla_addr_v4([10, 0, 0, 5], 7300)),
            Some("10.0.0.5:7300".to_string())
        );
        let v6 = Value::Map(vec![(
            Value::Text("V6".into()),
            Value::Map(vec![
                (
                    Value::Text("ip".into()),
                    Value::Array((0..16u8).map(|_| Value::from(0u8)).collect()),
                ),
                (Value::Text("port".into()), Value::from(7300u16)),
            ]),
        )]);
        assert_eq!(
            nabla_address_to_host_port(&v6),
            Some("[0:0:0:0:0:0:0:0]:7300".to_string())
        );
        // Garbage shapes decode to None, never panic.
        assert_eq!(nabla_address_to_host_port(&Value::Text("nope".into())), None);
    }

    #[test]
    fn ingest_known_peers_teaches_the_picker_new_addresses() {
        use std::path::PathBuf;
        let picker = crate::nabla_picker::NablaPicker::new_from_addrs(
            vec!["seed:7300".to_string()],
            PathBuf::from("/tmp/nabla_picker_ingest_test_unused"),
        );
        // A RegisterAck (externally-tagged) carrying two known_peers — one of
        // them a node that moved to a new address the client wasn't seeded with.
        let peer = |ip: [u8; 4], port: u16| {
            Value::Map(vec![
                (Value::Text("node_id".into()), Value::Array(vec![])),
                (Value::Text("address".into()), cbor_nabla_addr_v4(ip, port)),
                (Value::Text("last_seen_tick".into()), Value::from(1u16)),
            ])
        };
        let ack = Value::Map(vec![(
            Value::Text("RegistrationAck".into()),
            Value::Map(vec![(
                Value::Text("known_peers".into()),
                Value::Array(vec![peer([192, 168, 1, 9], 7300), peer([203, 0, 113, 7], 7305)]),
            )]),
        )]);

        ingest_known_peers(&picker, &ack);
        let snap = picker.alive_snapshot();
        assert!(snap.iter().any(|a| a == "192.168.1.9:7300"), "learned peer 1; got {snap:?}");
        assert!(snap.iter().any(|a| a == "203.0.113.7:7305"), "learned peer 2 (moved node); got {snap:?}");
        // Idempotent — a second ingest of the same peers doesn't duplicate.
        ingest_known_peers(&picker, &ack);
        assert_eq!(
            picker.alive_snapshot().iter().filter(|a| *a == "192.168.1.9:7300").count(),
            1
        );
    }

    // ── KI#121: the walk re-picks after a redirect ─────────────────────────
    fn s(v: &[&str]) -> Vec<String> { v.iter().map(|x| x.to_string()).collect() }

    /// The rule: a fresh pick taken after the redirect extends the queue with
    /// (1) addresses the walk has never seen, first, then (2) a second pass
    /// over the ones already asked — never duplicating what is still waiting.
    /// Mutation: dropping the `!waiting.contains` guard duplicates `c`; dropping
    /// the second loop loses the second pass (`a`, `b`) and the KI's fix.
    #[test]
    fn extend_walk_after_redirect_queues_new_addresses_then_a_second_pass() {
        let mut queue = s(&["a", "b", "c"]);
        // `a` and `b` were asked (both redirected); `c` is still waiting.
        let added = extend_walk_after_redirect(&mut queue, 2, s(&["c", "d", "b", "a", "e"]));
        assert_eq!(added, 4, "d, e (new) + b, a (second pass); c is already waiting");
        // Within each group the fresh pick's (shuffled) order is kept: d,e then b,a.
        assert_eq!(queue, s(&["a", "b", "c", "d", "e", "b", "a"]));
        // Order matters: the never-asked addresses are tried before the retry.
        assert!(queue[3..5].iter().all(|x| x == "d" || x == "e"));
    }

    /// A fresh pick with nothing new and every asked node already re-queued
    /// appends nothing — the extension cannot grow a queue without bound.
    #[test]
    fn extend_walk_after_redirect_is_idempotent_and_clamps_the_index() {
        let mut queue = s(&["a", "b"]);
        assert_eq!(extend_walk_after_redirect(&mut queue, 2, s(&["a", "b"])), 2);
        assert_eq!(queue, s(&["a", "b", "a", "b"]));
        // Second call at the same position: a and b are now WAITING → nothing.
        assert_eq!(extend_walk_after_redirect(&mut queue, 2, s(&["a", "b"])), 0);
        assert_eq!(queue.len(), 4);
        // An out-of-range index is clamped, not a panic (walk exhausted).
        let mut q = s(&["a"]);
        assert_eq!(extend_walk_after_redirect(&mut q, 99, s(&["a", "z"])), 2);
        assert_eq!(q, s(&["a", "z", "a"]));
    }

    #[test]
    fn ingest_known_peers_tolerates_missing_or_malformed_field() {
        use std::path::PathBuf;
        let picker = crate::nabla_picker::NablaPicker::new_from_addrs(
            vec!["seed:7300".to_string()],
            PathBuf::from("/tmp/nabla_picker_ingest_test_unused2"),
        );
        // A reject with no known_peers at all — must be a no-op, not a panic.
        let rej = Value::Map(vec![(
            Value::Text("RegisterRejected".into()),
            Value::Map(vec![(Value::Text("reason".into()), Value::Text("invalid".into()))]),
        )]);
        ingest_known_peers(&picker, &rej);
        assert_eq!(picker.alive_snapshot(), vec!["seed:7300".to_string()]);
    }
}

#[cfg(test)]
mod chaos_gate_tests {
    use super::chaos_should_force_fail;

    /// KI#184 — the first attempt fails (that is the point); the sweep's retry
    /// does not, so a transition can never become permanently unregisterable.
    #[test]
    fn the_chaos_fails_the_first_attempt_only() {
        assert!(chaos_should_force_fail(false, true), "first attempt on a picked transition fails");
        assert!(!chaos_should_force_fail(true, true), "a retry of a picked transition is let through");
        assert!(!chaos_should_force_fail(false, false), "an unpicked transition is untouched");
        assert!(!chaos_should_force_fail(true, false));
    }

    /// The owner 2026-09-17 — the opt-out exists so YPX-001 §1.5.1a inheritance can
    /// be tested at all (it needs TWO unresolved links at once, and the sweep
    /// resolves the first before the second exists). It must be OFF unless the
    /// env var says otherwise, and it must NEVER change the unpicked case.
    #[test]
    fn the_retry_exemption_is_opt_out_and_defaults_to_on() {
        // Default: KI#184's protection holds — this is the guarantee that
        // matters, because losing it wedges wallets permanently.
        std::env::remove_var("AXIOM_CHAOS_NABLA_REGISTER_FAIL_RETRIES");
        assert!(!chaos_should_force_fail(true, true),
                "with the switch unset a retry MUST be let through (KI#184)");

        // ⚠ THE OPT-IN ONLY EXISTS UNDER THE `chaos` FEATURE, and that is a
        // property worth pinning rather than working around: a release build
        // cannot be talked into holding a link unresolved by setting an env
        // var, because the branch is not compiled. Preflight runs this suite
        // WITHOUT the feature, which is exactly where the switch must be inert.
        std::env::set_var("AXIOM_CHAOS_NABLA_REGISTER_FAIL_RETRIES", "1");
        #[cfg(not(feature = "chaos"))]
        assert!(!chaos_should_force_fail(true, true),
                "without the chaos feature the env var MUST do nothing");
        #[cfg(feature = "chaos")]
        {
            assert!(chaos_should_force_fail(true, true),
                    "opted in, a retry of a PICKED transition fails");
            // ...but an UNPICKED transition is still untouched: the switch
            // widens WHICH ATTEMPTS fail, never WHICH TRANSITIONS are chosen.
            assert!(!chaos_should_force_fail(true, false),
                    "the switch must not touch transitions the roll did not pick");
            assert!(!chaos_should_force_fail(false, false));

            // Any value other than "1" is off — no accidental truthiness.
            std::env::set_var("AXIOM_CHAOS_NABLA_REGISTER_FAIL_RETRIES", "0");
            assert!(!chaos_should_force_fail(true, true), "\"0\" must not enable it");
        }
        std::env::remove_var("AXIOM_CHAOS_NABLA_REGISTER_FAIL_RETRIES");
    }
}

#[cfg(test)]
mod wave5_sweep_tests {
    // ── ForkSettlement wave 5: the native inherited-scar sweep ──

    fn wave5_wallet(tag: &str, inherited: Vec<[u8; 32]>) -> crate::Wallet<crate::FsStorage, crate::DesktopPlatform> {
        let base = std::env::temp_dir().join(format!("axm-wave5-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mut w = crate::Wallet::create(
            "w", "w@axiom.internal", "k", &base.to_string_lossy(),
            crate::FsStorage::new(), crate::DesktopPlatform,
        ).unwrap();
        let link = axiom_core_logic::types::FactLink {
            tx_id: [7; 32], previous_state_id: [0; 32], new_state_id: [2; 32], amount: 100, required_k: 3,
            tick: 0, witnesses: Vec::new(), nabla_confirmation: None, burn_proof: None,
            burn_target_tx_id: None, sender_anchor: None, is_dev_class: false, recall_proof: None,
            out_of_order_confirmation: None, inherited_scar_txids: inherited,
            inherited_scar_resolutions: Vec::new(), receiver_witness: None,
        };
        let mut b = Vec::new();
        ciborium::into_writer(&axiom_core_logic::types::FactChain { checkpoint: None, links: vec![link] }, &mut b).unwrap();
        w.set_fact_chain(Some(b)).unwrap();
        w
    }

    /// Test 20 — the sweep reports SETTLING with the MIN remaining over the
    /// nodes asked, splices only when every answer is SETTLED (R21 §9k: ≥ 2,
    /// all agree), and a lone settled answer among settling ones never clears.
    /// The picker shuffles, so repeat. Mutations: first settled wins → red
    /// (every round); use the first answer only → red.
    #[test]
    fn resolve_inherited_scars_reports_settling_min_remaining() {
        use crate::redeem::txid_mock::*;
        use axiom_sdk_core::inherited_sweep::SweepDecision;
        let (p, e, t) = origin(5);
        for round in 0..10 {
            // Real class, floor 200 s: remaining 100 / 10 / 60.
            let mock = AttMock::new(vec![
                ("n1:1", Some(att(t, &p, e, 1_000, 1_100))),
                ("n2:2", Some(att(t, &p, e, 1_000, 1_190))),
                ("n3:3", Some(att(t, &p, e, 1_000, 1_140))),
            ]);
            let mut w = wave5_wallet(&format!("settling{round}"), vec![t]);
            let out = super::resolve_inherited_scars_via(&mut w, &mock, &picker(&["n1:1", "n2:2", "n3:3"]), accept_all, false);
            assert_eq!(out, super::SweepOutcome { applied: 0, decision: SweepDecision::Settling { retry_after_secs: 10, pending: 1 } });
            assert_eq!(w.count_inherited_scars(), 1);

            // R21 (§9k): ONE node of three SETTLED is not settled — the wait
            // stands (min remaining of the others: 200 − 120 = 80), nothing spliced.
            let mock = AttMock::new(vec![
                ("n1:1", Some(att(t, &p, e, 1_000, 1_100))),
                ("n2:2", Some(att(t, &p, e, 1_000, 1_250))),
                ("n3:3", Some(att(t, &p, e, 1_000, 1_120))),
            ]);
            let out = super::resolve_inherited_scars_via(&mut w, &mock, &picker(&["n1:1", "n2:2", "n3:3"]), accept_all, false);
            assert_eq!(out, super::SweepOutcome { applied: 0, decision: SweepDecision::Settling { retry_after_secs: 80, pending: 1 } });
            assert_eq!(w.count_inherited_scars(), 1, "a lone settled answer never clears");

            // All three SETTLED (agree) → spliced, persisted, Proceed.
            let mock = AttMock::new(vec![
                ("n1:1", Some(att(t, &p, e, 1_000, 1_200))),
                ("n2:2", Some(att(t, &p, e, 1_000, 1_250))),
                ("n3:3", Some(att(t, &p, e, 1_000, 1_220))),
            ]);
            let out = super::resolve_inherited_scars_via(&mut w, &mock, &picker(&["n1:1", "n2:2", "n3:3"]), accept_all, false);
            assert_eq!(out, super::SweepOutcome { applied: 1, decision: SweepDecision::Proceed });
            assert_eq!(w.count_inherited_scars(), 0, "the settled resolution cleared the inherited origin");
        }

        // No answer verifies (verifier refuses) → no Nabla-signed "now" to bound
        // the §9m wait against → Proceed, nothing spliced. (The bounded wait on
        // a VERIFIED unvouched answer: `send::tests::inherited_gate_waits_*`.)
        let mut w2 = wave5_wallet("unvouched", vec![t]);
        let mock = AttMock::new(vec![("n1:1", Some(att(t, &p, e, 1_000, 1_100)))]);
        let out = super::resolve_inherited_scars_via(&mut w2, &mock, &picker(&["n1:1"]), |_| false, false);
        assert_eq!(out, super::SweepOutcome { applied: 0, decision: SweepDecision::Proceed });
        // No inherited origin → NO Nabla IO at all.
        let mut w3 = wave5_wallet("none", vec![]);
        let mock = AttMock::new(vec![("n1:1", None)]);
        let _ = super::resolve_inherited_scars_via(&mut w3, &mock, &picker(&["n1:1"]), accept_all, false);
        assert_eq!(mock.calls(), 0, "a chain with no inherited txid must not query Nabla");
    }
}

#[cfg(test)]
mod ki232_declared_anchor {
    use super::declared_for_register;
    use axiom_sdk_core::wallet::DeclaredAnchor;

    fn a(balance: u64) -> DeclaredAnchor {
        DeclaredAnchor { balance, hibernation_until: balance + 1, wall_clock_lock: balance + 2, emission_claimed_epoch: balance + 3, stake_floor_until: balance + 4, wallet_format: axiom_core_logic::types::WalletFormat::CURRENT }
    }

    /// A late retry of #1 after #2 was sent: the wallet now holds #2's balance;
    /// the register must still declare #1's, or Nabla cannot recompute #1's
    /// produced state and never admits it as a producer (live ypx001 [5]).
    #[test]
    fn late_retry_declares_the_stored_anchor_not_the_current_state() {
        assert_eq!(declared_for_register(Some(a(1_000)), a(500)), a(1_000));
    }

    #[test]
    fn on_time_register_declares_the_current_state() {
        assert_eq!(declared_for_register(None, a(500)), a(500));
    }
}

/// `adversary_pinned_door` — the ONE read of the door pin. MUTATION (run 2026-09-30): make it
/// return `None` unconditionally ⇒ RED here.
#[cfg(all(test, feature = "adversary-sim"))]
mod adversary_door_pin_tests {
    #[test]
    fn door_pin_reads_the_env_trimmed_and_blank_is_off() {
        let k = "AXIOM_ADVERSARY_REGISTER_DOOR";
        std::env::set_var(k, "  127.0.0.1:7301 ");
        assert_eq!(super::adversary_pinned_door().as_deref(), Some("127.0.0.1:7301"));
        std::env::set_var(k, "   ");
        assert_eq!(super::adversary_pinned_door(), None, "blank = not pinned");
        std::env::remove_var(k);
        assert_eq!(super::adversary_pinned_door(), None);
    }
}
