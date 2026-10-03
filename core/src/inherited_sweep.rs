//! Inherited-scar SWEEP — the ONE SDK decision module for "which inherited
//! origins does this wallet still wait on, what did the Nabla nodes say about
//! them, and may a FRESH send proceed?" (AXIOM_DESIGN_ForkSettlement.md §4 R3 /
//! R21 / Q4, KI#221 — SDK wave 5). Pure: no IO. Both clients call it and differ
//! only in how they fetch:
//!
//! * native `axiom-sdk` — `nabla::resolve_inherited_scars` (blocking fan-out
//!   via the picker, `redeem::query_nabla_txid_all`) and the redeem fetch
//!   (`redeem::fetch_trusted_txid_attestation`);
//! * WASM — `machines::send::SendMachine` (yielded `IoRequest::NablaTcp`, one
//!   `QueryTxidRequest` per origin × node) and `machines::redeem::RedeemMachine`.
//!
//! ⚠ RULE 5 — everything here is CONVENIENCE. The load-bearing rule is Core's:
//! `fact::origin_settled_link` / `origin_settled_cl5` (whether an origin clears)
//! and `verify_fact_link_internal` (whether a stored resolution is genuine). An
//! SDK that skips this module walks the wallet into Lambda's consent gate on a
//! transient scar; it cannot clear anything Core would not. This module only
//! READS Core's definitions (RULE 1 — the KI#62 shape must not recur):
//! * which inherited txids are open — `FactLink::inherited_unresolved_txids`;
//! * whether an attestation is genuine — `fact::txid_attestation_signature_valid`;
//! * whether/when its origin settles — `fact::origin_settled_link` /
//!   `fact::origin_settle_ready_at`.
//!
//! Units: `ready_at` and `nabla_tick` are the VOUCHING node's own wall-clock
//! seconds. `remaining_secs = ready_at − nabla_tick` is a DURATION on that one
//! node's clock — never compared with a local clock or another node's
//! (memory: "TICK = VECTOR, WALL CLOCK = UNIT"). Design §4 writes
//! `ScarSettling { ready_at_tick }`; the SDK surfaces the duration instead
//! (plan ambiguity A1) because a node's tick means nothing to the caller.

use alloc::boxed::Box;
use alloc::format;
use alloc::vec::Vec;

use axiom_core_logic::types::{FactChain, NablaTxidAttestation};

use crate::errors::{ErrorCode, SdkError, SdkResult};
use crate::types::OriginSettlement;

/// R21 — how many Nabla nodes the SDK asks per origin (design §5 residual 4).
/// Native fan-out asks 3 picker-chosen nodes; the WASM machines ask up to this
/// many addresses and collect EVERY answer (no early stop — the §9k rule needs
/// all of them).
pub const NODES_PER_ORIGIN: usize = 3;

/// R21 (the owner's ruling, ForkSettlement §9k) — an origin reads SETTLED only when
/// at least this many nodes answered AND every answer is `Settled`.
/// ~~"first settled answer wins"~~ — one bad node among an honest receiver's
/// picks decided (the c17f shape). Now a lone bad node can only cause a wait,
/// never a false settled. An answer that does not verify counts as a
/// disagreeing answer (`Unvouched`), not as silence.
pub const MIN_AGREEING_ANSWERS: usize = 2;

/// Plan A10 — cap on DISTINCT inherited origins one WASM send queries (each is
/// up to `NODES_PER_ORIGIN` sequential TOT-tunnelled round trips). Origins past
/// the cap are not asked and read as `Unvouched` → the send proceeds (the scar
/// stays; the consent gate decides — fail-closed toward the protocol, never
/// toward a silent clear).
pub const MAX_ORIGINS_PER_SEND: usize = 8;

/// One inherited origin a link still waits on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WantedOrigin {
    /// `tx_id` of the link that inherited it (a self-send writes TWO links
    /// under one txid — the splice disambiguates by `source_txid` too).
    pub link_txid: [u8; 32],
    /// The inherited ORIGIN txid (the one Nabla is asked about).
    pub source_txid: [u8; 32],
    /// The link's own k-signed class — selects the settle floor Core applies.
    pub is_dev_class: bool,
    /// §9m bound — the Nabla-signed `committed_at_tick` of the link that
    /// inherited the origin (its `nabla_confirmation`); `None` when the link
    /// has no confirmation (or a zero tick). The unvouched-origin wait is
    /// measured from it ([`wait_unless_held`]); absent ⇒ no wait.
    pub link_committed_at_tick: Option<u64>,
}

/// Every (link, origin) still open, via Core's ONE filter
/// (`FactLink::inherited_unresolved_txids`). Chain order.
pub fn wanted_origins(chain: &FactChain) -> Vec<WantedOrigin> {
    let mut out = Vec::new();
    for link in &chain.links {
        for t in link.inherited_unresolved_txids() {
            out.push(WantedOrigin {
                link_txid: link.tx_id, source_txid: *t, is_dev_class: link.is_dev_class,
                link_committed_at_tick: link.nabla_confirmation.as_ref()
                    .map(|c| c.committed_at_tick).filter(|t| *t != 0),
            });
        }
    }
    out
}

/// `wanted_origins` over the wallet's stored chain bytes (typed decode; a
/// chain that does not decode is an error, §13 — no fallback).
pub fn wanted_origins_from_cbor(chain_cbor: &[u8]) -> SdkResult<Vec<WantedOrigin>> {
    let chain: FactChain = ciborium::from_reader(chain_cbor).map_err(|e| SdkError::fatal(
        ErrorCode::FactChainCorrupted,
        format!("inherited sweep: stored FACT chain does not decode: {e}"),
    ))?;
    Ok(wanted_origins(&chain))
}

/// The distinct origin txids, first-seen order (one query per origin even when
/// several links inherited it — transitive inheritance repeats txids).
pub fn distinct_sources(wanted: &[WantedOrigin]) -> Vec<[u8; 32]> {
    let mut out: Vec<[u8; 32]> = Vec::new();
    for w in wanted {
        if !out.contains(&w.source_txid) {
            out.push(w.source_txid);
        }
    }
    out
}

/// Pre-verify EXACTLY what Core will check before a resolution is stored or an
/// attestation is ranked (splice discipline — never persist what Core would
/// reject): Core's `fact::txid_attestation_signature_valid` (Ed25519 over the
/// ONE payload builder + mandatory NBC anchor). Not a copy (RULE 1).
pub fn attestation_preverify(att: &NablaTxidAttestation) -> bool {
    axiom_core_logic::fact::txid_attestation_signature_valid(att)
}

/// What ONE node's attestation says about ONE origin.
#[derive(Debug, Clone)]
pub enum OriginAnswer {
    /// Core's `origin_settled_link` holds — splice it and the origin clears.
    Settled(Box<NablaTxidAttestation>),
    /// Registered and vouched, not yet at the settle floor.
    Settling {
        /// `origin_settle_ready_at` — the node's own clock.
        ready_at: u64,
        /// `ready_at − nabla_tick` on that node (a duration).
        remaining_secs: u64,
    },
    /// No verifiable vouch: unsigned / forged / no NBC anchor / about another
    /// txid / the node signed `Unknown` (not registered, not grounded there
    /// yet, contested, re-deriving) / Redeem kind.
    Unvouched,
    /// ForkSettlement §9p — the node SIGNED `OriginVouchStatus::Held`: the
    /// origin descends from a fork or a held receive in its records. A REAL
    /// scar — not waited on past the first settle window ([`wait_unless_held`],
    /// F-4 (c)); [`decide`] does not count it as pending. LIVENESS ONLY: it
    /// clears nothing. ~~"one node saying it is enough ([`select`]) because a
    /// lie only makes the consent prompt appear sooner"~~ — the consent prompt
    /// offers BURN, so one liar could move honest VALUE (F-4, 2026-10-01): a
    /// hold now needs ≥ 2 `Held` answers or no vouch beside it
    /// ([`select_with_avoid`]).
    Held,
}

/// Equality over the SIGNED fields (`NablaTxidAttestation` has no `PartialEq`).
impl PartialEq for OriginAnswer {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (OriginAnswer::Settled(a), OriginAnswer::Settled(b)) => {
                a.txid == b.txid && a.status == b.status && a.nabla_tick == b.nabla_tick
                    && a.origin == b.origin && a.sender_registered_at_tick == b.sender_registered_at_tick
                    && a.nabla_node_pk == b.nabla_node_pk && a.nabla_signature == b.nabla_signature
                    && a.oods_size == b.oods_size && a.oods_healthy == b.oods_healthy // R53 (W7a)
                    && a.origin_status == b.origin_status // §9p
            }
            (OriginAnswer::Settling { ready_at: a, remaining_secs: ar },
             OriginAnswer::Settling { ready_at: b, remaining_secs: br }) => a == b && ar == br,
            (OriginAnswer::Unvouched, OriginAnswer::Unvouched) => true,
            (OriginAnswer::Held, OriginAnswer::Held) => true,
            _ => false,
        }
    }
}

/// Classify an attestation the caller has ALREADY pre-verified
/// (`attestation_preverify`). The seam exists because an SDK unit test cannot
/// mint an NBC-anchored attestation (Core's fixture is `cfg(test)`-private —
/// plan A8); production code calls [`classify`].
///
/// ForkSettlement §9p: an attestation about `source_txid` whose SIGNED
/// `origin_status` is `Held` classifies as [`OriginAnswer::Held`] — the node
/// says the origin is held, so the wallet stops waiting on it. (Core's settle
/// rule never holds under `Held`, so the order against `Settled` is moot.)
pub fn classify_verified(att: &NablaTxidAttestation, source_txid: &[u8; 32], is_dev_class: bool) -> OriginAnswer {
    if att.origin_status == axiom_core_logic::types::OriginVouchStatus::Held && &att.txid == source_txid {
        return OriginAnswer::Held;
    }
    if axiom_core_logic::fact::origin_settled_link(att, source_txid, is_dev_class) {
        return OriginAnswer::Settled(Box::new(att.clone()));
    }
    match axiom_core_logic::fact::origin_settle_ready_at(att, source_txid, is_dev_class) {
        Some(ready_at) => OriginAnswer::Settling {
            ready_at,
            remaining_secs: ready_at.saturating_sub(att.nabla_tick),
        },
        None => OriginAnswer::Unvouched,
    }
}

/// `attestation_preverify` ∧ `classify_verified` — a forged "settling" answer
/// can never make the wallet wait, and a forged "settled" one is never spliced.
pub fn classify(att: &NablaTxidAttestation, source_txid: &[u8; 32], is_dev_class: bool) -> OriginAnswer {
    if !attestation_preverify(att) {
        return OriginAnswer::Unvouched;
    }
    classify_verified(att, source_txid, is_dev_class)
}

/// R21 — among several nodes' answers for ONE origin:
/// * `Settled` (the first) iff ≥ [`MIN_AGREEING_ANSWERS`] answers and ALL are
///   `Settled` (§9k ruling);
/// * `Held` iff the hold is CORROBORATED (≥ 2 `Held` answers) or
///   UNCONTRADICTED (one `Held`, and no other answer is `Settled`/`Settling`)
///   — ForkSettlement §9p, narrowed by F-4 (below);
/// * else the `Settling` with the MINIMUM remaining time;
/// * else, if some node said settled but the answers do not agree (a lone
///   settled answer, or settled beside an unvouched one), `Settling` with
///   `remaining_secs =` [`UNAGREED_RETRY_SECS`] — a WAIT and re-ask, never a
///   clear (~~`0`~~: a zero wait made the caller re-ask in a tight loop);
/// * else `Unvouched`.
///
/// **F-4 (Fable review 2026-10-01, ruled; RULE 5 convenience, no protocol
/// change).** ~~"`Held` if ANY answer is `Held` — one node's signed hold is
/// enough to stop WAITING; a lying node only brings the consent prompt
/// forward"~~ — WRONG as an economic claim: the consent prompt is where the
/// wallet offers BURN, so ONE sticky lying node turned settleable money into
/// consent-only money and the honest user's VALUE moved to `BURN_ADDRESS` on
/// one unverifiable word. Now a LONE `Held` CONTRADICTED by ≥ 1 vouch
/// (`Settled`/`Settling`) is set aside: the answer is chosen from the others
/// (a wait — never a clear: `Settled` still needs ≥ 2 answers ALL settled) and
/// the `Held` node is returned in [`Selection::avoid`] so the caller re-asks
/// OTHER nodes next round (native: `NablaPicker::mark_disagreeing`; WASM: one
/// spare address in the same sweep). The node is either lying or alone in
/// holding the fork — either way the next round decides. In a genuine fork
/// the fork-less nodes are the wrong ones and `Held` SHOULD win, which is why
/// this does not weaken Core: Core settles only on SPLICED attestations, and
/// splicing needs ≥ 2 agreeing `Settled` (two fork-less nodes is the stated
/// synchrony residual, F-10, unchanged by this). Fable proposed the rule for
/// ≥ 2 vouches; the 1-vouch case ({Held, Settling}) is covered by ruling (b) —
/// a `Held` with a vouch beside it may not lead to the burn prompt.
#[derive(Debug, Clone, PartialEq)]
pub struct Selection {
    /// The answer the sweep decides on (then [`wait_unless_held`]).
    pub answer: OriginAnswer,
    /// Indices (into the answers given to [`select_with_avoid`]) of the nodes
    /// to avoid next round — today only a lone CONTRADICTED `Held` (F-4).
    pub avoid: Vec<usize>,
}

/// The wait after a settled answer WITHOUT agreement (R21): one tick — the
/// soonest another node's answer can differ. Never 0 (a retry loop that
/// re-asks the same nodes immediately).
pub const UNAGREED_RETRY_SECS: u64 = axiom_core_logic::types::ticks_to_secs(1);

/// [`select_with_avoid`]'s answer — for callers (and tests) that do not route.
pub fn select(answers: impl IntoIterator<Item = OriginAnswer>) -> OriginAnswer {
    select_with_avoid(answers).answer
}

/// THE selection rule (see the doc above [`Selection`]) — ONE owner for the
/// native sweep (`axiom-sdk` `nabla::resolve_inherited_scars_via`) and the
/// WASM `SendMachine` (RULE 1).
pub fn select_with_avoid(answers: impl IntoIterator<Item = OriginAnswer>) -> Selection {
    let answers: Vec<OriginAnswer> = answers.into_iter().collect();
    let settled = answers.iter().filter(|a| matches!(a, OriginAnswer::Settled(_))).count();
    if settled >= MIN_AGREEING_ANSWERS && settled == answers.len() {
        return Selection { answer: answers.into_iter().next().unwrap_or(OriginAnswer::Unvouched), avoid: Vec::new() };
    }
    let held: Vec<usize> = answers.iter().enumerate()
        .filter(|(_, a)| matches!(a, OriginAnswer::Held)).map(|(i, _)| i).collect();
    let vouched = answers.iter()
        .filter(|a| matches!(a, OriginAnswer::Settled(_) | OriginAnswer::Settling { .. })).count();
    // F-4 (b): a hold leads to the consent/burn prompt only when CORROBORATED
    // (≥ 2 Held) or UNCONTRADICTED (no vouch beside it).
    if held.len() >= 2 || (held.len() == 1 && vouched == 0) {
        return Selection { answer: OriginAnswer::Held, avoid: Vec::new() };
    }
    // F-4 (a): a lone CONTRADICTED Held (held.len() == 1, vouched ≥ 1) falls
    // through — it is not a settled answer, so it can never help clear — and
    // its node is avoided next round.
    let avoid = held;
    let mut best = OriginAnswer::Unvouched;
    let mut unagreed: Option<OriginAnswer> = None; // a settled answer without agreement
    for a in answers {
        match (&best, &a) {
            (_, OriginAnswer::Settled(att)) if unagreed.is_none() => {
                unagreed = Some(OriginAnswer::Settling {
                    ready_at: att.nabla_tick.saturating_add(UNAGREED_RETRY_SECS),
                    remaining_secs: UNAGREED_RETRY_SECS,
                })
            }
            (OriginAnswer::Unvouched, OriginAnswer::Settling { .. }) => best = a,
            (OriginAnswer::Settling { remaining_secs: b, .. }, OriginAnswer::Settling { remaining_secs: r, .. })
                if r < b => best = a,
            _ => {}
        }
    }
    let answer = match (best, unagreed) {
        (OriginAnswer::Unvouched, Some(wait)) => wait,
        (b, _) => b,
    };
    Selection { answer, avoid }
}

/// ForkSettlement §9m (live finding 2026-09-29) — an origin NO node vouches
/// (`select` gave `Unvouched`) is a WAIT, not a real scar, while it is YOUNG and
/// the wallet does not KNOW it is held. Returns the answer the send pre-flight
/// decides on: `Unvouched` ⇒ `Settling` for one tick ([`UNVOUCHED_RETRY_SECS`];
/// `ready_at` 0 — no node gave a time) iff ALL of:
/// * the wallet's W7e `provenance_held` does not name it;
/// * the inheriting link's Nabla-signed `committed_at_tick` is known
///   (`WantedOrigin::link_committed_at_tick`) — absent ⇒ no wait;
/// * a node answered this round (`now_secs` = the latest `nabla_tick` among the
///   pre-verified answers — Nabla-signed, never the local clock) — absent ⇒ no wait;
/// * `now_secs < committed_at_tick + 2 × fact::settle_floor_secs(link class)`
///   (Core's ONE floor, RULE 1). Past the bound the origin is an ordinary scar:
///   the send proceeds to the consent gate and `diagnose()` offers the burn.
/// [`OriginAnswer::Held`] (ForkSettlement §9p: a node SIGNED that the origin is
/// held — a real scar, even when the wallet's Held list does not name it, e.g.
/// the TRANSITIVE origin a laundering receiver inherits) is returned unchanged
/// EXCEPT within the FIRST settle window (`now < committed + 1 × settle floor`,
/// same Nabla-signed measure) when the wallet does not KNOW it is held: then it
/// waits one tick too — F-4 ruling (c), "never auto-suggest burn within the
/// first settle window" (a `Held` reaching here is already corroborated or
/// uncontradicted, [`select_with_avoid`]). ~~"`Held` is never waited on"~~
/// (§9p as built 2026-09-30) — superseded 2026-10-01 by F-4. Anything else is
/// returned unchanged. Burns never wait at all ([`decide`]).
///
/// Why the wait exists: an `Unvouched` answer is a node's signed `Unknown` —
/// WAIT (an input not yet grounded at that node — a record still in flight, or
/// the §9m genesis-claim binding defect), contested, "no record" — or an
/// answer that failed verification. ~~Nabla signs the SAME empty attestation
/// for WAIT and HELD~~ (true until §9p, 2026-09-30: the signed
/// `origin_status` now tells them apart). Treating `Unvouched` as a real scar at once
/// (~~plan A2: "`Unvouched` everywhere asked = contested / not registered →
/// `Proceed`"~~) walked an honest receiver into Lambda's consent gate
/// (`E_LAMBDA_SCAR_CONSENT_REQUIRED`) on money that would have settled. The
/// BOUND is why a sender that never registers a cheque cannot freeze the
/// receiver: it delays the receiver's sends by at most 2 × settle, then the
/// scar is ordinary, with the burn exit (the stranded-wallet class the "held →
/// burn to release" rule exists to prevent). The committed tick is a TARDIS
/// tick VALUE (unix-second encoded) and `nabla_tick` a node's `virtual_secs`:
/// the SAME encoding on two Nabla clocks — a bound for a convenience wait
/// (RULE 5), never a settle decision (that is Core's `origin_settled_link`).
/// ~~A signed wait-vs-held field on the attestation (Core `txid_attest_payload`,
/// a rotation) stays a simplification-pass item.~~ — BUILT as §9p
/// (`NablaTxidAttestation::origin_status`, 2026-09-30); the bound stays for
/// `Unknown`, and `provenance_held` stays (still valid: it names the direct
/// cheque even when every node asked answered `Unknown`).
pub fn wait_unless_held(
    answer: OriginAnswer,
    wanted: &WantedOrigin,
    provenance_held: Option<&[[u8; 32]]>,
    now_secs: Option<u64>,
) -> OriginAnswer {
    // `age` = how long since the inheriting link committed, on Nabla-signed
    // ticks; `None` (no committed tick / no verified answer) ⇒ no wait (§9m).
    let age = match (wanted.link_committed_at_tick, now_secs) {
        (Some(c), Some(now)) => Some(now.saturating_sub(c)),
        _ => None,
    };
    let floor = axiom_core_logic::fact::settle_floor_secs(wanted.is_dev_class);
    let young = age.is_some_and(|a| a < 2 * floor);
    // F-4 (c) — never lead to the burn prompt within the FIRST settle window.
    let first_window = age.is_some_and(|a| a < floor);
    let known_held = provenance_held.is_some_and(|h| h.contains(&wanted.source_txid));
    match answer {
        OriginAnswer::Unvouched if young && !known_held => {
            OriginAnswer::Settling { ready_at: 0, remaining_secs: UNVOUCHED_RETRY_SECS }
        }
        OriginAnswer::Held if first_window && !known_held => {
            OriginAnswer::Settling { ready_at: 0, remaining_secs: UNVOUCHED_RETRY_SECS }
        }
        other => other,
    }
}

/// The latest `nabla_tick` among the answers that pass `verified` — the
/// Nabla-signed "now" [`wait_unless_held`] measures the bound against. `None`
/// when no answer verifies (no wait).
pub fn latest_verified_nabla_tick<'a>(
    answers: impl IntoIterator<Item = &'a NablaTxidAttestation>,
    verified: impl Fn(&NablaTxidAttestation) -> bool,
) -> Option<u64> {
    answers.into_iter().filter(|a| verified(a)).map(|a| a.nabla_tick).max()
}

/// The wait for an unvouched, un-held origin (§9m): one tick — the soonest a
/// node's records (and so its vouch) can change. Never 0 (a tight re-ask loop).
pub const UNVOUCHED_RETRY_SECS: u64 = axiom_core_logic::types::ticks_to_secs(1);

/// The send pre-flight verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SweepDecision {
    /// Nothing is settling — submit (a still-scarred link meets the consent
    /// gate, which is the protocol's behaviour for a real scar).
    Proceed,
    /// ≥ 1 origin is registered but not yet settled — refuse and wait.
    Settling {
        /// The LONGEST remaining wait among the settling origins (retrying
        /// after it clears every one of them in one go).
        retry_after_secs: u64,
        /// How many origins are settling.
        pending: u32,
    },
}

/// Q4 — `Settling` iff ≥ 1 wanted origin's SELECTED answer (post-select,
/// post-splice) is `Settling`. `Unvouched` reaches here only when the wallet
/// KNOWS the origin is held (callers pass every answer through
/// [`wait_unless_held`] first — §9m), when the bound has passed, or when a
/// settled splice was refused; `Held` (§9p) whenever a node signed the hold —
/// both → `Proceed` (the scar is real; `diagnose()` offers burn). ~~"`Unvouched`
/// everywhere asked = contested / not registered → `Proceed` (plan A2)"~~ —
/// superseded 2026-09-29 (§9m: an unvouched origin is most often an honest WAIT).
/// `is_burn` (receiver `BURN_ADDRESS`) ⇒ `Proceed` always — the exit never waits.
/// A mixed chain (one settling + one unvouched) still waits (plan A4 — refusing
/// only when waiting would empty the gate needs Lambda's gate predicate, which
/// the SDK must not copy).
pub fn decide(per_origin: &[OriginAnswer], is_burn: bool) -> SweepDecision {
    // §9m — a BURN never waits: it is the exit from a scar, so it must always
    // be open (the scar burn and any send to `BURN_ADDRESS`).
    if is_burn {
        return SweepDecision::Proceed;
    }
    let mut pending = 0u32;
    let mut longest = 0u64;
    for a in per_origin {
        if let OriginAnswer::Settling { remaining_secs, .. } = a {
            pending += 1;
            longest = longest.max(*remaining_secs);
        }
    }
    if pending == 0 {
        SweepDecision::Proceed
    } else {
        SweepDecision::Settling { retry_after_secs: longest, pending }
    }
}

/// The typed refusal (`ErrorCode::ScarSettling`, `Recovery::RetryAfter(secs)`).
/// The seconds are ALSO in the message (`retry_after=<secs>`) because the
/// Python binding surfaces only `[code] message` (plan A6).
pub fn scar_settling_error(retry_after_secs: u64, pending: u32) -> SdkError {
    SdkError::retry_after(
        ErrorCode::ScarSettling,
        retry_after_secs,
        format!(
            "Received money is settling — {pending} inherited origin(s) are not yet settled at Nabla \
             (registered and settling, or not yet vouched); retry_after={retry_after_secs} s. Nothing was witnessed and no \
             funds moved. Retrying then clears the inherited scar by itself (ForkSettlement §4)."
        ),
    )
}

/// ForkSettlement §4 — the settle state reported with a redeem, from the
/// attestation the redeem actually carried into CL5 (plan A13: after a KI#111
/// reuse that is the banked one). Informational only (RULE 5B).
pub fn origin_settlement_of(att: Option<&NablaTxidAttestation>, cheque_txid: &[u8; 32], is_dev_class: bool) -> OriginSettlement {
    match att {
        None => OriginSettlement::NotQueried,
        Some(a) => settlement_of_answer(&classify(a, cheque_txid, is_dev_class)),
    }
}

/// The report form of a classified answer.
pub fn settlement_of_answer(a: &OriginAnswer) -> OriginSettlement {
    match a {
        OriginAnswer::Settled(_) => OriginSettlement::Settled,
        OriginAnswer::Settling { remaining_secs, .. } => OriginSettlement::SettlesIn(*remaining_secs),
        OriginAnswer::Unvouched => OriginSettlement::Unvouched,
        OriginAnswer::Held => OriginSettlement::Held,
    }
}

/// R21 on the redeem path — which of ONE fan-out's answers (in the order the
/// nodes answered) the redeem carries into CL5:
/// * the FIRST answer is `REDEEMED` → it (terminal; the caller handles it —
///   unchanged from the first-OK rule);
/// * else a `Settled` answer (the first) only when the non-REDEEMED answers
///   AGREE by the [`select`] rule: ≥ [`MIN_AGREEING_ANSWERS`] of them, every one
///   verified and settled (§9k);
/// * else the best `verified` NON-settled answer (min remaining `Settling`,
///   else the first `Unvouched`) — the receiver inherits a transient scar the
///   sweep later clears;
/// * `None` = no carryable answer: none verifies, or the only verified ones
///   are settled without agreement. The caller must then NOT carry a verified
///   answer (that would be the false settled the rule forbids).
///
/// Never adds a query or a wait (RULE 5B: the SDK never delays a redeem).
pub fn pick_redeem_attestation(
    answers: &[NablaTxidAttestation],
    cheque_txid: &[u8; 32],
    is_dev_class: bool,
    verified: impl Fn(&NablaTxidAttestation) -> bool,
) -> Option<usize> {
    let first = answers.first()?;
    if first.status == "REDEEMED" {
        return Some(0);
    }
    let (mut n, mut settled, mut first_settled) = (0usize, 0usize, None);
    let mut best: Option<(usize, u8, u64)> = None; // non-settled (idx, rank, remaining)
    for (i, a) in answers.iter().enumerate() {
        if a.status == "REDEEMED" {
            continue;
        }
        n += 1;
        if !verified(a) {
            continue;
        }
        let (rank, rem) = match classify_verified(a, cheque_txid, is_dev_class) {
            OriginAnswer::Settled(_) => {
                settled += 1;
                first_settled.get_or_insert(i);
                continue;
            }
            OriginAnswer::Settling { remaining_secs, .. } => (1u8, remaining_secs),
            // §9p: a signed hold carries no origin either — ranked with Unvouched.
            OriginAnswer::Unvouched | OriginAnswer::Held => (2, u64::MAX),
        };
        let better = match best {
            None => true,
            Some((_, br, brem)) => rank < br || (rank == br && rank == 1 && rem < brem),
        };
        if better {
            best = Some((i, rank, rem));
        }
    }
    if settled >= MIN_AGREEING_ANSWERS && settled == n {
        return first_settled;
    }
    best.map(|(i, _, _)| i)
}

/// Splice a pre-verified resolution into the link that waits on it: the FIRST
/// link whose `tx_id == link_txid` AND whose inherited set holds `source_txid`
/// unresolved (a self-send writes two links under one txid, YPX-001 §1.2.1 —
/// the txid alone does not name a link). A CBOR-`Value` edit, NOT a typed
/// re-encode: the stored chain carries client-only fields (`_registration_receipt`)
/// that a `FactChain` round trip would silently drop. Ends in the SAME
/// structural gate `Wallet::set_fact_chain` runs (`wallet::fact_chain_structural_gate`).
/// Final authority is Core: `verify_fact_link_internal` hard-verifies every
/// stored resolution at CL1/CL2/CL3.
pub fn splice_inherited_resolution(
    chain_cbor: &[u8],
    link_txid: &[u8; 32],
    source_txid: &[u8; 32],
    att: &NablaTxidAttestation,
) -> SdkResult<Vec<u8>> {
    use ciborium::Value;
    let bad = |m: &str| SdkError::fatal(ErrorCode::FactChainCorrupted, format!("inherited splice: {m}"));
    if &att.txid != source_txid {
        return Err(bad("attestation is about a different txid"));
    }
    let mut root: Value = ciborium::from_reader(chain_cbor).map_err(|_| bad("chain is not CBOR"))?;
    let mut att_buf = Vec::new();
    ciborium::into_writer(att, &mut att_buf).map_err(|_| bad("attestation encode"))?;
    let att_val: Value = ciborium::from_reader(att_buf.as_slice()).map_err(|_| bad("attestation re-decode"))?;

    let pairs = match &mut root { Value::Map(p) => p, _ => return Err(bad("chain is not a map")) };
    let links = pairs.iter_mut()
        .find(|(k, _)| k.as_text() == Some("links"))
        .and_then(|(_, v)| match v { Value::Array(a) => Some(a), _ => None })
        .ok_or_else(|| bad("chain has no links"))?;
    let holds_source = |lp: &[(Value, Value)]| -> bool {
        lp.iter().find(|(k, _)| k.as_text() == Some("inherited_scar_txids"))
            .and_then(|(_, v)| v.as_array())
            .map(|arr| arr.iter().any(|t| crate::wallet::cbor_value_bytes(t).as_deref() == Some(&source_txid[..])))
            .unwrap_or(false)
    };
    let target = links.iter_mut().find(|l| {
        let Some(lp) = l.as_map() else { return false };
        crate::wallet::cbor_map_bytes(l, "tx_id").as_deref() == Some(&link_txid[..]) && holds_source(lp)
    }).ok_or_else(|| bad("no link with that tx_id inherits that origin"))?;
    let Value::Map(lp) = target else { return Err(bad("link is not a map")) };
    match lp.iter_mut().find(|(k, _)| k.as_text() == Some("inherited_scar_resolutions")) {
        Some((_, Value::Array(arr))) => arr.push(att_val),
        Some((_, slot)) => *slot = Value::Array(alloc::vec![att_val]),
        None => lp.push((Value::Text("inherited_scar_resolutions".into()), Value::Array(alloc::vec![att_val]))),
    }
    let mut out = Vec::new();
    ciborium::into_writer(&root, &mut out).map_err(|_| bad("chain re-encode"))?;
    crate::wallet::fact_chain_structural_gate(&out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    //! Plan wave 5 tests 4–11. Attestations are UNSIGNED and built with Core's
    //! ONE txid builder (`WitnessPreimage::txid`) — no hand hash. Each test
    //! names the mutation that must turn it red (RULE 6 §3a).
    use super::*;
    use alloc::vec;
    use axiom_core_logic::types::{FactLink, LegKind, OriginRecord, WitnessPreimage};

    fn origin(amount: u64) -> (WitnessPreimage, u64, [u8; 32]) {
        let p = WitnessPreimage {
            consumed_state_id: [0x31; 32], client_pk: [0xA1; 32], wallet_seq: 7,
            receiver_wallet_id: "receiver@test.com#42".into(), amount, nonce: 99,
        };
        let epoch = 500;
        let t = p.txid(epoch);
        (p, epoch, t)
    }

    fn att(txid: [u8; 32], p: &WitnessPreimage, epoch: u64, reg: u64, tick: u64) -> NablaTxidAttestation {
        NablaTxidAttestation {
            txid, status: "NOT_REDEEMED".into(), nabla_tick: tick,
            origin: Some(OriginRecord { preimage: p.clone(), epoch, kind: LegKind::Send }),
            sender_registered_at_tick: reg,
            // R53 (W7a): a vouching node that was OODS-HEALTHY when it signed —
            // these fixtures mean a genuine settled/settling vouch.
            oods_size: 10,
            oods_healthy: true,
            // §9p: a vouching node signs Vouched with its origin.
            origin_status: axiom_core_logic::types::OriginVouchStatus::Vouched,
            ..Default::default()
        }
    }

    fn link(tx: u8, prev: [u8; 32], new: [u8; 32], inherited: Vec<[u8; 32]>, dev: bool) -> FactLink {
        FactLink {
            tx_id: [tx; 32], previous_state_id: prev, new_state_id: new, amount: 100, required_k: 3,
            tick: 0, witnesses: Vec::new(), nabla_confirmation: None, burn_proof: None,
            burn_target_tx_id: None, sender_anchor: None, is_dev_class: dev, recall_proof: None,
            out_of_order_confirmation: None, inherited_scar_txids: inherited,
            inherited_scar_resolutions: Vec::new(), receiver_witness: None,
        }
    }

    fn settling(rem: u64) -> OriginAnswer { OriginAnswer::Settling { ready_at: 1_000 + rem, remaining_secs: rem } }

    /// Test 4 — R21 (§9k ruling): settled needs ≥ 2 answers, ALL settled.
    /// Mutations: first-settled wins → red (case 1 and 3); `≥ 1` for
    /// `MIN_AGREEING_ANSWERS` → red (case 3); drop the all-agree check → red
    /// (case 1).
    #[test]
    fn select_settled_only_when_two_or_more_answers_all_agree() {
        let (p, e, t) = origin(5);
        let s1 = OriginAnswer::Settled(Box::new(att(t, &p, e, 1, 1_000)));
        let s2 = OriginAnswer::Settled(Box::new(att(t, &p, e, 1, 1_010)));
        // 1 settled + 1 not settled → NOT settled (waits on the settling node).
        assert_eq!(select([s1.clone(), settling(30)]), settling(30));
        assert_eq!(select([s1.clone(), settling(30), settling(20)]), settling(20), "order-independent");
        assert_eq!(select([settling(30), s1.clone(), OriginAnswer::Unvouched]), settling(30));
        // … and beside an unvouched answer: a wait of one tick, never a clear.
        let wait = OriginAnswer::Settling { ready_at: 1_000 + UNAGREED_RETRY_SECS, remaining_secs: UNAGREED_RETRY_SECS };
        assert_eq!(select([s1.clone(), OriginAnswer::Unvouched]), wait);
        // 2 settled, agreeing → settled (the first).
        assert_eq!(select([s1.clone(), s2.clone()]), s1);
        // 1 settled alone (only one node answered) → NOT settled.
        assert_eq!(select([s1.clone()]), wait);
        assert_eq!(decide(&[select([s1])], false), SweepDecision::Settling { retry_after_secs: UNAGREED_RETRY_SECS, pending: 1 });
        assert_eq!(select([OriginAnswer::Unvouched, settling(5)]), settling(5), "Settling beats Unvouched");
        assert_eq!(select(Vec::<OriginAnswer>::new()), OriginAnswer::Unvouched, "no answer = Unvouched");
    }

    /// R21 retry floor — a lone settled answer waits at least ONE TICK, never
    /// 0 (the tight re-ask loop). Mutation: `remaining_secs: 0` → red.
    #[test]
    fn lone_settled_retry_is_at_least_one_tick() {
        let (p, e, t) = origin(5);
        let s1 = OriginAnswer::Settled(Box::new(att(t, &p, e, 1, 1_000)));
        let tick = axiom_core_logic::types::ticks_to_secs(1);
        assert!(tick > 0);
        match decide(&[select([s1])], false) {
            SweepDecision::Settling { retry_after_secs, .. } => assert!(retry_after_secs >= tick,
                "lone settled retry {retry_after_secs}s < one tick {tick}s"),
            d => panic!("lone settled must wait, got {d:?}"),
        }
    }

    /// Test 5. Mutation: max / first Settling → red.
    #[test]
    fn select_min_remaining_when_none_settled() {
        assert_eq!(select([settling(30), settling(10), settling(20)]), settling(10));
    }

    /// Test 6. Mutation: treat `sender_registered_at_tick == 0` as Settling → red.
    #[test]
    fn classify_tick_zero_is_unvouched_not_settling() {
        let (p, e, t) = origin(5);
        assert_eq!(classify_verified(&att(t, &p, e, 0, 50), &t, false), OriginAnswer::Unvouched);
        let mut none = att(t, &p, e, 1_000, 1_050);
        none.origin = None;
        assert_eq!(classify_verified(&none, &t, false), OriginAnswer::Unvouched);
    }

    /// Test 7 — a settled-SHAPED attestation with a garbage signature is
    /// Unvouched (never spliced, never waited on). Mutation: skip
    /// `attestation_preverify` in `classify` → red. (The positive preverify
    /// path needs an NBC-anchored fixture Core keeps `cfg(test)` — plan A8;
    /// covered live by wave 6.)
    #[test]
    fn classify_rejects_forged_signature() {
        let (p, e, t) = origin(5);
        let mut forged = att(t, &p, e, 1_000, 5_000);
        forged.nabla_signature = vec![0xEE; 64];
        forged.nabla_node_pk = [0x11; 32];
        assert!(matches!(classify_verified(&forged, &t, false), OriginAnswer::Settled(_)), "(settled-shaped)");
        assert_eq!(classify(&forged, &t, false), OriginAnswer::Unvouched);
        assert_eq!(origin_settlement_of(Some(&forged), &t, false), OriginSettlement::Unvouched);
        assert_eq!(origin_settlement_of(None, &t, false), OriginSettlement::NotQueried);
    }

    /// §9m (live finding 2026-09-29, bounded 2026-09-29) — an origin NO node
    /// vouches WAITS one tick while the inheriting link is younger than
    /// 2 × settle floor (Nabla ticks) and the wallet does not KNOW it is held;
    /// past the bound, or with no committed tick / no answer, or KNOWN held, it
    /// proceeds (consent gate). A burn never waits.
    /// MUTATIONS (run 2026-09-29): drop the `young` bound ⇒ red at "past the
    /// bound"; drop the `is_burn` early return in `decide` ⇒ red at "burn".
    #[test]
    fn unvouched_waits_within_bound_unless_held_and_never_for_a_burn() {
        let (_, _, t) = origin(5);
        let other = [0x44u8; 32];
        let committed = 10_000u64;
        let w = WantedOrigin { link_txid: [7; 32], source_txid: t, is_dev_class: false,
            link_committed_at_tick: Some(committed) };
        let bound = 2 * axiom_core_logic::fact::settle_floor_secs(false);
        let wait = OriginAnswer::Settling { ready_at: 0, remaining_secs: UNVOUCHED_RETRY_SECS };
        let within = Some(committed + bound - 1);
        let past = Some(committed + bound);
        let d = |held: Option<&[[u8; 32]]>, now: Option<u64>, burn: bool| {
            decide(&[wait_unless_held(OriginAnswer::Unvouched, &w, held, now)], burn)
        };
        let waiting = SweepDecision::Settling { retry_after_secs: UNVOUCHED_RETRY_SECS, pending: 1 };
        assert_eq!(wait_unless_held(OriginAnswer::Unvouched, &w, None, within), wait);
        assert_eq!(d(None, within, false), waiting, "within the bound: no vouch + not held ⇒ ScarSettling");
        assert_eq!(d(Some(&[other]), within, false), waiting, "a hold on ANOTHER cheque does not release this origin");
        assert_eq!(d(Some(&[other, t]), within, false), SweepDecision::Proceed, "KNOWN held ⇒ proceed (consent gate)");
        assert_eq!(d(None, past, false), SweepDecision::Proceed, "past the bound ⇒ an ordinary scar: proceed");
        assert_eq!(d(None, None, false), SweepDecision::Proceed, "no verified answer ⇒ no wait");
        let no_tick = WantedOrigin { link_committed_at_tick: None, ..w.clone() };
        assert_eq!(decide(&[wait_unless_held(OriginAnswer::Unvouched, &no_tick, None, within)], false),
            SweepDecision::Proceed, "no committed tick ⇒ no wait");
        assert_eq!(d(None, within, true), SweepDecision::Proceed, "burn: never waits");
        assert_eq!(decide(&[OriginAnswer::Settling { ready_at: 9, remaining_secs: 3 }], true),
            SweepDecision::Proceed, "burn: not even on a settling origin");
        assert!(UNVOUCHED_RETRY_SECS > 0, "never a tight re-ask loop");
        let settling = OriginAnswer::Settling { ready_at: 9, remaining_secs: 3 };
        assert_eq!(wait_unless_held(settling.clone(), &w, None, within), settling, "vouched answers untouched");
    }

    /// ForkSettlement §9p (KI#221 residual 1) — a node's SIGNED `Held` is a
    /// real scar NOW: classified `Held`, returned unchanged by
    /// `wait_unless_held` even WITHIN the bound and with NO Held list naming
    /// the origin (the transitive-origin case), and never pending in `decide`.
    /// A signed `Unknown` still waits within the bound (unchanged). A `Held`
    /// about ANOTHER txid is not a hold on this one.
    /// MUTATIONS (run 2026-09-30): `classify_verified` ignores `origin_status`
    /// ⇒ red at "classified Held"; `wait_unless_held` also waits on `Held`
    /// (match `Unvouched | Held`) ⇒ red at "no wait on Held".
    #[test]
    fn signed_held_is_never_waited_on_even_off_the_held_list() {
        use axiom_core_logic::types::OriginVouchStatus as S;
        let (p, e, t) = origin(5);
        let committed = 10_000u64;
        let w = WantedOrigin { link_txid: [7; 32], source_txid: t, is_dev_class: false,
            link_committed_at_tick: Some(committed) };
        let within = Some(committed + 2 * axiom_core_logic::fact::settle_floor_secs(false) - 1);
        let signed = |st: S| {
            let mut a = att(t, &p, e, 0, committed);
            a.origin = None;
            a.origin_status = st;
            a
        };
        let held = classify_verified(&signed(S::Held), &t, false);
        assert_eq!(held, OriginAnswer::Held, "classified Held");
        assert_eq!(wait_unless_held(held.clone(), &w, None, within), OriginAnswer::Held,
            "no wait on Held — within the §9m bound (past the F-4 first window), no Held list");
        assert_eq!(decide(&[wait_unless_held(held, &w, None, within)], false), SweepDecision::Proceed,
            "Held ⇒ proceed to the consent gate (a real scar)");
        let unknown = classify_verified(&signed(S::Unknown), &t, false);
        assert_eq!(unknown, OriginAnswer::Unvouched, "signed Unknown is Unvouched");
        assert_eq!(decide(&[wait_unless_held(unknown, &w, None, within)], false),
            SweepDecision::Settling { retry_after_secs: UNVOUCHED_RETRY_SECS, pending: 1 },
            "Unknown within the bound still WAITS (unchanged)");
        let mut elsewhere = signed(S::Held);
        elsewhere.txid = [0x55; 32];
        assert_eq!(classify_verified(&elsewhere, &t, false), OriginAnswer::Unvouched,
            "a Held about another txid is no hold on this origin");
        assert_eq!(settlement_of_answer(&OriginAnswer::Held), OriginSettlement::Held, "reported as held");
    }

    /// ForkSettlement §9p as narrowed by F-4 (2026-10-01) — `select`: a hold
    /// stops the wait only when CORROBORATED (≥ 2 `Held`) or UNCONTRADICTED
    /// (one `Held`, no `Settled`/`Settling` beside it); a lone `Held` beside a
    /// vouch is set aside (the others decide — a wait, never a clear) and its
    /// node is returned in `avoid`. The ≥ 2-agreeing rule for SETTLED is
    /// unchanged (a `Held` beside two settled answers is never Settled).
    /// MUTATIONS (run 2026-10-01, each red at the named assertion):
    /// restore "ANY Held ⇒ Held" (`held.len() >= 1`) ⇒ red at "F-4 (a)";
    /// drop the corroboration arm (`held.len() >= 2 ||`) ⇒ red at "two Held";
    /// `avoid` always empty ⇒ red at "avoid the lone Held";
    /// `MIN_AGREEING_ANSWERS = 1` ⇒ red at "lone settled".
    #[test]
    fn select_lone_contradicted_held_is_set_aside_and_avoided_f4() {
        let (p, e, t) = origin(5);
        let settled = || classify_verified(&att(t, &p, e, 1_000, 1_200), &t, false);
        let unagreed = OriginAnswer::Settling { ready_at: 1_200 + UNAGREED_RETRY_SECS, remaining_secs: UNAGREED_RETRY_SECS };
        assert!(matches!(settled(), OriginAnswer::Settled(_)), "fixture: settled");
        assert!(matches!(select([settled(), settled()]), OriginAnswer::Settled(_)), "≥ 2 agreeing ⇒ Settled");
        assert!(matches!(select([settled()]), OriginAnswer::Settling { remaining_secs: UNAGREED_RETRY_SECS, .. }),
            "lone settled ⇒ the unagreed wait (unchanged)");
        // Uncontradicted / corroborated holds stop the wait (§9p, unchanged).
        assert_eq!(select_with_avoid([OriginAnswer::Unvouched, OriginAnswer::Held]),
            Selection { answer: OriginAnswer::Held, avoid: vec![] }, "one Held, no vouch beside it ⇒ Held");
        assert_eq!(select_with_avoid([settling(5), OriginAnswer::Held, OriginAnswer::Held]),
            Selection { answer: OriginAnswer::Held, avoid: vec![] }, "two Held ⇒ Held even beside a vouch");
        // F-4 (a): {Settled, Settled, Held(liar)} — the hold is set aside; never Settled
        // (not all agree), so a one-tick re-ask WITHOUT the Held node.
        assert_eq!(select_with_avoid([settled(), settled(), OriginAnswer::Held]),
            Selection { answer: unagreed.clone(), avoid: vec![2] },
            "F-4 (a): a lone Held beside two settled answers is set aside — wait + avoid the lone Held");
        assert_eq!(select_with_avoid([settling(30), OriginAnswer::Held, settling(10)]),
            Selection { answer: settling(10), avoid: vec![1] },
            "F-4 (a): beside two settling answers ⇒ the soonest Settling; avoid the lone Held");
        // F-4 (b): one vouch beside a lone Held is enough to deny the burn prompt.
        assert_eq!(select_with_avoid([OriginAnswer::Held, settling(3)]),
            Selection { answer: settling(3), avoid: vec![0] },
            "F-4 (b): a Held with a vouch beside it never yields Held");
        assert_eq!(select([OriginAnswer::Unvouched, OriginAnswer::Unvouched]), OriginAnswer::Unvouched, "unchanged");
        assert!(select_with_avoid([settled(), settled()]).avoid.is_empty(), "nothing to avoid when all agree");
    }

    /// F-4 (c) — a signed `Held` (corroborated or uncontradicted) does NOT end
    /// the wait within the FIRST settle window (`now < committed + 1 × floor`
    /// on Nabla-signed ticks) unless the wallet KNOWS it is held; at/after the
    /// window it is returned unchanged (the consent gate). No committed tick ⇒
    /// no wait (the §9m rule). MUTATIONS (run 2026-10-01): drop the `Held` arm
    /// of `wait_unless_held` ⇒ red at "first window"; use `2 × floor` for the
    /// window ⇒ red at "past the first window".
    #[test]
    fn signed_held_waits_only_within_the_first_settle_window_f4c() {
        let (_, _, t) = origin(5);
        let committed = 10_000u64;
        let floor = axiom_core_logic::fact::settle_floor_secs(false);
        let w = WantedOrigin { link_txid: [7; 32], source_txid: t, is_dev_class: false,
            link_committed_at_tick: Some(committed) };
        let wait = OriginAnswer::Settling { ready_at: 0, remaining_secs: UNVOUCHED_RETRY_SECS };
        assert_eq!(wait_unless_held(OriginAnswer::Held, &w, None, Some(committed + floor - 1)), wait,
            "first window: a Held never leads straight to the burn prompt");
        assert_eq!(wait_unless_held(OriginAnswer::Held, &w, None, Some(committed + floor)), OriginAnswer::Held,
            "past the first window: Held ⇒ consent gate");
        assert_eq!(wait_unless_held(OriginAnswer::Held, &w, Some(&[t]), Some(committed + 1)), OriginAnswer::Held,
            "KNOWN held (the wallet's own W7e signal) ⇒ unchanged");
        let no_tick = WantedOrigin { link_committed_at_tick: None, ..w.clone() };
        assert_eq!(wait_unless_held(OriginAnswer::Held, &no_tick, None, Some(committed + 1)), OriginAnswer::Held,
            "no committed tick ⇒ no wait");
        assert_eq!(decide(&[wait_unless_held(OriginAnswer::Held, &w, None, Some(committed + 1))], false),
            SweepDecision::Settling { retry_after_secs: UNVOUCHED_RETRY_SECS, pending: 1 }, "refuses with ScarSettling");
        assert_eq!(decide(&[wait_unless_held(OriginAnswer::Held, &w, None, Some(committed + 1))], true),
            SweepDecision::Proceed, "a burn never waits");
    }

    /// Test 8 — the LINK's class picks the floor. Mutation: hardcode real class → red.
    #[test]
    fn classify_uses_link_class_floor() {
        let (p, e, t) = origin(5);
        let a = att(t, &p, e, 1_000, 1_040);
        assert!(matches!(classify_verified(&a, &t, true), OriginAnswer::Settled(_)), "dev: 40 s floor");
        assert_eq!(classify_verified(&a, &t, false),
            OriginAnswer::Settling { ready_at: 1_200, remaining_secs: 160 }, "real: 200 s floor");
    }

    /// Fork Settlement W7e-a (§9h [R53]) — an attestation whose signing node
    /// was NOT OODS-healthy never settles the origin in the SDK's sweep, even
    /// long past the floor: it classifies `Unvouched` (never spliced as a
    /// resolution), and beside another node's healthy-but-settling answer the
    /// sweep keeps WAITING (`ScarSettling`) instead of clearing on the
    /// eclipsed node's word. The SDK reads Core's ONE predicate
    /// (`fact::origin_settle_ready_at`); it does not copy the bit check.
    /// Mutation: Core ignores `oods_healthy` in `origin_settle_ready_at` →
    /// red (the unhealthy answer classifies `Settled` and wins `select`).
    #[test]
    fn unhealthy_oods_attestation_leaves_the_settle_wait_unsettled() {
        let (p, e, t) = origin(5);
        let mut unhealthy = att(t, &p, e, 1_000, 5_000); // far past both floors
        unhealthy.oods_size = 2;
        unhealthy.oods_healthy = false;
        assert_eq!(classify_verified(&unhealthy, &t, false), OriginAnswer::Unvouched,
            "an OODS-unhealthy vouch is not a settled (or settling) origin");
        assert_eq!(classify_verified(&unhealthy, &t, true), OriginAnswer::Unvouched, "either class");
        // The same answer from a HEALTHY node settles — the bit is the only difference.
        let mut healthy = unhealthy.clone();
        healthy.oods_healthy = true;
        assert!(matches!(classify_verified(&healthy, &t, false), OriginAnswer::Settled(_)));
        // Beside a healthy node that is still settling, the wait stands.
        let other = att(t, &p, e, 1_000, 1_100);
        let chosen = select([classify_verified(&unhealthy, &t, false), classify_verified(&other, &t, false)]);
        assert_eq!(chosen, OriginAnswer::Settling { ready_at: 1_200, remaining_secs: 100 });
        assert_eq!(decide(&[chosen], false), SweepDecision::Settling { retry_after_secs: 100, pending: 1 },
            "the send is refused ScarSettling — the unhealthy node never clears it");
        // And the redeem side never carries it as the settled pick.
        assert_eq!(pick_redeem_attestation(&[unhealthy, other], &t, false, |_| true), Some(1));
    }

    /// Test 9 — Q4. Mutations: Settling for Unvouched → red; Proceed whenever
    /// any Settled → red.
    #[test]
    fn decide_settling_only_when_some_origin_registered() {
        let (p, e, t) = origin(5);
        let s = OriginAnswer::Settled(Box::new(att(t, &p, e, 1, 1_000)));
        assert_eq!(decide(&[OriginAnswer::Unvouched], false), SweepDecision::Proceed);
        assert_eq!(decide(&[], false), SweepDecision::Proceed);
        assert_eq!(decide(&[s.clone()], false), SweepDecision::Proceed);
        assert_eq!(decide(&[s, settling(40), OriginAnswer::Unvouched, settling(90)], false),
            SweepDecision::Settling { retry_after_secs: 90, pending: 2 },
            "the LONGEST remaining wait, counting only the settling origins");
    }

    /// Test 10 — the wanted set is Core's filter. Mutation: re-add a hand filter
    /// without the resolution check → red.
    #[test]
    fn wanted_origins_skips_settled_and_self_resolved() {
        let (p, e, t_settled) = origin(5);
        let (_, _, t_open) = origin(6);
        let mut l = link(1, [0; 32], [2; 32], vec![t_settled, t_open], false);
        l.inherited_scar_resolutions = vec![att(t_settled, &p, e, 1_000, 1_200)];
        let chain = FactChain { checkpoint: None, links: vec![l, link(3, [2; 32], [4; 32], vec![], false)] };
        let w = wanted_origins(&chain);
        assert_eq!(w, vec![WantedOrigin { link_txid: [1; 32], source_txid: t_open, is_dev_class: false, link_committed_at_tick: None }]);
        // An UNSETTLED resolution does not remove it.
        let mut l2 = link(1, [0; 32], [2; 32], vec![t_settled], false);
        l2.inherited_scar_resolutions = vec![att(t_settled, &p, e, 1_000, 1_199)];
        assert_eq!(wanted_origins(&FactChain { checkpoint: None, links: vec![l2] }).len(), 1);
        assert_eq!(distinct_sources(&[w[0].clone(), w[0].clone()]), vec![t_open]);
    }

    fn chain_cbor(links: Vec<FactLink>) -> Vec<u8> {
        let mut b = Vec::new();
        ciborium::into_writer(&FactChain { checkpoint: None, links }, &mut b).unwrap();
        b
    }

    fn unresolved_total(cbor: &[u8]) -> usize {
        let c: FactChain = ciborium::from_reader(cbor).unwrap();
        c.links.iter().map(|l| l.inherited_unresolved()).sum()
    }

    /// Test 11 — a self-send's two links share one txid; only the SECOND
    /// inherits. Mutation: splice into the first `tx_id` match → red.
    #[test]
    fn splice_then_inherited_unresolved_drops_by_one() {
        let (p, e, t) = origin(5);
        let (_, _, other) = origin(6);
        let cbor = chain_cbor(vec![
            link(7, [0; 32], [2; 32], vec![], false),
            link(7, [2; 32], [4; 32], vec![t, other], false),
        ]);
        assert_eq!(unresolved_total(&cbor), 2);
        let out = splice_inherited_resolution(&cbor, &[7; 32], &t, &att(t, &p, e, 1_000, 1_200)).unwrap();
        assert_eq!(unresolved_total(&out), 1);
        let c: FactChain = ciborium::from_reader(out.as_slice()).unwrap();
        assert!(c.links[0].inherited_scar_resolutions.is_empty());
        assert_eq!(c.links[1].inherited_scar_resolutions.len(), 1);
        assert_eq!(wanted_origins(&c), vec![WantedOrigin { link_txid: [7; 32], source_txid: other, is_dev_class: false, link_committed_at_tick: None }]);
    }

    /// Client-only fields survive the splice (why it is a Value edit).
    #[test]
    fn splice_preserves_client_only_fields() {
        use ciborium::Value;
        let (p, e, t) = origin(5);
        let mut v: Value = ciborium::from_reader(chain_cbor(vec![link(7, [0; 32], [2; 32], vec![t], false)]).as_slice()).unwrap();
        if let Value::Map(pairs) = &mut v {
            if let Some((_, Value::Array(links))) = pairs.iter_mut().find(|(k, _)| k.as_text() == Some("links")) {
                if let Value::Map(lp) = &mut links[0] {
                    lp.push((Value::Text("_registration_receipt".into()), Value::Bytes(vec![1, 2, 3])));
                }
            }
        }
        let mut cbor = Vec::new();
        ciborium::into_writer(&v, &mut cbor).unwrap();
        let out = splice_inherited_resolution(&cbor, &[7; 32], &t, &att(t, &p, e, 1_000, 1_200)).unwrap();
        let back: Value = ciborium::from_reader(out.as_slice()).unwrap();
        let s = alloc::format!("{back:?}");
        assert!(s.contains("_registration_receipt"), "client-only field dropped by the splice");
    }

    #[test]
    fn splice_refuses_unknown_link_txid() {
        let (p, e, t) = origin(5);
        let cbor = chain_cbor(vec![link(7, [0; 32], [2; 32], vec![t], false)]);
        let a = att(t, &p, e, 1_000, 1_200);
        assert!(splice_inherited_resolution(&cbor, &[8; 32], &t, &a).is_err(), "unknown link txid");
        let (_, _, other) = origin(6);
        assert!(splice_inherited_resolution(&cbor, &[7; 32], &other, &a).is_err(), "attestation about another txid");
    }

    /// R21 on the redeem side (shared by native + WASM), §9k rule. Mutation:
    /// first verified settled answer wins → red.
    #[test]
    fn pick_redeem_settled_only_when_answers_agree() {
        let (p, e, t) = origin(5);
        let settling_a = att(t, &p, e, 1_000, 1_100);
        let settled_b = att(t, &p, e, 1_000, 1_300);
        let settled_c = att(t, &p, e, 1_000, 1_400);
        // 1 settled + 1 not-settled → carry the NOT-settled one.
        assert_eq!(pick_redeem_attestation(&[settled_b.clone(), settling_a.clone()], &t, false, |_| true), Some(1));
        // 2 settled, agreeing → the first settled.
        assert_eq!(pick_redeem_attestation(&[settled_b.clone(), settled_c.clone()], &t, false, |_| true), Some(0));
        // 1 settled alone → nothing carryable (never a lone settled).
        assert_eq!(pick_redeem_attestation(&[settled_b.clone()], &t, false, |_| true), None);
        // 2 settled + 1 answer that does not verify → no agreement → None.
        let (sb, sc) = (settled_b.nabla_tick, settled_c.nabla_tick);
        assert_eq!(pick_redeem_attestation(&[settled_b.clone(), settled_c.clone(), settling_a.clone()], &t, false,
            |a| a.nabla_tick == sb || a.nabla_tick == sc), None);
        // Unverified answers are never picked; none verified → None.
        assert_eq!(pick_redeem_attestation(&[settling_a.clone(), settled_b.clone()], &t, false, |_| false), None);
        // A REDEEMED FIRST answer is terminal and returned as-is.
        let mut red = settled_b.clone();
        red.status = "REDEEMED".into();
        assert_eq!(pick_redeem_attestation(&[red, settled_b.clone()], &t, false, |_| true), Some(0));
        // Min remaining among settling.
        let s2 = att(t, &p, e, 1_000, 1_150);
        assert_eq!(pick_redeem_attestation(&[settling_a, s2], &t, false, |_| true), Some(1));
        assert_eq!(pick_redeem_attestation(&[], &t, false, |_| true), None);
    }
}
