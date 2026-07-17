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
    canonical_receipt: Option<&axiom_core_logic::types::Receipt>,
    // YPX-001 §1.5.1a: Some(target) on the burn send's register.
    burn_target_tx_id: Option<[u8; 32]>,
) -> RegistrationStatus {
    register_with_nabla_inner(wallet, nabla, nabla_addresses, txid, old_state, new_state, witness_sigs, tx_amount, canonical_receipt, false, false, false, None, None, burn_target_tx_id)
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
pub fn register_with_nabla_supplemental<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    nabla_addresses: &[String],
    txid: &[u8],
    old_state: &[u8],
    new_state: &[u8],
    witness_sigs: &[ciborium::Value],
    is_genesis_claim: bool,
) -> RegistrationStatus {
    register_with_nabla_inner(
        wallet, nabla, nabla_addresses, txid, old_state, new_state, witness_sigs,
        0, None, is_genesis_claim, false, false, None, Some(txid),
        None, // v1: supplemental re-registers don't re-carry burn targets (noted in §1.5.1a)
    )
}

/// Register with Nabla, attaching a `PartialBridgeReceipt` (KI #5
/// advance-on-proof). Used by the heal-forward path when the wallet is
/// recovering from a sub-quorum (k=2) partial commit: Nabla's SMT is
/// pinned at the pre-partial state `X` while this register's `old_state`
/// is the partial state `P`. The bridge proves the `X → P` link so Nabla
/// can advance its SMT before applying this register.
///
/// `is_hal_reanchor` (YPX-020): set on a dead-overlap re-anchor so Nabla stamps
/// the wallet's `hibernation_until` and refuses its subsequent self-redeem until
/// the convergence window elapses. The heal/re-anchor path is the only caller.
pub fn register_with_nabla_bridged<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    nabla_addresses: &[String],
    txid: &[u8],
    old_state: &[u8],
    new_state: &[u8],
    witness_sigs: &[ciborium::Value],
    tx_amount: u64,
    canonical_receipt: Option<&axiom_core_logic::types::Receipt>,
    is_hal_reanchor: bool,
    is_recall: bool,
    partial_bridge: Option<axiom_core_logic::nabla_wire::PartialBridgeReceipt>,
) -> RegistrationStatus {
    register_with_nabla_inner(
        wallet, nabla, nabla_addresses, txid, old_state, new_state, witness_sigs,
        tx_amount, canonical_receipt, false, is_hal_reanchor, is_recall, partial_bridge, None, None,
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
    canonical_receipt: Option<&axiom_core_logic::types::Receipt>,
) -> RegistrationStatus {
    register_with_nabla_inner(wallet, nabla, nabla_addresses, txid, old_state, new_state, witness_sigs, tx_amount, canonical_receipt, true, false, false, None, None, None)
}

/// YPX-001 §1.5.1a — resolve INHERITED scars: for every link whose
/// `inherited_scar_txids` still lack resolutions, query Nabla for the
/// SOURCE txid's attestation (existence = the origin re-registered/healed;
/// status "BURNED" = the origin burned) and splice verified attestations
/// into `inherited_scar_resolutions`. Pull-based (§1.5.1a v1): runs on
/// send pre-flight next to the pending-registration sweep. The splice
/// re-runs the wallet's full chain verification via `set_fact_chain` —
/// Core's `verify_fact_link` hard-checks each resolution (Ed25519 + NBC
/// anchor + set membership), so a bad attestation can never persist.
/// Returns the number of resolutions applied.
pub fn resolve_inherited_scars<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    nabla_addresses: &[String],
) -> usize {
    use ciborium::Value;
    let fc_bytes = match wallet.fact_chain() {
        Some(b) => b.to_vec(),
        None => return 0,
    };
    // Collect (link_txid, source_txid) pairs still unresolved.
    let chain: axiom_core_logic::types::FactChain =
        match ciborium::from_reader(fc_bytes.as_slice()) {
            Ok(c) => c,
            Err(_) => return 0,
        };
    let mut wanted: Vec<([u8; 32], [u8; 32])> = Vec::new();
    for link in &chain.links {
        for t in &link.inherited_scar_txids {
            if !link.inherited_scar_resolutions.iter().any(|r| &r.txid == t) {
                wanted.push((link.tx_id, *t));
            }
        }
    }
    if wanted.is_empty() {
        return 0;
    }

    let mut applied = 0usize;
    for (link_txid, source_txid) in wanted {
        let att_json = match crate::redeem::query_nabla_txid(
            nabla, nabla_addresses, &hex::encode(source_txid),
        ) {
            Some(j) => j,
            None => continue, // origin still unresolved / node unreachable — retry later
        };
        // The response nests the attestation fields; typed-decode the
        // attestation the same way the redeem path does.
        let att: axiom_core_logic::types::NablaTxidAttestation =
            match serde_json::from_value(att_json.clone())
                .or_else(|_| att_json.get("attestation")
                    .cloned()
                    .ok_or(())
                    .and_then(|a| serde_json::from_value(a).map_err(|_| ())))
            {
                Ok(a) => a,
                Err(_) => continue,
            };
        if att.txid != source_txid {
            continue;
        }
        // Pre-verify EXACTLY what Core will check (splice discipline —
        // never persist an attachment Core would reject).
        {
            let mut h = blake3::Hasher::new();
            h.update(b"AXIOM_TXID_ATTEST");
            h.update(&att.txid);
            h.update(att.status.as_bytes());
            h.update(&att.nabla_tick.to_le_bytes());
            let payload = h.finalize();
            let pk_ok = axiom_core_logic::verify::verify_ed25519(
                &att.nabla_node_pk, payload.as_bytes(), &att.nabla_signature,
            ).is_ok();
            let nbc_ok = !att.nbc_issuer_pk.is_empty()
                && axiom_core_logic::validation::verify_nbc_for_txid_attestation(&att)
                    .unwrap_or(false);
            if !pk_ok || !nbc_ok {
                eprintln!(
                    "[inherited-scars] attestation for source {} failed pre-verify (sig_ok={} nbc_ok={}) — skipped",
                    hex::encode(&source_txid[..8]), pk_ok, nbc_ok,
                );
                continue;
            }
        }
        if apply_inherited_resolution_to_link(wallet, &link_txid, &att) {
            applied += 1;
            eprintln!(
                "[inherited-scars] source {} resolved (status={}) on link {}",
                hex::encode(&source_txid[..8]), att.status, hex::encode(&link_txid[..8]),
            );
        }
    }
    if applied > 0 {
        let _ = wallet.save();
    }
    applied
}

/// Splice a pre-verified resolution attestation into the matching link's
/// `inherited_scar_resolutions`. Chain-bytes edit + `set_fact_chain`
/// (whose structural gate re-runs Core verification — final authority).
fn apply_inherited_resolution_to_link<S: Storage, P: Platform>(
    wallet: &mut Wallet<S, P>,
    link_txid: &[u8; 32],
    att: &axiom_core_logic::types::NablaTxidAttestation,
) -> bool {
    use ciborium::Value;
    let fc_bytes = match wallet.fact_chain() {
        Some(b) => b.to_vec(),
        None => return false,
    };
    let Ok(Value::Map(mut pairs)) = ciborium::from_reader::<Value, _>(fc_bytes.as_slice()) else {
        return false;
    };
    let mut att_val_buf = Vec::new();
    if ciborium::into_writer(att, &mut att_val_buf).is_err() {
        return false;
    }
    let Ok(att_val) = ciborium::from_reader::<Value, _>(att_val_buf.as_slice()) else {
        return false;
    };
    let mut updated = false;
    for (k, v) in pairs.iter_mut() {
        if k.as_text() != Some("links") { continue; }
        let Value::Array(ref mut links) = v else { continue };
        for link in links.iter_mut() {
            let Value::Map(ref mut lp) = link else { continue };
            let tid = lp.iter().find(|(lk, _)| lk.as_text() == Some("tx_id"))
                .map(|(_, lv)| conf_value_to_bytes(lv));
            if tid.as_deref() != Some(link_txid.as_slice()) { continue; }
            match lp.iter_mut().find(|(lk, _)| lk.as_text() == Some("inherited_scar_resolutions")) {
                Some((_, Value::Array(arr))) => arr.push(att_val.clone()),
                Some((_, slot)) => { *slot = Value::Array(vec![att_val.clone()]); }
                None => lp.push((
                    Value::Text("inherited_scar_resolutions".into()),
                    Value::Array(vec![att_val.clone()]),
                )),
            }
            updated = true;
            break;
        }
    }
    if !updated { return false; }
    let mut out = Vec::new();
    if ciborium::into_writer(&Value::Map(pairs), &mut out).is_err() {
        return false;
    }
    match wallet.set_fact_chain(Some(out)) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("[inherited-scars] set_fact_chain refused resolution splice: {} — left scarred", e);
            false
        }
    }
}

/// The wallet's sticky Nabla TCP address (YPX-002 §3.2), recorded by the
/// previous successful register. None if never registered / unparseable.
fn sticky_nabla_addr<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> Option<String> {
    let bytes = wallet.nabla_hint()?;
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let addr = v.get("address")?.as_str()?;
    if addr.is_empty() { None } else { Some(addr.to_string()) }
}

#[allow(clippy::too_many_arguments)]
fn register_with_nabla_inner<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    nabla_addresses: &[String],
    txid: &[u8],
    old_state: &[u8],
    new_state: &[u8],
    witness_sigs: &[ciborium::Value],
    tx_amount: u64,
    canonical_receipt: Option<&axiom_core_logic::types::Receipt>,
    is_genesis_claim: bool,
    is_hal_reanchor: bool,
    is_recall: bool,
    partial_bridge: Option<axiom_core_logic::nabla_wire::PartialBridgeReceipt>,
    // Supplemental sweep (YPX-018): attach the fetched conf to the link
    // matching THIS txid (binding-verified splice) instead of the chain
    // tip. None = normal register (tip IS the registered link).
    supplemental_attach_txid: Option<&[u8]>,
    // YPX-001 §1.5.1a: Some(target) when the registered TX is a BURN —
    // Nabla records the target resolved-by-burn (downstream inherited-scar
    // resolution). None everywhere else.
    burn_target_tx_id: Option<[u8; 32]>,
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
                if roll.is_multiple_of(rate) {
                    eprintln!(
                        "[CHAOS] register_with_nabla force-failed (rate=1-in-{}, \
                         old_state[..8]={}, new_state[..8]={}). Pending entry should be \
                         created by caller; next sweep will retry (idempotent).",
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
        if let Some(pos) = owned_addrs.iter().position(|a| *a == sticky) {
            owned_addrs.swap(0, pos);
        } else {
            owned_addrs.insert(0, sticky);
        }
    }
    if owned_addrs.is_empty() {
        return RegistrationStatus::Skipped;
    }
    let addrs: Vec<&String> = owned_addrs.iter().collect();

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
    // constructs its K3Receipt internally via
    // K3Receipt::from_witness_values (UMP-typed end-to-end).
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

    // Single pass-through builder. K3Receipt::from_witness_values now
    // extracts each witness's validator_id + slot_amount from the CBOR
    // map and writes them onto K3WitnessSig — Nabla derives
    // fee_breakdown locally on the register side. The SDK never names
    // a fee field.
    let reg_msg = build_register_message(
        wallet.public_key(), old_state, new_state,
        &tx_hash_arr, witness_sigs, tx_amount, canonical_receipt, is_genesis_claim, is_hal_reanchor,
        is_recall, partial_bridge, claimant_wallet_id, is_dev_claim,
        burn_target_tx_id,
    );

    let mut ack: Option<HashMap<String, ciborium::Value>> = None;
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
    for addr in &addrs {
        if hard_failures >= max_hard_failures {
            break;
        }
        match nabla.send_recv(addr, &reg_msg) {
            Ok(resp_bytes) => {
                // Node responded — alive, whether it ACK'd or not.
                picker.mark_alive(addr);
                match ciborium::from_reader::<ciborium::Value, _>(resp_bytes.as_slice()) {
                    Ok(val) => {
                        if let Some(map) = val.as_map() {
                            // Happy path: RegisterAck. Detection goes through the
                            // canonical helper so the "what is a successful ack"
                            // definition can't drift from the WASM machines (the
                            // 2b2c648d false-scar bug was exactly that drift).
                            if let Some(pairs) =
                                axiom_sdk_core::machines::ack_parsers::register_ack_body(&val)
                            {
                                let mut ack_map = HashMap::new();
                                for (k, v) in pairs {
                                    if let Some(key) = k.as_text() {
                                        ack_map.insert(key.to_string(), v.clone());
                                    }
                                }
                                ack = Some(ack_map);
                                winning_addr = Some((*addr).clone());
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
                                if detail_is_state_divergence(d) {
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
                picker.mark_dead(addr);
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
                eprintln!(
                    "[register_with_nabla] No Ack from any of {} nodes — link will be scarred. \
                     See errors above.",
                    nabla_addresses.len(),
                );
                PendingReason::NetworkTimeout
            };
            return RegistrationStatus::Pending(reason);
        }
    };

    // Step 4: Get FACT confirmation via TCP FactConfirmRequest.
    // The Step-3 register ack signature is a generic registration
    // sig; the FACT-specific signature comes from FactConfirmRequest.
    let nabla_conf = get_fact_confirmation(
        nabla, nabla_addresses, wallet.public_key(),
        old_state, new_state, receipt, &ack, is_genesis_claim,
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
        let hint = serde_json::json!({
            "node_name": "",
            "address": addr,
        });
        wallet.set_nabla_hint(Some(serde_json::to_vec(&hint).unwrap_or_default()));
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
/// Returns the attestation JSON, or None if unreachable.
///
/// TCP CBOR wire (CLAUDE.md §8, Rule 2). Pre-migration this drove
/// `NablaQueryTxidMachine`, which yields an HTTP `GET /query-txid`
/// `IoRequest`. Phase 3b gates `/query-txid` → `410 Gone`, so the
/// native desktop path now does an imperative TCP round-trip:
/// `WireMessage::QueryTxidRequest` → `QueryTxidResponse`, copying the
/// proven pattern from `redeem.rs::query_nabla_txid`. The machine is
/// deliberately retained for the WASM crate (browsers cannot open raw
/// TCP); this change is native-only.
pub fn query_txid<N: NablaTransport>(
    nabla: &N,
    nabla_addresses: &[String],
    txid_hex: &str,
) -> Option<serde_json::Value> {
    // Fan out to 3 picker-chosen nodes. The query is idempotent and
    // every node's attestation is equivalent (they all signed the same
    // (txid, status, tick) tuple); we take the first OK response.
    // `nabla_addresses` is preserved for callers but the picker is the
    // source of truth (matches `query_nabla_txid` in redeem.rs).
    let _ = nabla_addresses;
    let txid_bytes = match hex::decode(txid_hex) {
        Ok(b) if b.len() == 32 => b,
        _ => return None,
    };
    let results = crate::nabla_picker::fan_out_nabla(
        &crate::runtime::runtime().nabla_picker,
        nabla,
        3,
        |nabla, tcp_addr| {
            let txid: [u8; 32] = txid_bytes
                .as_slice()
                .try_into()
                .expect("txid_bytes len-checked == 32 above");
            let req = axiom_core_logic::nabla_wire::WireMessage::QueryTxidRequest(
                axiom_core_logic::wire_client::QueryTxidRequest { txid },
            );
            let resp_body = nabla_wire_request(
                nabla, tcp_addr,
                &req,
                "QueryTxidResponse",
            )?;
            // `cbor_to_json` maps `Value::Bytes` → JSON array of integers,
            // which is the shape downstream consumers expect for the
            // [u8; 32] / Vec<u8> fields. No separate hex-decode step is
            // needed on the TCP path.
            cbor_to_json(&resp_body).ok_or_else(|| {
                axiom_sdk_core::errors::SdkError::retryable(
                    axiom_sdk_core::errors::ErrorCode::InternalError,
                    "QueryTxidResponse: cbor_to_json failed".to_string(),
                )
            })
        },
    );
    results.into_iter().find_map(|r| r.ok())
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
/// scarred, healed later via supplemental registration.
pub fn register_cheque_claim<N: NablaTransport>(
    nabla: &N,
    nabla_addresses: &[String],
    txid_hex: &str,
    client_pk: &[u8],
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
    if client_pk.len() != 32 {
        return None;
    }

    let _ = nabla_addresses;
    let results = crate::nabla_picker::fan_out_nabla(
        &crate::runtime::runtime().nabla_picker,
        nabla,
        3,
        |nabla, tcp_addr| {
            let cheque_id: [u8; 32] = cheque_id_bytes
                .as_slice()
                .try_into()
                .expect("cheque_id_bytes len-checked == 32 above");
            let req = axiom_core_logic::nabla_wire::WireMessage::RegisterChequeClaimRequest(
                axiom_core_logic::wire_client::RegisterChequeClaimRequest {
                    cheque_id,
                    client_pk: client_pk.to_vec(),
                },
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
                // REDEEMED / NOT_REGISTERED / TOO_EARLY / TOO_LATE / CONFLICT /
                // ALREADY_RECALLED — all fatal for this recall attempt; the
                // wallet keeps its (unchanged) state. Carry the server's
                // legible sentence through verbatim.
                let server_msg = lookup("error").and_then(|v| v.as_text()).unwrap_or("");
                return Err(axiom_sdk_core::errors::SdkError::fatal(
                    axiom_sdk_core::errors::ErrorCode::InternalError,
                    if server_msg.is_empty() {
                        format!("register_recall refused: {status}")
                    } else {
                        format!("register_recall refused ({status}): {server_msg}")
                    },
                ));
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
    responses: &[serde_json::Value],
    where_suffix: &str,
) -> Option<serde_json::Value> {
    for r in responses {
        match r.get("wallet_status").and_then(|v| v.as_str()) {
            Some("BANNED") => {
                return Some(serde_json::json!({
                    "status": "REJECT", "scar_count": 0,
                    "reason": format!("sender BANNED{where_suffix}")
                }));
            }
            Some("FROZEN") | Some("TAINTED") => {
                return Some(serde_json::json!({
                    "status": "REJECT", "scar_count": 0,
                    "reason": format!(
                        "sender FROZEN/TAINTED{where_suffix} — a consulted Nabla detected a \
                         fork/dispute (KI#34 fail-closed)"
                    )
                }));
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
) -> Option<serde_json::Value> {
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
    let responses: Vec<serde_json::Value> = extra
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
    fact_chain_scar_count: u32,
    cheque_nabla_hint: Option<&axiom_core_logic::types::NablaHint>,
) -> serde_json::Value {
    const TICK_INTERVAL_SECS: u64 = 5;
    const TIMER_A_WAIT_SECS: u64 = TICK_INTERVAL_SECS;
    const MATURITY_TICKS_MIN: u64 = 5;
    /// 2-of-N quorum for positive signals (sender state known, maturity).
    /// Lifted from 1-of-N per KI#7 v2 to defend against a single
    /// compromised / stale node greenlighting a redeem.
    const POSITIVE_QUORUM: usize = 2;

    if nabla_addresses.is_empty() {
        return serde_json::json!({"status": "WAIT", "scar_count": 0, "reason": "no Nabla nodes"});
    }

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
        return serde_json::json!({"status": "WAIT", "scar_count": 0, "reason": "no Nabla nodes"});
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
        return serde_json::json!({"status": "WAIT", "scar_count": 0, "reason": "all Nabla nodes unreachable"});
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
    let mut claim_proof_b64: Option<String> = None;
    if cheque_id_bytes.len() == 32 {
        for tcp_addr in &pick_set {
            let cheque_id: [u8; 32] = cheque_id_bytes
                .as_slice()
                .try_into()
                .expect("cheque_id_bytes len-checked == 32 above");
            let req = axiom_core_logic::nabla_wire::WireMessage::RegisterChequeClaimRequest(
                axiom_core_logic::wire_client::RegisterChequeClaimRequest {
                    cheque_id,
                    client_pk: sender_wallet_pk.to_vec(),
                },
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
        return serde_json::json!({
            "status": "WAIT", "scar_count": 0,
            "reason": format!("cheque claim CONFLICT on {}/3 nodes", claim_conflicts)
        });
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
    let extract_state = |r: &serde_json::Value| -> Vec<u8> {
        r.get("current_state").and_then(|v| {
            if let Some(arr) = v.as_array() {
                Some(arr.iter().filter_map(|x| x.as_u64().map(|n| n as u8)).collect::<Vec<u8>>())
            } else if let Some(s) = v.as_str() {
                hex::decode(s).ok()
            } else {
                None
            }
        }).unwrap_or_else(|| vec![0u8; 32])
    };
    let zero_state = vec![0u8; 32];
    let mut state_groups: std::collections::HashMap<Vec<u8>, usize> = std::collections::HashMap::new();
    for r in &responses_1 {
        let s = extract_state(r);
        if s != zero_state {
            *state_groups.entry(s).or_insert(0) += 1;
        }
    }
    let majority_state = state_groups.iter()
        .max_by_key(|&(_, count)| count)
        .map(|(s, c)| (s.clone(), *c));

    match majority_state {
        None => {
            return serde_json::json!({
                "status": "WAIT", "scar_count": 0,
                "reason": "sender not registered yet — no node has state (waiting for propagation)"
            });
        }
        Some((_, count)) if count < POSITIVE_QUORUM => {
            return serde_json::json!({
                "status": "WAIT", "scar_count": 0,
                "reason": format!(
                    "sender state agreement insufficient — only {}/{} nodes report a known state \
                     (need {} for positive quorum, waiting for propagation)",
                    count, responses_1.len(), POSITIVE_QUORUM,
                )
            });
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
        .filter_map(|r| r.get("registration_tick").and_then(|v| v.as_u64()))
        .filter(|&tick| tick > 0 && now.saturating_sub(tick) / TICK_INTERVAL_SECS >= MATURITY_TICKS_MIN)
        .count();
    // Fall back to responses_1 for nodes that didn't answer the second
    // wave — preserves the existing "use whatever we have" semantics
    // when the second poll loses nodes to transient connectivity.
    let mature_count_fallback = responses_1.iter()
        .filter_map(|r| r.get("registration_tick").and_then(|v| v.as_u64()))
        .filter(|&tick| tick > 0 && now.saturating_sub(tick) / TICK_INTERVAL_SECS >= MATURITY_TICKS_MIN)
        .count();
    let effective_mature_count = mature_count.max(mature_count_fallback);

    // Pick the registration_tick we'll report in messages — use the
    // most-common one from responses_1 for stable diagnostics. This
    // mirrors the prior implementation's "responses_1[0].registration_tick"
    // but agnostic to which node responded first.
    let registration_tick = responses_1.iter()
        .filter_map(|r| r.get("registration_tick").and_then(|v| v.as_u64())).find(|&t| t > 0)
        .unwrap_or(0);

    // Build the result JSON, attaching the captured claim_proof_b64
    // (if any) so the redeem flow can lift it into its CL5 payload.
    let with_proof = |mut v: serde_json::Value| -> serde_json::Value {
        if let Some(ref p) = claim_proof_b64 {
            v.as_object_mut().map(|m| m.insert(
                "claim_proof_b64".to_string(),
                serde_json::Value::String(p.clone()),
            ));
        }
        v
    };

    // 2-of-N maturity quorum check.
    if effective_mature_count >= POSITIVE_QUORUM {
        return with_proof(serde_json::json!({
            "status": "CLEAN", "scar_count": fact_chain_scar_count, "reason": "ok"
        }));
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
        return with_proof(serde_json::json!({
            "status": "SCARRED", "scar_count": fact_chain_scar_count,
            "reason": format!(
                "maturity quorum insufficient — {}/{} nodes report mature \
                 (need {}); ~{}s until any single node reaches maturity",
                effective_mature_count, responses_2.len().max(responses_1.len()),
                POSITIVE_QUORUM, remaining,
            )
        }));
    }

    with_proof(serde_json::json!({
        "status": "SCARRED", "scar_count": fact_chain_scar_count,
        "reason": "no registration_tick from any node — maturity unknown"
    }))
}

/// Query a single Nabla node for wallet state. Closes the 6th of 7
/// grandfathered HTTP sites from CLAUDE.md §8 — pre-migration this
/// issued `GET /query?wallet_pk=<hex>` against the Nabla HTTP port;
/// now it sends `WireMessage::QueryWalletStateRequest { wallet_pk:
/// [u8;32] }` over TCP and decodes the `QueryWalletStateResponse`
/// variant directly.
///
/// `tcp_addr` is the picker's TCP address (e.g. "axiom-dev.mooo.com:7300"),
/// not the HTTP-derived form. The CBOR response is converted to
/// serde_json::Value so existing callers (`verify_cheque`) can keep
/// reading fields like `wallet_status` / `current_state` without
/// change — `cbor_to_json` maps `Value::Bytes` → JSON integer
/// arrays, matching the shape ANTIE expects downstream for
/// state-id / pubkey fields.
fn query_wallet_state<N: NablaTransport>(
    nabla: &N,
    tcp_addr: &str,
    wallet_pk_hex: &str,
) -> Option<serde_json::Value> {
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
    cbor_to_json(&resp_body)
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
/// Bytes-OR-Array extraction mirrors
/// `axiom_core_logic::nabla_wire::K3Receipt::from_witness_values`.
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
fn build_register_message(
    wallet_pk: &[u8],
    old_state: &[u8],
    new_state: &[u8],
    tx_hash: &[u8],
    witness_sigs: &[ciborium::Value],
    // TX amount — only consumed by Nabla's fee-cap check on fee-carrying
    // (redeem/genesis) registers; inert when fee_breakdown is empty.
    tx_amount: u64,
    // ONE txid domain / faithful receipts (2026-07-07, "Step 7"): the
    // canonical Lambda/Core Receipt for THIS transition. When present, the
    // K3Receipt ships the REAL commitment inputs (state_hash, wallet_seq,
    // commitment_hash, epoch, fees, oods_flag, is_dev_class) so Nabla's
    // commitment-chain verify and `verify_seq_proof` (the WI3/B2/dsfork
    // machinery) can actually verify the k signatures. `None` only on the
    // receipt-less recovery retries (PendingRegistration sweep) — those
    // ship the legacy skeleton and carry no seq-proof weight.
    canonical_receipt: Option<&axiom_core_logic::types::Receipt>,
    is_genesis_claim: bool,
    is_hal_reanchor: bool,
    is_recall: bool,
    partial_bridge: Option<axiom_core_logic::nabla_wire::PartialBridgeReceipt>,
    claimant_wallet_id: String,
    is_dev_claim: bool,
    // YPX-001 §1.5.1a: Some(target) on a burn send's register.
    burn_target_tx_id: Option<[u8; 32]>,
) -> Vec<u8> {
    use axiom_core_logic::nabla_wire::{
        DeedTransaction, K3Receipt, Registration, WireMessage,
    };

    // UMP-typed construction end-to-end (matches the SendMachine path
    // at `sdk/core/src/machines/send.rs::build_register_message`). Both
    // paths now construct the K3Receipt via the same
    // K3Receipt::from_witness_values helper in nabla_wire — pulls
    // `receipt_signature` off each WitnessSig (the Ed25519 sig over
    // Nabla's receipt_sign_payload), NOT the consensus `signature`.

    let mut receipt_typed = match canonical_receipt {
        Some(r) => {
            // Faithful receipt: every commitment input comes from the
            // canonical Receipt the k validators actually signed.
            let mut rt = K3Receipt::from_witness_values_with_fees(
                old_state, new_state, witness_sigs,
                tx_amount, r.state_hash, r.new_wallet_seq,
                r.commitment_hash, r.epoch, r.fee_breakdown.clone(),
            );
            rt.oods_flag = r.oods_flag;
            rt.is_dev_class = r.is_dev_class;
            rt
        }
        None => K3Receipt::from_witness_values(old_state, new_state, witness_sigs),
    };
    // Dev-class flag (`AXIOM_DESIGN_FactClassIsolation.md`).
    // On the faithful path the SIGNED `r.is_dev_class` already landed above
    // (it is what the commitment verify checks); the derived `is_dev_claim`
    // covers the skeleton path. Rule R1: they agree for honest wallets —
    // Nabla cross-checks at the deduction site either way.
    if canonical_receipt.is_none() {
        receipt_typed.is_dev_class = is_dev_claim;
    }

    let wallet_id: [u8; 32] = wallet_pk.try_into().unwrap_or([0u8; 32]);
    let old_state_arr: [u8; 32] = old_state.try_into().unwrap_or([0u8; 32]);
    let new_state_arr: [u8; 32] = new_state.try_into().unwrap_or([0u8; 32]);
    let tx_hash_arr: [u8; 32] = tx_hash.try_into().unwrap_or([0u8; 32]);

    let reg = Registration {
        wallet_id,
        old_state: old_state_arr,
        new_state: new_state_arr,
        tx_hash: tx_hash_arr,
        receipt: receipt_typed,
        client_pk: [0u8; 32],
        client_sig: Vec::new(),
        is_genesis_claim,
        is_hal_reanchor,
        is_recall,
        // KI #5 advance-on-proof: `None` for every normal register; the
        // heal-forward path attaches a verified bridge when recovering
        // from a sub-quorum partial commit.
        partial_bridge,
        // FACT class isolation: SDK passes BOTH the wallet_id string
        // and the derived class. Nabla cross-checks both at the
        // genesis-claim deduction site (defense in depth).
        claimant_wallet_id,
        is_dev_claim,
        burn_target_tx_id, // §1.5.1a — Some only on the burn send's register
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
            }
            break; // tx_id is unique per chain — no point scanning more links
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

pub(crate) fn cbor_to_json(v: &ciborium::Value) -> Option<serde_json::Value> {
    use ciborium::Value;
    match v {
        Value::Null => Some(serde_json::Value::Null),
        Value::Bool(b) => Some(serde_json::Value::Bool(*b)),
        Value::Integer(i) => {
            let n = i128::from(*i);
            Some(serde_json::json!(n))
        }
        Value::Text(s) => Some(serde_json::Value::String(s.clone())),
        Value::Bytes(b) => {
            let arr: Vec<serde_json::Value> = b.iter()
                .map(|&byte| serde_json::Value::Number(byte.into()))
                .collect();
            Some(serde_json::Value::Array(arr))
        }
        Value::Array(arr) => {
            let vals: Vec<serde_json::Value> = arr.iter().filter_map(cbor_to_json).collect();
            Some(serde_json::Value::Array(vals))
        }
        Value::Map(pairs) => {
            let mut map = serde_json::Map::new();
            for (k, v) in pairs {
                if let Some(key) = k.as_text() {
                    if let Some(val) = cbor_to_json(v) {
                        map.insert(key.to_string(), val);
                    }
                }
            }
            Some(serde_json::Value::Object(map))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::derive_http_addr;
    use axiom_sdk_core::errors::SdkResult;
    use axiom_sdk_core::traits::NablaTransport;

    #[test]
    fn fail_closed_negative_signal_fires_on_uppercase_wire_strings() {
        // The Nabla node emits wallet_status UPPERCASE. Each negative status
        // hard-blocks (1-of-N). NORMAL / unknown / absent → no block.
        let mk = |s: &str| serde_json::json!({ "wallet_status": s });
        for bad in ["BANNED", "FROZEN", "TAINTED"] {
            let out = fail_closed_negative_signal(&[mk("NORMAL"), mk(bad)], "");
            let v = out.expect("must REJECT on a single bad node (fail-closed 1-of-N)");
            assert_eq!(v["status"], "REJECT", "{bad} must REJECT");
        }
        // The PascalCase strings the OLD broken check used must NOT match the real
        // wire — proving why the prior gate was silently dead, and that we now use
        // the right casing.
        for stale in ["Banned", "Frozen", "Tainted"] {
            assert!(
                fail_closed_negative_signal(&[mk(stale)], "").is_none(),
                "PascalCase {stale} is NOT what the node emits; must not falsely match"
            );
        }
        // All-clean → no block.
        assert!(fail_closed_negative_signal(&[mk("NORMAL"), mk("NORMAL")], "").is_none());
        // Missing field → no block (handled elsewhere as no-data).
        assert!(fail_closed_negative_signal(&[serde_json::json!({})], "").is_none());
        // suffix is surfaced in the reason.
        let v = fail_closed_negative_signal(&[mk("FROZEN")], " on second check").unwrap();
        assert!(v["reason"].as_str().unwrap().contains("on second check"));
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
        h.update(b"AXIOM_FACT_CONFIRM_V2");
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
}
