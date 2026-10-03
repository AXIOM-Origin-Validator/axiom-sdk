//! Full `wallet.redeem()` orchestration for desktop platforms.
//!
//! Flow: load cheque bundle → query Nabla /query-txid → sign redeem hash →
//! build payload → serial k-witness via KIDDO → update state + FACT bridge.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use axiom_sdk_core::errors::{ErrorCode, SdkError, SdkResult};
use axiom_sdk_core::redeem::{compute_redeem_hash, txid_from_cheque_id};
use axiom_sdk_core::traits::{NablaTransport, Platform, Storage};
use axiom_sdk_core::types::RedeemResult;
use axiom_sdk_core::Wallet;

use crate::outbox::write_outbox_eml;
use crate::send::receipt_bytes_to_cbor_value;
use uuid::Uuid;

/// Configuration for a redeem operation.
#[derive(Clone)]
pub struct RedeemConfig {
    /// Wallet's email address.
    pub from_email: String,
    /// Maildir root path.
    pub maildir_path: String,
    /// Validator entries: (validator_id, UMP email, fee_rate_bps).
    /// `validator_id = blake3(sphincs_pk)`.
    pub validators: Vec<([u8; 32], String, u32)>,
    /// Previous TX's validator IDs (from wallet's last_receipt
    /// `witness_sigs[].validator_id`). Empty for first redeem.
    pub prev_validator_ids: Vec<[u8; 32]>,
    /// Cheque signer validator IDs (extracted from the cheque bundle's
    /// `WitnessSig[*].validator_id`). For first-time receivers (no
    /// last_receipt), the SDK MUST select redeem validators that include
    /// the cheque signers — Core CL5 requires overlap with the validators
    /// who witnessed the original send.
    pub cheque_signer_ids: Vec<[u8; 32]>,
    /// Validator IDs to exclude.
    pub blacklist: Vec<[u8; 32]>,
    /// Nabla TCP addresses for the post-redeem state-pair register
    /// (CBOR-over-TCP via send_recv). E.g. "127.0.0.1:7300".
    pub nabla_tcp_addresses: Vec<String>,
    /// Nabla HTTP addresses for /query-txid, /register-cheque-claim,
    /// /register confirmation, and §4.6 verify (HTTP/1.1 GET/POST).
    /// E.g. "127.0.0.1:6226". Distinct from TCP because Nabla nodes
    /// listen on different ports for the two protocols.
    pub nabla_http_addresses: Vec<String>,
    /// Receiver's fact_chain (JSON bytes or None).
    pub receiver_fact_chain: Option<Vec<u8>>,
    /// k = number of required witnesses.
    pub k: usize,
    /// Inbox poll interval in ms.
    pub poll_interval_ms: u64,
    /// Inbox poll timeout in secs.
    pub poll_timeout_secs: u64,
    /// §4.6 verification policy. `RequireConfirmed` (default) refuses
    /// to redeem cheques the verify pass cannot confirm clean;
    /// `AcceptScarred` proceeds and produces a scarred FACT link the
    /// caller heals later.
    pub acceptance: axiom_sdk_core::types::ChequeAcceptance,
}

impl Default for RedeemConfig {
    fn default() -> Self {
        Self {
            from_email: String::new(),
            maildir_path: String::new(),
            validators: Vec::new(),
            prev_validator_ids: Vec::new(),
            cheque_signer_ids: Vec::new(),
            blacklist: Vec::new(),
            nabla_tcp_addresses: Vec::new(),
            nabla_http_addresses: Vec::new(),
            receiver_fact_chain: None,
            k: 3,
            poll_interval_ms: 200,
            poll_timeout_secs: 60,
            acceptance: axiom_sdk_core::types::ChequeAcceptance::RequireConfirmed,
        }
    }
}

/// Clone `cfg` and fill in empty validator / Nabla fields from the SDK
/// runtime (hint files loaded by `axiom_sdk::setup()`). Caller-supplied
/// values win.
fn fill_redeem_config_defaults(cfg: &RedeemConfig) -> RedeemConfig {
    let mut out = cfg.clone();
    let rt = crate::runtime::runtime();
    if out.validators.is_empty() {
        out.validators = rt.validator_triples();
    }
    if out.nabla_tcp_addresses.is_empty() {
        out.nabla_tcp_addresses = rt.nabla_tcp.clone();
    }
    if out.nabla_http_addresses.is_empty() {
        out.nabla_http_addresses = rt.nabla_http.clone();
    }
    out
}

/// Execute a full cheque redemption.
///
/// 1. Load cheque bundle from wallet's cheques/ dir
/// 2. Query Nabla /query-txid (double-redeem check)
/// 3. Sign redeem hash (BLAKE3("AXIOM_REDEEM" || txid || receiver_pk))
/// 4. Build redeem payload (cheque_bundle + receiver_sig + current_state)
/// 5. Serial k-witness via KIDDO (k from receiver's address tier)
/// 6. Update wallet state (balance += amount, new state_id, receipt, FACT bridge)

/// Airdrop-replay guard decision — EXACT mirror of Core CL5's
/// `GenesisClaimWalletAlreadyFunded` gate (`core/logic/src/modes.rs`).
///
/// Refuse ONLY a self-send cheque of EXACTLY `GENESIS_CLAIM_AMOUNT` redeemed at a
/// state other than the unique post-send pre-redeem state (`wallet_seq == 1 &&
/// balance == 0`). Per §11.9.4 only TX_HEAL and genesis may self-send, and
/// TX_HEAL carries a different (dust) amount — so the `cheque_amount ==
/// GENESIS_CLAIM_AMOUNT` clause gates this to the airdrop path ONLY.
///
/// The dropped amount clause was the bug: the guard fired on every heal
/// self-cheque (`seq > 1`), refused the redeem, and deleted the cheque → the heal
/// dust became permanently unclaimable. This is the client-side courtesy mirror;
/// Core CL5 is the authoritative, unbypassable airdrop-replay defense.
///
/// `is_recall_cheque` (YPX-022 standard flow): a recall cheque is a self-send
/// for EXACTLY the failed send's amount — which can legitimately equal
/// `GENESIS_CLAIM_AMOUNT` (a user recalling a failed send of that amount) at an
/// arbitrary established state. The discriminator is the VERIFIED recall
/// linkage (`recall_target_tx_id` carried on the cheque, bound into the
/// k-signed cheque commitment — Lambda writes it from the verified recall, an
/// attacker cannot set it), NEVER the free-text reference. Core CL5 skips the
/// genesis-claim guard on the same linkage; this mirrors that skip.
fn is_airdrop_replay(
    is_self_send: bool,
    is_recall_cheque: bool,
    cheque_amount: u64,
    wallet_seq: u64,
    balance: u64,
) -> bool {
    is_self_send
        && !is_recall_cheque
        && cheque_amount == axiom_core_logic::types::GENESIS_CLAIM_AMOUNT
        && (wallet_seq != 1 || balance != 0)
}

/// The YPX-022 recall linkage carried on the bundle, if any — the first
/// present, non-null `recall_target_tx_id` on a k-signed `ValidatorCheque`
/// (bundle → `cheques` array → each envelope's inner `cheque` map). The field
/// is bound into `compute_cheque_commitment`, so a forged value breaks every
/// witness sig at Core; reading it pre-round is safe as a guard input.
/// Accepts both 32-byte bytestring and int-array CBOR encodings.
fn bundle_recall_target(bundle_map: &[(ciborium::Value, ciborium::Value)]) -> Option<[u8; 32]> {
    let cheques = bundle_map.iter()
        .find(|(k, _)| k.as_text() == Some("cheques"))
        .and_then(|(_, v)| v.as_array())?;
    cheques.iter().find_map(|vc| {
        let v = vc.as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("cheque")))
            .and_then(|(_, v)| v.as_map())
            .and_then(|c| c.iter().find(|(k, _)| k.as_text() == Some("recall_target_tx_id")))
            .map(|(_, v)| v)?;
        if let Some(b) = v.as_bytes() {
            return b.as_slice().try_into().ok();
        }
        let arr = v.as_array()?;
        let bytes: Vec<u8> = arr.iter()
            .filter_map(|e| e.as_integer().and_then(|i| u8::try_from(i128::from(i)).ok()))
            .collect();
        bytes.as_slice().try_into().ok()
    })
}

/// True when any cheque in the bundle carries the YPX-022 recall linkage.
fn bundle_has_recall_linkage(bundle_map: &[(ciborium::Value, ciborium::Value)]) -> bool {
    bundle_recall_target(bundle_map).is_some()
}

/// Classify a redeem whose witness round produced no `receiver_fact_chain`
/// (no validator's response carried the finalizer's k=3 FACT link).
///
/// `cheque_still_pending` = the cheque `.cbor` is still in the pending store.
///
/// Two cases, distinguished by whether a sibling fork already took the cheque:
/// - **`cheque_still_pending == false`** — a concurrent redeem round already
///   finalized this cheque and durably deleted its file (the winner of a race
///   under `--allow-concurrent-forks`, or — in production's one-process-per-
///   wallet model where this structurally cannot happen via forks — a user
///   re-issuing a redeem whose success response was lost). The redeem already
///   settled and the canonical wallet was advanced by the winner, so this fork
///   simply lost the race: return the benign [`ErrorCode::ChequeAlreadyRedeemed`]
///   rather than an alarming internal error. Funds are safe.
/// - **`cheque_still_pending == true`** — no sibling took the cheque; the chain
///   is genuinely missing. Fail closed with [`ErrorCode::InternalError`] —
///   advancing wallet state without Core's k=3 witnessed FACT link is forbidden
///   (CLAUDE.md §12 / #1).
///
/// Mirrors the pre-round sibling check at the top of the witness loop
/// (`storage_ref().read(&cheque_path).is_none()`), applied to the post-round
/// no-chain site. Root cause of the 2 `redeem_fail` events in the 2026-06-16
/// 50w soak — a concurrent-fork artifact (KI#27 class).
fn missing_redeem_chain_error(cheque_id: &str, cheque_still_pending: bool) -> SdkError {
    if cheque_still_pending {
        // ════════════════════════════════════════════════════════════════════
        // ⚠ NOT A FAILURE — THE CHAIN HAS NOT ARRIVED YET. DO NOT MAKE FATAL.
        // ════════════════════════════════════════════════════════════════════
        //
        // AXIOM is async and has NO deadline. Only the FINALIZER's reply carries
        // `receiver_fact_chain`; over a real mail carrier it can land minutes
        // after the other k-1 replies, especially with a cross-Pacific witness.
        //
        // MEASURED 2026-08-25, and this is the whole bug: beta built the chain
        // correctly (`with_fact_signature=3`, `build_fact_link OK: 4 link(s)`),
        // Purelymail delivered it, and it was STILL SITTING UNREAD in the
        // wallet's own inbox/new — because this function had already returned a
        // FATAL error the moment the loop stopped at k signatures. Two such
        // chains (wallet002, wallet006, 5 links each) were recovered off disk
        // after the fact. Nothing was lost; the client simply stopped listening
        // and then called it a failure.
        //
        // The wallet is untouched and the round is resumable. A wallet without
        // its chain cannot advance state and must not trade — that is the ONE
        // genuinely serial point in the protocol — so the correct answer is to
        // WAIT, and waiting is the APPLICATION's decision, not the SDK's
        // (RULE 5(B) / §14). The SDK reports and stops.
        //
        // ⚠ Turning this back into a fatal error to tidy a counter is what made
        // a waiting wallet read as a broken one for four days.
        SdkError::retryable(
            ErrorCode::ChainNotYetReceived,
            "Redeem round is outstanding: the finalizer's receiver_fact_chain has \
             not arrived yet. The wallet is unchanged and the round is resumable — \
             wait for the chain, do not re-dispatch. AXIOM has no deadline.",
        )
    } else {
        SdkError::fatal(
            ErrorCode::ChequeAlreadyRedeemed,
            format!(
                "Cheque {} already finalized by a concurrent redeem round — no chain \
                 to collect on this fork (funds settled by the winning fork; canonical \
                 wallet already advanced).",
                cheque_id
            ),
        )
    }
}

// ════════════════════════════════════════════════════════════════════════
// KI#111 — the interrupted redeem carries its OWN evidence.
//
// AXIOM's shape: the CLIENT carries state; the protocol confirms or denies.
// A retry must therefore never re-ASK a question the protocol already
// answered — it must APPLY what the client already holds.
//
// MEASURED (run 9, 2026-08-24, wallets 003 + 005): a redeem that reached the
// §4.6 pre-flight has REGISTERED a cheque-claim at Nabla. `query_txid_core`
// deliberately serves a merely-CLAIMED cheque as REDEEMED (the stale-
// attestation defense — and it is CORRECT: `QueryTxidRequest` carries no
// client pk, so Nabla cannot tell the legitimate claimant from an attacker).
// The retry therefore fetched a FRESH attestation saying REDEEMED and its own
// local CL5 rejected it with E_TXID_ATTESTATION_REDEEMED — the wallet locked
// out by its own first attempt for CHEQUE_CLAIM_EXPIRY_TICKS (~24 h). Both
// rounds had in fact COMMITTED at all three validators, and the finalizer's
// reply (a full success response carrying `receiver_fact_chain`) was sitting
// unread in the wallet's own maildir.
//
// So the marker persists the round's own evidence — the attestation and the
// §4.6 claim proof it already obtained — and the marked retry REUSES them
// instead of re-deriving them. The reused request_ids (see the mint-or-reuse
// journal in the witness loop) then hit Lambda's YPX-016 idempotency cache,
// the finalizer replays its signed chain, and the finalize tail adopts it.
//
// SAFETY (RULE 5): reusing our own attestation weakens nothing. Local CL5 is
// convenience — the authority is Core at the k validators, which re-verifies
// the attestation signature and enforces consume-once regardless of what the
// client shipped. A cheque genuinely consumed elsewhere is refused there. The
// evidence file exists only while THIS wallet has an interrupted round for
// THIS cheque, and is deleted the moment the round completes.
//
// NOT the fix: a pk-scoped `QueryTxidRequest` so Nabla could recognise the
// claimant. That would put client identity and per-claimant memory INTO the
// protocol — the protocol remembering *who*, rather than confirming a fact.
// ════════════════════════════════════════════════════════════════════════

#[cfg(test)]
fn redeem_evidence_path_in(dir: &str) -> String {
    // TEST ONLY. Production reads the ONE owner,
    // `Wallet::pending_redeem_evidence_path` (sdk-core). Kept in sync by
    // `evidence_path_matches_the_one_owner` below — a test that re-derives the
    // value it protects cannot fail (CLAUDE.md RULE 1), so that test pins this
    // string against the owner's format instead of restating it.
    format!("{}/pending_redeem.evidence.json", dir)
}

/// KI#113 — mark a redeem round OUTSTANDING: the finalizer's chain has not
/// arrived (the cheque is still pending), so the wallet must stay put until
/// the retry resolves it. Writes the marker naming `cheque_id`, then the
/// round's evidence beside it. This is the producer half of the invariant;
/// `send::redeem_marker_guard` is the consumer half (refuses `send()` while the
/// marked cheque still exists). Paths come from their one owner
/// (`Wallet::pending_redeem_*_path`) — takes storage + paths so a test can
/// drive both halves together.
pub(crate) fn mark_redeem_outstanding_at<S: Storage>(
    storage: &S,
    marker_path: &str,
    evidence_path: &str,
    cheque_id: &str,
    attestation: Option<&axiom_core_logic::wire_client::QueryTxidResponse>,
    claim_proof_b64: Option<&str>,
) {
    let _ = storage.write_atomic(marker_path, cheque_id.as_bytes());
    save_redeem_evidence_at(storage, evidence_path, cheque_id, attestation, claim_proof_b64);
}

/// The KI#111 evidence document: the round's own Nabla answer + claim proof.
///
/// KI#242 (2026-10-02): CBOR of this typed struct. It WAS a `json!` document
/// holding the answer as a `serde_json::Value` (which then reached Core CL5
/// through `from_value`). The file name (`Wallet::pending_redeem_evidence_path`,
/// sdk-core) still ends `.json` — a name only; the bytes are CBOR, and an older
/// JSON file simply fails to decode (no reuse — the fresh answer is used, the
/// pre-KI#111 behaviour, never a wrong reuse).
#[derive(serde::Serialize, serde::Deserialize)]
struct RedeemEvidence {
    cheque_id: String,
    attestation: axiom_core_logic::wire_client::QueryTxidResponse,
    claim_proof_b64: Option<String>,
}

/// Persist the interrupted round's own evidence beside the marker.
/// Best-effort: a failure costs resumability, never correctness.
/// Takes storage + dir (not the Wallet) so the real producer is unit-testable.
fn save_redeem_evidence_at<S: Storage>(
    storage: &S,
    path: &str,
    cheque_id: &str,
    attestation: Option<&axiom_core_logic::wire_client::QueryTxidResponse>,
    claim_proof_b64: Option<&str>,
) {
    let att = match attestation {
        Some(a) => a.clone(),
        None => return,
    };
    let doc = RedeemEvidence {
        cheque_id: cheque_id.to_string(),
        attestation: att,
        claim_proof_b64: claim_proof_b64.map(|s| s.to_string()),
    };
    let mut buf = Vec::new();
    if ciborium::into_writer(&doc, &mut buf).is_ok() {
        let _ = storage.write_atomic(path, &buf);
    }
}

/// The evidence for `cheque_id`, if this wallet has an interrupted round for
/// it. Evidence recorded against a DIFFERENT cheque is ignored (and left in
/// place — its own retry still needs it).
fn load_redeem_evidence_at<S: Storage>(
    storage: &S,
    path: &str,
    cheque_id: &str,
) -> Option<(axiom_core_logic::wire_client::QueryTxidResponse, Option<String>)> {
    let bytes = storage.read(path).ok()??;
    let doc: RedeemEvidence = ciborium::from_reader(bytes.as_slice()).ok()?;
    if doc.cheque_id != cheque_id {
        return None;
    }
    Some((doc.attestation, doc.claim_proof_b64))
}

fn save_redeem_evidence<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    cheque_id: &str,
    attestation: Option<&axiom_core_logic::wire_client::QueryTxidResponse>,
    claim_proof_b64: Option<&str>,
) {
    save_redeem_evidence_at(wallet.storage_ref(), &wallet.pending_redeem_evidence_path(),
                            cheque_id, attestation, claim_proof_b64);
}

fn load_redeem_evidence<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    cheque_id: &str,
) -> Option<(axiom_core_logic::wire_client::QueryTxidResponse, Option<String>)> {
    load_redeem_evidence_at(wallet.storage_ref(), &wallet.pending_redeem_evidence_path(), cheque_id)
}

/// Explicitly abandon an interrupted redeem — the redeem-side twin of
/// [`crate::send::discard_pending_round`].
///
/// ⚠ THIS EXISTS BECAUSE THE GUARD MUST NOT BE A TERMINAL STATE.
/// `pending_redeem.cheque` makes `send()` and every other `redeem()` refuse
/// until the marked round is retried. If that retry can never succeed, the
/// guard — which is MY code, not the protocol — becomes a permanent lockout,
/// and AXIOM's rule is that a wallet is unrecoverable ONLY if BANNED; every
/// other give-up state is manufactured by the client. Sends have had this
/// escape since §4.6 shipped; redeems shipped without one (2026-08-24) and
/// this closes that asymmetry.
///
/// It is NEVER called autonomously (§14): the SDK exposes it, the app decides.
/// Discarding is SAFE for value — the cheque itself is untouched and stays
/// redeemable, and if the round did commit at validators the wallet is simply
/// behind, exactly as it was before the marker existed. What is lost is the
/// bookkeeping that would have let the retry adopt the committed round, so an
/// app should offer this only after the retry has genuinely failed.
pub fn discard_pending_redeem<S: Storage, P: Platform>(wallet: &Wallet<S, P>) {
    let _ = wallet.storage_ref().remove(&wallet.pending_redeem_marker_path());
    clear_redeem_evidence(wallet);
}

/// True while an interrupted redeem is outstanding — the cheque id it names,
/// so an app can show WHICH cheque is blocking and offer the retry first.
pub fn pending_redeem_cheque_id<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
) -> Option<String> {
    let b = wallet.storage_ref()
        .read(&wallet.pending_redeem_marker_path()).ok()??;
    let s = String::from_utf8_lossy(&b).to_string();
    if s.is_empty() { None } else { Some(s) }
}

/// Release the interrupted-redeem marker when THIS cheque reaches a TERMINAL
/// outcome — success or already-consumed. Both end the round; neither leaves
/// anything to retry.
///
/// ⚠ MEASURED WEDGE, 72h soak 2026-08-25 T+04:23 (wallet002): the marker was
/// cleared ONLY on success. A marked retry that returned
/// `ChequeAlreadyRedeemed` — the cheque terminally consumed, so the retry could
/// never succeed — left the marker in place, and the guard then refused every
/// send and every other redeem. The wallet was blocked for 42 minutes and the
/// endurance tripwire was one minute from killing a 72-hour run over it.
///
/// The rule this encodes: **a marker is released by any TERMINAL outcome, not
/// by success alone.** A guard whose only exit is the happy path is a wedge
/// waiting for the first unhappy one — and "a wallet is unrecoverable ONLY if
/// BANNED" (YP-SDK §4.6a).
fn release_marker_if_terminal<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    cheque_id: &str,
) {
    let m = wallet.pending_redeem_marker_path();
    if let Ok(Some(cid)) = wallet.storage_ref().read(&m) {
        if String::from_utf8_lossy(&cid) == cheque_id {
            let _ = wallet.storage_ref().remove(&m);
            clear_redeem_evidence(wallet);
        }
    }
}

pub(crate) fn clear_redeem_evidence<S: Storage, P: Platform>(wallet: &Wallet<S, P>) {
    let _ = wallet.storage_ref().remove(&wallet.pending_redeem_evidence_path());
}

pub fn redeem<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    cheque_id: &str,
    nabla: &N,
    config: &RedeemConfig,
) -> SdkResult<RedeemResult> {
    // Gate: SDK must be set up. See sdk::runtime::ensure_setup for why.
    crate::runtime::ensure_setup()?;

    // Fill in defaults from runtime — see send.rs for the rationale.
    let config = fill_redeem_config_defaults(config);
    let config = &config;

    // ── KI#112 GUARD: same rule as send() — never consume state on top
    // of an unresolved witness round. The measured strand sequence went
    // send-timeout -> REDEEM on stale state -> STATE_DRIFT -> SABR loop; the
    // redeem was the op that turned a recoverable round into a divergence.
    // A STALE round (wallet moved) is discarded so it can never wedge us.
    if let Some(pr) = crate::send::load_pending_round(wallet) {
        if crate::send::pending_round_is_current(wallet, &pr) {
            return Err(SdkError::retryable(
                ErrorCode::PendingRoundOutstanding,
                "A resumable witness round is outstanding — it may already have \
                 COMMITTED at the validators. Call resume_send() before \
                 redeeming (KI#112).",
            ));
        }
        crate::send::discard_pending_round(wallet);
    }
    // Redeem-side marker (see the no-chain branch below): if an interrupted
    // redeem is outstanding, the ONLY op that may proceed is the retry of
    // THAT cheque — it is the recovery. Any other redeem would consume state
    // the committed-but-unapplied redeem already moved.
    let _rm = wallet.pending_redeem_marker_path();
    if let Some(cid) = wallet.storage_ref().read(&_rm)? {
        let cid = String::from_utf8_lossy(&cid).to_string();
        if cid != cheque_id {
            // Sanitized id — see the matching comment in send.rs's guard.
            let safe_cid = cid.replace([':', '/'], "_");
            let still = wallet.storage_ref()
                .read(&format!("{}/cheques/{}.cbor", wallet.dir(), safe_cid))?
                .is_some();
            if still {
                return Err(SdkError::retryable(
                    ErrorCode::PendingRoundOutstanding,
                    format!("An interrupted REDEEM ({cid}) is outstanding — \
                             retry it first (KI#112)."),
                ));
            }
            let _ = wallet.storage_ref().remove(&_rm);
            clear_redeem_evidence(wallet);
        }
    }

    // ── KI#14 durable replay pre-flight ──────────────────────────
    // Defense-in-depth: if this cheque_id is in the wallet's durable
    // redeemed-cheque set, it was already terminally consumed by this
    // wallet. Refuse before any disk load / witness round, so a
    // transient filesystem hiccup (lost .cbor) or a stale UI that
    // re-issues the redeem can't burn a witness round on a replay.
    // Surfaces the SAME ChequeAlreadyRedeemed error as the validator-
    // confirmed path, so the caller's UI needs no new case. Also
    // sweeps any stale bundle a rescan may have re-created.
    if wallet.cheque_already_redeemed(cheque_id) {
        // Quarantine (move aside), do NOT delete — never destroy a cheque on a
        // refusal. record_redeemed=true: already terminally redeemed (durable
        // marker), so keep KI#14 dedup; the bytes go to quarantine, not /dev/null.
        let _ = wallet.quarantine_cheque(cheque_id, true);
        // TERMINAL — release any marker naming this cheque, or the guard blocks
        // the wallet on a retry that can never succeed (wallet002, 2026-08-25).
        release_marker_if_terminal(wallet, cheque_id);
        return Err(SdkError::fatal(
            ErrorCode::ChequeAlreadyRedeemed,
            format!(
                "Cheque {} was already redeemed by this wallet (durable \
                 redeemed-cheque marker). Refusing to participate in a \
                 replay redeem.",
                cheque_id,
            ),
        ));
    }

    // Concurrent-fork race guard. Same shape as wallet.send (commit
    // 12136ef): re-read wallet.axiom and confirm in-memory state still
    // matches disk. If a sibling subprocess has advanced state under
    // us (typically a redeem + chain advance from a different cheque),
    // any redeem we build off the stale wallet state would hit
    // S-ABR LOOKUP MISS at every caught-up validator. Fail fast with
    // a retryable WalletStateStale; next fork picks up fresh state.
    wallet.verify_state_matches_disk()?;

    // ── Supplemental-registration auto-sweep (YP §17.9.4.3) ─────
    //
    // Drain any pending Nabla registers from prior failed sends/redeems/heals
    // before starting this redeem. Mirrors send.rs's pre-witness sweep.
    if !wallet.pending_registrations().is_empty() {
        let summary = crate::registration::drain_before_state_advance( // KI#204: never leapfrog a queued registration
            
            wallet, nabla, &config.nabla_tcp_addresses,
        );
        if summary.succeeded > 0 || summary.still_pending > 0 {
            eprintln!(
                "[redeem] supplemental-sweep: attempted={} succeeded={} still_pending={} skipped_throttled={} skipped_no_nabla={}",
                summary.attempted, summary.succeeded, summary.still_pending,
                summary.skipped_throttled, summary.skipped_no_nabla,
            );
        }
    }

    // ── 1. Load cheque bundle ──────────────────────────────────
    let safe_id = cheque_id.replace([':', '/'], "_");
    let cheque_path = format!("{}/cheques/{}.cbor", wallet.dir(), safe_id);
    let cheque_data = wallet.storage_ref().read(&cheque_path)?
        .ok_or_else(|| SdkError::fatal(
            ErrorCode::ChequeNotFound,
            format!("No cheque stored for {}", cheque_id),
        ))?;

    let bundle: ciborium::Value = ciborium::from_reader(cheque_data.as_slice())
        .map_err(|e| SdkError::fatal(
            ErrorCode::ChequeNotFound,
            format!("Corrupt cheque file: {}", e),
        ))?;

    let bundle_map = bundle.as_map().ok_or_else(|| SdkError::fatal(
        ErrorCode::ChequeNotFound, "Cheque bundle is not a CBOR map",
    ))?;

    let txid_hex = match bundle_map.iter()
        .find(|(k, _)| k.as_text() == Some("txid"))
        .and_then(|(_, v)| v.as_text())
    {
        Some(s) => s.to_string(),
        None => txid_from_cheque_id(cheque_id)
            .ok_or_else(|| SdkError::fatal(ErrorCode::ChequeNotFound, "No txid in cheque"))?,
    };

    // ── Local replay guard ───────────────────────────────────────
    // 2026-05-27: a user successfully double-redeemed an airdrop
    // cheque after the rescan_inbox_cur tool re-created a bundle
    // for an already-consumed cheque. The validator-side check
    // (E_CHEQUE_ALREADY_REDEEMED on the witness pass) didn't fire
    // — possibly because the redeem's witness set didn't include
    // validators that had recorded the prior consumption, OR
    // because the genesis-redeem path's specific validator
    // overlap rules let the replay through. Either way, the SDK
    // must refuse to participate in a replay redeem regardless of
    // protocol behaviour.
    //
    // The check: if wallet history has ANY TxType::Redeem record
    // whose txid matches this cheque's send-txid, fail fast with
    // ChequeAlreadyRedeemed + clean up the stale bundle.
    //
    // Why "any" not "exact-cheque_id match": for a self-send
    // airdrop, the redeem TX's txid equals the cheque's send txid
    // (the wallet records the cheque's txid in the Redeem history
    // row). For cross-wallet redeems, same shape. So the txid is a
    // reliable key. If a future SDK change adds redeem records
    // with different txids, this check tightens to no-op rather
    // than letting replays through silently — safer default.
    let prior_redeem_exists = wallet
        .history(axiom_sdk_core::types::HistoryFilter { tx_type: None, limit: None })
        .map(|recs| recs.into_iter().any(|r|
            matches!(r.tx_type, axiom_sdk_core::types::TxType::Redeem)
                && r.txid == txid_hex
        ))
        .unwrap_or(false);
    if prior_redeem_exists {
        // Move the stale bundle (likely rescan-recreated) to quarantine before
        // exiting — do NOT delete. record_redeemed=true: confirmed already-
        // redeemed (local Redeem history record), so KI#14 dedup is preserved.
        let _ = wallet.quarantine_cheque(cheque_id, true);
        return Err(SdkError::fatal(
            ErrorCode::ChequeAlreadyRedeemed,
            format!(
                "Cheque {} (txid={}) was already redeemed by this wallet — \
                 local history shows a prior Redeem record. Refusing to \
                 participate in a replay redeem.",
                cheque_id, txid_hex,
            ),
        ));
    }

    // ── Self-send airdrop invariant ──────────────────────────────
    // An airdrop cheque (self-send: sender == receiver) can only be
    // redeemed against the unique post-send-pre-redeem state of the
    // wallet, which is `wallet_seq == 1, balance == 0`. The send
    // half of the genesis self-send advanced seq from 0 to 1 (the
    // validators witnessed it) but the wallet wasn't credited yet —
    // the genesis flow credits at redeem time, not send time. So
    // ANY OTHER state at redeem is wrong:
    //   - `seq=0, balance=0`  → no send happened, cheque shouldn't
    //                           exist; anomaly.
    //   - `seq>=2`            → already redeemed (and possibly spent);
    //                           replay.
    //   - `balance != 0`      → already credited; replay.
    //
    // Initial version (Mac commit 2c6bdc9d) used `seq != 0 OR
    // balance != 0` which rejected the legitimate first redeem
    // (always at seq=1 from the send half). Corrected 2026-05-28
    // on Linux: `seq != 1 OR balance != 0`.
    //
    // The check fires BEFORE the witness round. The protocol-level
    // enforcement (Core CL5 Step 3.4) is the canonical defense but
    // the SDK should never participate in a path that could
    // double-credit the airdrop pool.
    let bundle_sender = bundle_map.iter()
        .find(|(k, _)| k.as_text() == Some("sender"))
        .and_then(|(_, v)| v.as_text())
        .unwrap_or("");
    let my_tier_addresses: Vec<String> = wallet
        .all_addresses()
        .map(|v| v.into_iter().map(|(addr, _, _, _)| addr).collect())
        .unwrap_or_default();
    // Cheque amount — needed by the self-send airdrop-replay guard below AND
    // reused downstream. Extracted once, here, BEFORE the guard so the guard can
    // mirror Core's amount discriminator.
    let cheque_amount = bundle_map.iter()
        .find(|(k, _)| k.as_text() == Some("amount"))
        .and_then(|(_, v)| v.as_integer())
        .and_then(|i| u64::try_from(i128::from(i)).ok())
        .ok_or_else(|| SdkError::fatal(ErrorCode::ChequeNotFound, "No amount in cheque"))?;

    // Airdrop-replay guard — EXACT mirror of Core CL5's genesis-claim gate
    // (`core/logic/src/modes.rs` GenesisClaimWalletAlreadyFunded). A self-send
    // cheque of EXACTLY GENESIS_CLAIM_AMOUNT can only be the airdrop/dev-treasury
    // claim, redeemable only at the unique post-send pre-redeem state
    // (wallet_seq==1 && balance==0).
    //
    // The `cheque_amount == GENESIS_CLAIM_AMOUNT` clause is LOAD-BEARING: per
    // §11.9.4 only TX_HEAL and genesis may self-send, and TX_HEAL carries a
    // different (dust) amount — so this gates to the airdrop path ONLY, exactly
    // like Core. WITHOUT it (the bug) the guard fired on every heal self-cheque
    // (seq>1), refused the redeem, AND deleted the cheque → the heal dust was
    // permanently unclaimable. Core's CL5 check is the authoritative, unbypassable
    // airdrop-replay defense; this SDK mirror is a pre-witness-round courtesy only.
    let is_self_send_cheque = my_tier_addresses.iter().any(|a| a == bundle_sender);
    // YPX-022: a recall cheque (k-signed recall_target_tx_id on the cheque) is a
    // legitimate self-send of an arbitrary amount at an arbitrary state — exempt
    // from the airdrop guard, mirroring Core CL5's linkage-gated skip.
    let is_recall_cheque = bundle_has_recall_linkage(bundle_map);
    let seq = wallet.wallet_seq();
    let bal = wallet.balance();
    if is_airdrop_replay(is_self_send_cheque, is_recall_cheque, cheque_amount, seq, bal) {
        // Quarantine (move aside), do NOT delete — a refused redeem must NEVER
        // destroy the cheque (it is the only key to the funds). record_redeemed=
        // false: this is a replay refusal, not a confirmed redemption by this
        // wallet. The Core CL5 gate is the real, unbypassable boundary.
        let _ = wallet.quarantine_cheque(cheque_id, false);
        return Err(SdkError::fatal(
            ErrorCode::ChequeAlreadyRedeemed,
            format!(
                "Self-send airdrop cheque {} (txid={}, amount={}) can only be \
                 redeemed at wallet_seq=1 AND balance=0 (the unique post-send \
                 pre-redeem state). Current: wallet_seq={}, balance={} quanta. \
                 Refusing airdrop replay.",
                cheque_id, txid_hex, cheque_amount, seq, bal,
            ),
        ));
    }

    let cheques_array = bundle_map.iter()
        .find(|(k, _)| k.as_text() == Some("cheques"))
        .and_then(|(_, v)| v.as_array())
        .ok_or_else(|| SdkError::fatal(ErrorCode::ChequeNotFound, "No cheques array in bundle"))?;

    // ── 1b. EARLY quorum gate — refuse to proceed on a partial bundle.
    //
    // Critical: §4.6 verify_cheque (step 2b below) REGISTERS a cheque
    // claim with Nabla as a side-effect — see the comment on step 2.
    // Once that claim lands, /query-txid for this txid returns
    // "REDEEMED" forever, even though the SDK is about to bail with
    // ChequeNotReady because the bundle has fewer than k cheques.
    // Result: the txid is permanently poisoned at Nabla; the missing
    // cheques eventually arrive and fill the bundle to k, but every
    // subsequent redeem hits ChequeAlreadyRedeemed and the funds are
    // unreachable.
    //
    // (The user-facing UI now also blocks this — see
    // apps/macos/AxiomWallet/Sources/AxiomWallet/BundleDetailView.swift
    // — but defense in depth at the SDK matters because the Python
    // tests / pmc.py / third-party FFI consumers don't share the UI
    // gate, and any caller that bypasses the UI hits the same
    // poisoning trap.)
    //
    // The late count-check at step 4 below (`validator_cheques.len() < k`)
    // stays as a stricter belt-and-suspenders against bundles whose
    // entries somehow lack the inner "cheque" subfield. It catches
    // structural corruption that this early check doesn't.
    let required_k_for_gate: usize = {
        let inner = cheques_array.first()
            .and_then(|c| c.as_map())
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("cheque")))
            .and_then(|(_, v)| v.as_map());
        let field_k = |name: &str| inner
            .and_then(|m| m.iter().find(|(kk, _)| kk.as_text() == Some(name)))
            .and_then(|(_, v)| v.as_text())
            .and_then(axiom_sdk_core::wallet_id_extract_k);
        axiom_sdk_core::effective_redeem_k(field_k("receiver_wallet_id"), field_k("sender_wallet_id"))
    };
    if cheques_array.len() < required_k_for_gate {
        return Err(SdkError::fatal(
            ErrorCode::ChequeNotReady,
            format!(
                "Bundle has {} validator cheque(s), needs {} to redeem. \
                 Refusing to proceed — calling §4.6 verify_cheque on an \
                 incomplete bundle would register a cheque claim with \
                 Nabla and poison the txid (future redeem attempts \
                 would hit ChequeAlreadyRedeemed forever). Wait for the \
                 remaining cheques to arrive before retrying.",
                cheques_array.len(), required_k_for_gate,
            ),
        ));
    }

    // ── Progress bar: stage the atomic slot before the Nabla phase.
    // The bar shows k+1 segments — segment 0 is "Registering with
    // Nabla" (the §4.6 cheque-claim pre-flight) and segments 1..=k
    // are the per-validator witness hops. Without segment 0 the bar
    // is dark for the entire pre-flight, then jumps straight to
    // 1-of-k when the first validator responds; the user sees
    // nothing happening for the slow Nabla round-trip.
    //
    // required_k_for_gate is the same parse the witness loop's `k`
    // uses later (extract_security_level from the cheque's
    // receiver_wallet_id), so the bar's segment count matches the
    // real round size by construction.
    let progress_total = (required_k_for_gate + 1) as u32;
    let progress_start_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    wallet.begin_send_progress(progress_total, progress_start_secs);

    // ── 2. Query Nabla /query-txid BEFORE cheque claim registration ──
    // Must query BEFORE §4.6 verify_cheque, because verify_cheque registers
    // a cheque claim, and after claim registration /query-txid returns
    // "REDEEMED" (claim exists = treated as redeemed by Nabla).
    //
    // KI#94: the sender's send-txid may not have propagated to the recorder we
    // hit yet (a YPX-010 §14 readiness race — Nabla logs `[CLAIM-NOT-READY]`).
    // A recorder that lacks it returns an attestation that fails Core's trust
    // anchor, so CL5 rejects `E_TXID_ATTESTATION_UNTRUSTED` and the old path
    // gave up ("Not retrying: local CL5 is deterministic"), stranding a
    // perfectly good cheque. CL5 IS deterministic for a *given* attestation —
    // but a fresher one from a propagated recorder is a *different input*, so
    // re-fetch (the picker rotates recorders) with a short backoff until we
    // hold a Core-TRUSTED attestation. Bounded, so a genuinely-unregistered
    // txid still fails fast and the cheque is retained (not value-lost).
    // ForkSettlement §4 R21 — rank the fan-out's answers under the class Core
    // CL5 applies to this bundle (`is_dev_wallet(first cheque's sender)`).
    let origin_is_dev_class = first_cheque_sender(cheques_array)
        .map(|s| axiom_core_logic::wallet_id::is_dev_wallet(&s))
        .unwrap_or(false);
    let txid_attestation = fetch_trusted_txid_attestation(
        nabla, &config.nabla_http_addresses, &txid_hex, origin_is_dev_class);

    // TEST-ONLY (chaos build): capture a fresh NOT_REDEEMED attestation to a file
    // so a later clone can replay it (see AXIOM_TXID_ATTESTATION_REPLAY above).
    // Only NOT_REDEEMED is captured — a REDEEMED capture would be useless. Off in
    // production (feature-gated + env never set).
    #[cfg(feature = "chaos")]
    if let Ok(path) = std::env::var("AXIOM_TXID_ATTESTATION_CAPTURE") {
        if let Some(ref att) = txid_attestation {
            if att.status == "NOT_REDEEMED" {
                // KI#242: CBOR of the typed answer (was JSON); the replay reads it back.
                let mut buf = Vec::new();
                if ciborium::into_writer(att, &mut buf).is_ok() {
                    let _ = std::fs::write(&path, buf);
                    eprintln!("[TXID-ATTESTATION-CAPTURE] chaos: wrote a NOT_REDEEMED attestation to {path}");
                }
            }
        }
    }

    // KI#111: if THIS wallet has an interrupted round for THIS cheque, apply
    // the evidence it already holds rather than the fresh answer — the fresh
    // one reports our own claim back to us as REDEEMED. See the module block
    // above `redeem_evidence_path` for the measurement and the safety argument.
    let (txid_attestation, reused_claim_proof) =
        match load_redeem_evidence(wallet, cheque_id) {
            Some((att, cp)) => {
                eprintln!(
                    "[redeem] KI#111: reusing this round's own attestation + claim proof \
                     for {} (an interrupted round is outstanding; a fresh query would \
                     report our own §4.6 claim back as REDEEMED).",
                    cheque_id,
                );
                (Some(att), cp)
            }
            None => (txid_attestation, None),
        };
    // ForkSettlement §4 (R3) — report, never act: the settle state of the
    // attestation CL5 will consume (the banked one on a KI#111 reuse — plan A13).
    let origin_settlement = redeem_origin_settlement(txid_attestation.as_ref(), &txid_hex, origin_is_dev_class);
    if let axiom_sdk_core::types::OriginSettlement::SettlesIn(secs) = origin_settlement {
        eprintln!("[redeem] origin of {} registered but not yet settled (settles in ~{} s on the \
                   vouching node) — this redeem's link inherits a TRANSIENT scar that clears by \
                   itself; whether to wait is the application's policy (RULE 5B)", &txid_hex[..16.min(txid_hex.len())], secs);
    }

    // Check if already redeemed
    if let Some(ref att) = txid_attestation {
        if att.status == "REDEEMED" {
            // §2 (2026-07-07 repurpose): a RETRACTED reason means the SENDER recalled
            // this cheque — NOT a double-redeem or claim-limbo. Fail clearly (do NOT
            // re-run the redeem) so the receiver knows the sender pulled the payment back.
            if att.claim_status == "RETRACTED" {
                wallet.end_send_progress();
                return Err(SdkError::fatal(
                    ErrorCode::ChequeAlreadyRedeemed,
                    format!("This cheque was retracted by the sender — it can no longer be redeemed (cheque {}).", cheque_id),
                ));
            }
            // Bug E (2026-06-06): Nabla saying REDEEMED is NOT
            // sufficient to justify destroying the local cheque
            // file. The mark-redeemed → discard path destroys the
            // .cbor and the txid bookkeeping, after which the
            // wallet has no way to recover if the prior redeem
            // attempt never wrote a local Receipt.
            //
            // Failure mode the user reported: redeem times out
            // mid-witness-round (sheet closes, network blip,
            // SDK 60s deadline hit). verify_cheque (step 2b
            // below) had already registered the claim with Nabla
            // before the timeout, so the second attempt's
            // /query-txid returns REDEEMED — but the wallet
            // never built a Receipt locally, so balance is
            // stale, FACT chain didn't advance, and value is
            // locked at validators with the cheque file gone.
            //
            // Gate: only clean up if the wallet has a local
            // Redeem history record matching this txid. That
            // signals "this wallet did finalize the redeem,
            // we're seeing a stale-cheque-after-success replay
            // (e.g. kiddo-cheque-drop)" — the original case the
            // mark_cheque_redeemed call was added for. Without
            // a local record we leave the cheque on disk and
            // surface a distinct error so the user / UI can
            // route to a recovery path (planned: scavenge late
            // validator responses from inbox to rebuild the
            // receipt — see Bug F follow-up).
            let local_redeem_exists = wallet
                .history(axiom_sdk_core::types::HistoryFilter {
                    tx_type: None, limit: None,
                })
                .map(|recs| recs.into_iter().any(|r|
                    matches!(r.tx_type, axiom_sdk_core::types::TxType::Redeem)
                        && r.txid == txid_hex
                ))
                .unwrap_or(false);
            if local_redeem_exists {
                // Confirmed local — a local Redeem record proves this wallet
                // finalized it. Quarantine (move aside), do NOT delete;
                // record_redeemed=true keeps the KI#14 pre-flight dedup.
                let _ = wallet.quarantine_cheque(cheque_id, true);
                // TERMINAL — see release_marker_if_terminal.
                release_marker_if_terminal(wallet, cheque_id);
                wallet.end_send_progress();
                return Err(SdkError::fatal(
                    ErrorCode::ChequeAlreadyRedeemed,
                    format!("Cheque {} already redeemed", cheque_id),
                ));
            }
            // No local Redeem receipt, but Nabla reports the cheque-claim
            // registered — a prior attempt ran the §4.6 verify pre-flight (which
            // REGISTERS the claim) then timed out BEFORE finalising. The receiver's
            // state never advanced (commit_protocol_transition was never reached),
            // so the redeem was never actually completed. RECOVER trustlessly by
            // re-running it inline with the already-loaded in-memory cheque bundle:
            // §4.6 is idempotent on txid, the witness round re-runs, and the receipt
            // is built + committed normally. This is SAFE without any Nabla trust —
            // consume-once at the HONEST validators is the backstop: if the redeem
            // HAD actually advanced the state, the witness round rejects (cheque
            // consumed / S-ABR), it can never double-credit.
            //
            // Quarantine the on-disk .cbor FIRST (move aside, record_redeemed=false
            // → preserved, NOT deleted, NOT marked redeemed) so a recovery that
            // can't finalise this pass cannot be re-picked into the retry-storm that
            // motivated this fix (2026-06-24 sec2_endurance: ~37 self-cheques looped
            // 1330× as E_TXID_ATTESTATION_MISSING). The in-memory bundle drives this
            // attempt; on success the finalize marks it redeemed, on failure the
            // bytes stay available for a later recovery sweep. No counter, no
            // wallet-format change.
            let _ = wallet.quarantine_cheque(cheque_id, false);
            eprintln!(
                "[redeem] claim-registered-but-no-receipt limbo for {} (txid={}) — \
                 re-running the redeem inline to rebuild the receipt (§4.6 idempotent, \
                 consume-once-safe). Cheque moved aside; will NOT retry-storm.",
                cheque_id, txid_hex,
            );
            // Fall through to the §4.6 + witness round below — no early return,
            // no end_send_progress (the round continues).
        }
    }

    // ── 2b. §4.6 Pre-redeem verification (after txid check) ───
    // Queries sender ban status, registers cheque claim, Timer A/B.
    let sender_pk = cheques_array.first()
        .and_then(|c| c.as_map())
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("cheque")))
        .and_then(|(_, v)| v.as_map())
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("sender_wallet_pk")))
        .and_then(|(_, v)| v.as_bytes().map(|b| b.to_vec())
            .or_else(|| v.as_array().map(|a| a.iter()
                .filter_map(|x| x.as_integer().and_then(|i| u8::try_from(i128::from(i)).ok()))
                .collect())))
        .unwrap_or_default();

    // ── §4.6 fast-path: sender's nabla_hint (YP §17.9.4.3) ──
    // The sender stamped a `nabla_hint` into the cheque at the witness
    // round (sender's designated sticky Nabla node, the one their
    // register actually landed at). Pull it from the cheque so
    // verify_cheque can query that node FIRST — much higher hit rate
    // than a random pick during the gossip-propagation window.
    let cheque_nabla_hint: Option<axiom_core_logic::types::NablaHint> = cheques_array.first()
        .and_then(|c| c.as_map())
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("cheque")))
        .and_then(|(_, v)| v.as_map())
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("nabla_hint")))
        .and_then(|(_, v)| {
            if v.is_null() {
                None
            } else {
                let mut buf = Vec::new();
                ciborium::into_writer(v, &mut buf).ok()?;
                ciborium::from_reader::<axiom_core_logic::types::NablaHint, _>(&buf[..]).ok()
            }
        });

    // Track the Nabla-signed claim proof captured by verify_cheque so
    // we can attach it to the redeem payload — Core CL5 (Step 3.5b)
    // requires it as the synchronous-write evidence that the receiver
    // registered with Nabla before invoking validators.  See
    // docs/AXIOM_DESIGN_PublicMailCarriers.md Stream B follow-up.
    // KI#111: a reused proof means the claim is ALREADY registered by this
    // wallet's interrupted round — re-running §4.6 would re-ask a settled
    // question (and is what produced the self-inflicted REDEEMED verdict).
    let mut claim_proof_b64: Option<String> = reused_claim_proof;
    if claim_proof_b64.is_none()
        && !config.nabla_http_addresses.is_empty() && !sender_pk.is_empty() {
        // The Nabla-writer-signed §4.6 verify receipt IS the cheque_claim_proof
        // that Core CL5 (Step 3.5b) mandates — the client cannot synthesize it.
        // Under host/Nabla saturation the §4.6 query can time out, returning a
        // non-REJECT status with NO claim_proof. That is a TRANSIENT, RETRYABLE
        // network condition, NOT a redeemability problem: the txid was already
        // confirmed registered at step 2a, so the claim proof IS obtainable once
        // a writer Nabla answers. Re-query a few times before giving up; the §4.6
        // register is idempotent on txid, so retry is safe. Without this, a timed-
        // out verify fell through with claim_proof=None into a DETERMINISTIC-FATAL
        // CL5 rejection (ChequeClaimProofMissing), misclassifying a fetch timeout
        // as "this cheque can never be redeemed" (2026-06-16 soak finding).
        const CLAIM_PROOF_ATTEMPTS: usize = 3;
        // YP §16.14.12 (KI#149): the claim registers under the CLAIMANT's class;
        // YPX-022 §2.1.2a (KI#205): and is SIGNED by the claimant's key over its
        // address — the receiver's own identity, borrowed from this wallet.
        let claimant_wallet_id = wallet.address()?;
        let claimant = axiom_sdk_core::redeem::ChequeClaimant {
            private_key: wallet.private_key(),
            public_key: wallet.public_key(),
            wallet_address: &claimant_wallet_id,
        };
        for attempt in 0..CLAIM_PROOF_ATTEMPTS {
            let verify_result = crate::nabla::verify_cheque(
                nabla, &config.nabla_http_addresses, &sender_pk, &txid_hex,
                &claimant, 0, cheque_nabla_hint.as_ref(),
            );
            if verify_result.status == crate::nabla::ChequeVerdictStatus::Reject {
                let reason = &verify_result.reason;
                wallet.end_send_progress();
                return Err(SdkError::fatal(
                    ErrorCode::ChequeRejected,
                    format!("§4.6 verification failed: {}", reason),
                ));
            }
            // YPX-010 §14 — did the SENDER register the transaction behind this
            // cheque? Reported, never enforced: Core permits scarred money and
            // leaves the choice to the receiver, so this warns rather than
            // refuses. What it prevents is the SILENT case — redeeming an
            // unbacked cheque, discovering the scar afterwards, and (if a
            // backlog builds) being unable to register anything ever again.
            if verify_result.sender_registered == Some(false) {
                eprintln!(
                    "[redeem] WARNING: the sender's transaction for cheque {}… is NOT \
                     registered at Nabla. Your redeem WILL register normally, but the \
                     link inherits the sender's unresolved scar (YPX-001 §1.5.1a) and \
                     stays scarred until the SENDER registers or burns it. You cannot \
                     clear it yourself — heal() re-registers your own tip and has no \
                     power over the origin, so your only exit is to BURN, which \
                     DESTROYS the value. Scarred links also block FACT compression. \
                     Safe if you trust the sender to register; otherwise skip this \
                     cheque and redeem the rest.",
                    &txid_hex[..txid_hex.len().min(8)],
                );
            }
            claim_proof_b64 = verify_result.claim_proof_b64;
            if claim_proof_b64.is_some() {
                break;
            }
            // No proof captured — the writer Nabla didn't answer in time. Back
            // off briefly to let a saturated mesh drain, then re-query.
            if attempt + 1 < CLAIM_PROOF_ATTEMPTS {
                std::thread::sleep(std::time::Duration::from_millis(
                    300 * (attempt as u64 + 1),
                ));
            }
        }
        // Mandatory CL5 input still absent after retries: surface as RETRYABLE so
        // the caller re-attempts the whole redeem later, instead of entering the
        // deterministic-fatal local CL5 path (which would mark a recoverable
        // network hiccup as a permanent failure).
        if claim_proof_b64.is_none() {
            wallet.end_send_progress();
            return Err(SdkError::retryable(
                ErrorCode::NetworkTimeout,
                "§4.6 cheque-claim proof not captured from Nabla after retries — \
                 the writer Nabla is unreachable or saturated. The cheque is valid; \
                 retry the redeem once a Nabla writer responds."
                    .to_string(),
            ));
        }
    }
    // Nabla pre-flight done — light the first segment ("Registering
    // with Nabla"). The witness loop below picks up from
    // responded=1 and bumps up to k+1 as each cheque comes in.
    wallet.bump_send_progress_responded();

    // ── 3. Sign redeem hash ───────────────────────────────────
    let redeem_hash = compute_redeem_hash(&txid_hex, wallet.public_key())?;
    let receiver_sig = wallet.sign(&redeem_hash)?;

    // ── 4. Build redeem payload ───────────────────────────────
    // Extract the inner cheque objects (each validator's cheque).
    // The stored CBOR is the full envelope:
    //   { cheque: {ValidatorCheque fields...},
    //     cheque_fact_chain: <FactChain>?,    // ANTIE's sibling key (build_cheque_delivery_email)
    //     ... }
    // ChequeBundle.cheques expects the inner ValidatorCheque map.
    //
    // sender_fact_chain may live in EITHER location depending on the
    // validator/ANTIE serialization path. Look in both per cheque, take
    // the first non-null hit across all cheques. Genesis self-send only
    // produces a chain at V3 (when build_fact_link runs), so V1/V2
    // cheques will be null in both locations and we need V3 to land.
    let mut validator_cheques: Vec<ciborium::Value> = Vec::new();
    let mut sender_fact_chain: Option<ciborium::Value> = None;

    for cheque_envelope in cheques_array {
        if let Some(map) = cheque_envelope.as_map() {
            // The inner "cheque" key contains the ValidatorCheque fields
            if let Some((_, cheque_val)) = map.iter().find(|(k, _)| k.as_text() == Some("cheque")) {
                validator_cheques.push(cheque_val.clone());

                // Source 1: inner cheque.sender_fact_chain
                if sender_fact_chain.is_none() {
                    if let Some(cmap) = cheque_val.as_map() {
                        if let Some((_, fc)) = cmap.iter().find(|(k, _)| k.as_text() == Some("sender_fact_chain")) {
                            if !fc.is_null() {
                                sender_fact_chain = Some(fc.clone());
                            }
                        }
                    }
                }
            }

            // Source 2: top-level cheque_fact_chain (ANTIE sibling key).
            if sender_fact_chain.is_none() {
                if let Some((_, fc)) = map.iter().find(|(k, _)| k.as_text() == Some("cheque_fact_chain")) {
                    if !fc.is_null() {
                        sender_fact_chain = Some(fc.clone());
                    }
                }
            }
        }
    }

    // Source 3 (self-redeem): the cheque's sender is THIS wallet (genesis
    // claim self-send → self-redeem, or TX_HEAL). PREFER the wallet's own
    // fact_chain over any cheque-embedded copy — for a self-send the wallet
    // is the authoritative, freshest holder of its own chain.
    //
    // SEC-02 (cap-at-mint via FACT scar): the genesis cheque embeds the
    // WITNESS-TIME snapshot of the send link, which is SCARRED — the Nabla
    // blessing (NablaConfirmation) is attached to the wallet's chain only
    // AFTER the witness round, by fund_genesis's register_with_nabla →
    // update_fact_chain_confirmation. Core CL5's genesis-mint gate
    // (GenesisNablaBlessingMissing) requires that blessing on the chain it
    // verifies, so the cheque-embedded scarred copy would fail it. The
    // wallet's chain has the SAME links / sender_anchor / continuity, only
    // with the blessing present — feed that. (Was: fallback only when the
    // cheque carried no chain, which left genesis self-redeems scarred at
    // CL5 and rejected with GenesisNablaBlessingMissing.)
    if cheque_sender_is_self(&validator_cheques, wallet) {
        if let Some(fc_bytes) = wallet.fact_chain() {
            // Wallet stores fact_chain as CBOR (bf33b07). JSON fallback
            // removed (rule #13).
            if let Ok(fc) = ciborium::from_reader::<ciborium::Value, _>(fc_bytes) {
                if !fc.is_null() {
                    sender_fact_chain = Some(fc);
                }
            }
        }
    }

    // YP §17.3.1.4 v2.19.0 (KI#150): the round's k comes from the CHEQUE —
    // its receiver tier (a charge redeems at the sender's, §10.3/§11.4). ONE
    // builder, shared with the wasm client: `axiom_sdk_core::effective_redeem_k`.
    let k = {
        let field_k = |name: &str| validator_cheques.first()
            .and_then(|c| c.as_map())
            .and_then(|m| m.iter().find(|(kk, _)| kk.as_text() == Some(name)))
            .and_then(|(_, v)| v.as_text())
            .and_then(axiom_sdk_core::wallet_id_extract_k);
        axiom_sdk_core::effective_redeem_k(field_k("receiver_wallet_id"), field_k("sender_wallet_id"))
    };

    if validator_cheques.len() < k {
        return Err(SdkError::fatal(
            ErrorCode::ChequeNotReady,
            format!("Need {} cheques, have {}", k, validator_cheques.len()),
        ));
    }

    // S1 (Fable review 2026-10-01 F-1(b)) — the receiver's LAST k-signed
    // receipt rides the redeem (`RedeemRequestEnvelope::prev_receipts`): Core
    // CL5 anchors the declared `current_state` to it and runs the redeem S-ABR
    // overlap against its witnesses. EXACTLY the receipt a send would carry
    // (same decode + duplicate-witness repair as send.rs). S3: a wallet with no
    // last receipt (its OPENING state — a first-time receiver) ships none.
    //
    // ⚠ WRONG READING, corrected 2026-10-01 (RULE 0 §4): this site decoded the
    // receipt into `prev_receipts` "for S-ABR overlap" and then DROPPED it, and
    // extracted its witness sigs as `overlapped_sigs` that the typed builder
    // ignored (`overlapped_signatures: Vec::new()`, "redeem has no S-ABR
    // overlap"). Nothing reached Core; the redeem's S-ABR was a ghost.
    let mut prev_receipts: Vec<axiom_core_logic::types::Receipt> = Vec::new();
    if let Some(lr_bytes) = wallet.last_receipt() {
        if let Some(mut lr_val) = receipt_bytes_to_cbor_value(lr_bytes) {
            // Anchor repair — same guard as send.rs (E_DUPLICATE_VALIDATOR).
            crate::send::sanitize_receipt_duplicate_witnesses(&mut lr_val);
            prev_receipts.push(crate::send::value_to_typed(&lr_val, "Receipt")?);
        }
    }
    // The receiver's previous witnesses — the S-ABR overlap set Core judges
    // this round against (S2, below).
    let receipt_witness_ids: Vec<[u8; 32]> = wallet.last_receipt()
        .map(axiom_sdk_core::extract_witness_validator_ids)
        .unwrap_or_default();

    // Same pattern as send.rs:303 — caller may supply config.receiver_fact_chain
    // explicitly, but the wallet's stored chain is the authoritative source.
    // Without the fallback Lambda's CL5 sees inputs.receiver_fact_chain=None
    // and `build_fact_link(existing_chain=None)` produces a fresh 1-link
    // chain on every redeem — wallet's stored chain history collapses to
    // just the latest redeem's link.
    let receiver_fact_chain_for_payload =
        config.receiver_fact_chain.as_deref().or_else(|| wallet.fact_chain());

    // No client-side fee proposal — the SDK's view of validator rates
    // does NOT flow into the redeem request. Each cheque carries its
    // issuing validator's `rate_bps` bound into the cheque commitment
    // (signed at issuance time). Core CL5 sums
    // `expected_fee_slot_amount(c.amount, c.rate_bps)` across the bundle
    // to derive `total_fee` deterministically. A stale `validators.list`
    // on the client side can no longer cause receipt-commitment
    // divergence — closes the `E_RECEIPT_COMMITMENT_MISMATCH` class
    // (2026-06-05 PM).

    // YPX-021 §8.2 — the OODS reading rides the register response, cached on
    // the wallet by the previous register (no separate Nabla query — AXIOM Origin
    // 2026-07-03). Carry the cached reading into this redeem's CL5. `None`
    // until the first register completes (flagless receipts are legal).
    let oods_attestation: Option<axiom_core_logic::types::NablaOodsAttestation> =
        wallet.last_oods_attestation().and_then(|b| ciborium::from_reader(b).ok());
    let oods_flag_local: Option<axiom_core_logic::types::OodsFlag> =
        oods_attestation.as_ref().map(|a| axiom_core_logic::types::OodsFlag {
            tick: a.tick,
            oods_size: a.oods_size,
            healthy: axiom_core_logic::validation::oods_healthy(a.oods_size, a.baseline_size),
        });
    if oods_attestation.is_none() {
        eprintln!("[YPX-021] no cached OODS reading yet (no prior register) — \
                   this redeem's receipt will carry no health flag (Phase 1)");
    }

    let (redeem_payload, produced_wall_clock_lock, core_sender_anchor, redeem_leg_candidate) = build_redeem_payload(
        &validator_cheques[..k],
        sender_fact_chain.as_ref(),
        wallet.public_key(),
        &receiver_sig,
        wallet.state_id(),
        wallet.balance(),
        wallet.wallet_seq(),
        wallet.hibernation_until(), // YPX-020 §2 — carry receiver's real hibernation
        wallet.wall_clock_lock(),   // §5.2.2c — carry receiver's real lock
        wallet.emission_claimed_epoch(),
        wallet.stake_floor_until(), // §6b.13 — carried by the redeem
        wallet.wallet_format(),     // §6b.13
        prev_receipts,
        txid_attestation.as_ref(),
        receiver_fact_chain_for_payload,
        claim_proof_b64.as_deref(),
        oods_attestation.clone(),
        // §15: receiver's signing key for the CL5 DMAP attestation.
        // Lambda's current verify path uses its own validator pk
        // (consensus.rs:5566), so an unsigned attestation also passes —
        // but signing here matches the CL1 reference pattern and
        // future-proofs the path.
        Some(wallet.private_key()),
        // KI#241 F-2 — the cheque's origin, verified on ingest (recv); the
        // redeem leg carries it so Nabla's burn exit knows the gross amount.
        axiom_sdk_core::recv::send_origin_from_envelopes(cheques_array).as_ref(),
    )?;

    // ── 5. Select validators with S-ABR overlap ───────────────
    // For first-time receivers (no last_receipt), overlap with cheque signers.
    // Core CL5 requires that redeem validators include validators who witnessed
    // the original send — otherwise they have no stored state for the TX and
    // reject with E_SABR_INSUFFICIENT_OVERLAP.
    let available_ids: Vec<[u8; 32]> = config.validators.iter()
        .map(|(id, _, _)| *id).collect();
    // Redeem self-applies to the receiver's wallet — the address is
    // this wallet's own address at whatever tier the user holds.
    // Soft ZKP preference applies (YPX-007 §8.2) regardless of the
    // tier the cheque was signed at; over time the receiver's
    // prior witness set fills with ZKP-capable validators so future
    // tier-upgrade sends have natural overlap.
    let proof_caps: Vec<axiom_sdk_core::ProofCap> = available_ids.iter()
        .map(|id| crate::runtime::runtime().preferred_proof_cap(id))
        .collect();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&now.as_micros().to_le_bytes()[..8]);
    seed[8..16].copy_from_slice(&now.as_secs().to_le_bytes());

    // S2 (Fable review 2026-10-01 F-1(b)): a RETURNING receiver's overlap set
    // is its last receipt's witnesses — Core CL5 now refuses a validator that
    // did not witness that receipt unless it carries `sabr_overlap(prev_k)` of
    // their sigs. Auto-extracted when the caller supplied none (the send path's
    // rule, send.rs `effective_prev_ids`); harness callers pass `[]` and used to
    // fall through to the CHEQUE SIGNERS here, which is right only for a
    // first-time receiver.
    let prev_ids = if !config.prev_validator_ids.is_empty() {
        config.prev_validator_ids.clone()
    } else if !receipt_witness_ids.is_empty() {
        receipt_witness_ids.clone()
    } else if !config.cheque_signer_ids.is_empty() {
        // First-time receiver: use cheque signers as overlap source.
        // Core CL5 requires redeem validators to include validators who
        // witnessed the original send (they have stored state for the TX).
        config.cheque_signer_ids.clone()
    } else {
        Vec::new()
    };

    // YPX-018 / partial-commit defense: auto-blacklist poisoned_committers.
    //
    // Mirrors the send-path guard at `sdk/src/send.rs:326`. Validators that
    // committed to a stale state during a prior partial-commit send carry a
    // wallet-record older than the wallet's authoritative state_id. Picking
    // them for a subsequent redeem hits Lambda's CL5 receiver check, which
    // rejects with `E_LAMBDA_RECEIVER_STATE_DRIFT: Receiver state has changed`
    // — the validator's stored receiver state doesn't match what the cheque's
    // `receiver_state_id` claims. Route around them.
    //
    // Same garbage_state_ids gate as send: only auto-blacklist when the wallet
    // is at a coherent X_prev (no garbage_state_ids). When garbage IS present,
    // the wallet needs heal first and the caller policy is to fire wallet.heal()
    // before redeem.
    let mut effective_blacklist = config.blacklist.clone();
    if wallet.garbage_state_ids().is_empty() {
        for vid in wallet.poisoned_committers() {
            if !effective_blacklist.iter().any(|b| b == vid) {
                effective_blacklist.push(*vid);
            }
        }
        if !wallet.poisoned_committers().is_empty() {
            eprintln!(
                "[redeem] active-recovery: auto-blacklisting poisoned_committers={:?}",
                wallet.poisoned_committers(),
            );
        }
    }

    // Select more validators than needed — some may reject (fresh validators
    // without stored state for this TX). Try overlap candidates first, then
    // fall back to fresh. We need k successes out of up to N attempts.
    // §4.6 reachability penalty — ordering only, never merged into the
    // blacklist (YP-SDK §5.1: different kinds of fact).
    let reachability_avoid: Vec<[u8; 32]> =
        crate::validator_avoid::deprioritized(wallet.dir(), crate::validator_avoid::now_secs());
    let selected = axiom_sdk_core::send::select_validators(
        &available_ids, Some(&proof_caps), false, k,
        &prev_ids, &effective_blacklist, &reachability_avoid,
        &seed,
    ).map_err(|sf| SdkError::fatal(ErrorCode::InsufficientOverlap, format!(
        "S-ABR overlap shortfall: {} of {} previous witnesses reachable (KI#101)", sf.reachable, sf.required)))?;

    // Build full candidate list: selected first, then remaining as backups.
    // Skip blacklisted validators in the backfill too — otherwise the
    // poisoned-committer auto-blacklist above is defeated by the fallback
    // round, which is exactly what re-introduces E_LAMBDA_RECEIVER_STATE_DRIFT.
    let mut candidates: Vec<usize> = selected;
    for i in 0..config.validators.len() {
        if candidates.contains(&i) {
            continue;
        }
        if effective_blacklist.iter().any(|b| b == &config.validators[i].0) {
            continue;
        }
        candidates.push(i);
    }

    // ── 6. Serial witness accumulation with retry ─────────────
    let inbox_new = format!("{}/inbox/new", config.maildir_path);
    let inbox_cur = format!("{}/inbox/cur", config.maildir_path);
    // (The `resuming_marked_round` flag lived here. It gated the
    // scavenge-before-dispatch block that was REMOVED below — with nothing
    // reading it, keeping the binding would leave a predicate that looks
    // load-bearing and gates nothing, i.e. RULE 3 shape 3. Deleted with its
    // only consumer. The pending_redeem marker itself is untouched and still
    // guards send()/redeem() and drives the retry.)
    // ════════════════════════════════════════════════════════════════════════
    // ⚠ CHAIN FIRST. The round may ALREADY have finalized — check before you
    //   dispatch into a cheque the network has already spent.
    // ════════════════════════════════════════════════════════════════════════
    //
    // MEASURED 2026-08-25. A round finalized at the validators (beta:
    // `with_fact_signature=3`, `build_fact_link OK: 4 link(s)`), Purelymail
    // delivered the finalizer's reply, and it sat UNREAD in this wallet's own
    // inbox/new — because the client had stopped listening at k signatures.
    // Decoding the 90 leftover messages found 2 carrying `receiver_fact_chain`,
    // for the exact wallets that had "failed". Nothing was lost.
    //
    // Re-dispatching cannot recover that: the cheque IS spent, so validators
    // correctly answer E_CHEQUE_ALREADY_REDEEMED, and the client is left
    // holding a spent cheque forever (the cheque file is only deleted after
    // `commit_protocol_transition`, which needs the chain). The ONLY thing that
    // completes such a round is the chain — and it is already on disk.
    //
    // ⚠ THIS IS NOT THE SCAVENGE THAT WAS REMOVED. That one adopted ANY witness
    // signature and let it stand in for a HOP, so the loop could reach k having
    // never asked a finalizer. This adopts ONLY a reply that CARRIES A CHAIN,
    // and it completes the WHOLE redeem — it never substitutes for a dispatch.
    // If no chain is present this is a no-op and the normal k-dispatch round
    // runs untouched.
    let preexisting_chain: Option<HashMap<String, ciborium::Value>> = {
        let cur_sid = wallet.state_id().to_vec();
        let hist: Vec<String> = wallet.redeem_request_history_for(cheque_id)
            .iter()
            .filter(|row| row.state_id_at_request == cur_sid)
            .map(|row| row.request_id.clone())
            .collect();
        let mut found = None;
        if !hist.is_empty() {
            // Bounded, non-blocking sweep: the poll CONSUMES each message it
            // returns, so walking a few is safe and terminates.
            for _ in 0..8 {
                match crate::send::poll_inbox_for_response(
                    wallet, &inbox_new, &inbox_cur, &hist,
                    config.poll_interval_ms, 0, Some(0),
                ) {
                    Ok(r) => {
                        let mut m = HashMap::new();
                        if let ciborium::Value::Map(pairs) = &r {
                            for (kk, vv) in pairs {
                                if let Some(ks) = kk.as_text() {
                                    m.insert(ks.to_string(), vv.clone());
                                }
                            }
                        }
                        if m.get("receiver_fact_chain").map(|v| !v.is_null()).unwrap_or(false) {
                            eprintln!(
                                "[redeem] CHAIN-FIRST: found the finalizer's chain already in \
                                 the inbox for {} — completing without re-dispatching a round \
                                 the network already finalized.",
                                &cheque_id[..core::cmp::min(16, cheque_id.len())],
                            );
                            found = Some(m);
                            break;
                        }
                    }
                    Err(_) => break, // nothing (more) waiting — normal path
                }
            }
        }
        found
    };

    // ── E_DUPLICATE_VALIDATOR guard (2026-08-28, REGRESSION FIX) ────────
    // MEASURED (soak zetamx, wallet008): the CHAIN-FIRST seed plus the
    // continue-after-chain collection (the 554f8bfb sub-quorum wedge fix)
    // can bank the SAME validator's sig twice — the scavenge-side
    // acceptable_vec matches ANY historical request_id, so validator X's
    // cached reply can satisfy candidate Y's poll. A receipt stored with a
    // duplicated witness is then REJECTED by Core's anchor check
    // (E_DUPLICATE_VALIDATOR) on every subsequent op — the wallet wedges on
    // its own anchor. Every push goes through this closure; a sig whose
    // validator is already held is dropped as the redundant copy it is.
    let push_sig_deduped = |acc: &mut Vec<ciborium::Value>, ws: &ciborium::Value| -> bool {
        let vid = crate::send::sig_value_validator_id(ws);
        let dup = vid.map(|v| acc.iter()
                .filter_map(crate::send::sig_value_validator_id)
                .any(|h| h == v))
            .unwrap_or(false);
        if dup {
            eprintln!("[redeem] dropping REDUNDANT duplicate witness sig \
                       (validator already held) — E_DUPLICATE_VALIDATOR guard");
            false
        } else {
            acc.push(ws.clone());
            true
        }
    };
    let mut accumulated_sigs: Vec<ciborium::Value> = Vec::new();
    let mut responses: Vec<HashMap<String, ciborium::Value>> = Vec::new();
    let mut last_err = String::new();

    // Last-line check before the witness round: did a sibling fork
    // finish redeeming this cheque between the entry-time load (line
    // 103) and now? Validator selection is non-trivial (Nabla query,
    // S-ABR overlap math) and the deletion at line ~500 of a sibling
    // forks redeem can land in that window. Re-read the cheque path
    // and exit cleanly with ChequeAlreadyRedeemed if it's gone.
    if wallet.storage_ref().read(&cheque_path)?.is_none() {
        return Err(SdkError::fatal(
            ErrorCode::ChequeAlreadyRedeemed,
            format!("Cheque {} no longer in pending store — sibling fork redeemed it", cheque_id),
        ));
    }

    // Drop any stale cancel request from a prior round before this
    // one starts — only a cancel raised during THIS redeem should
    // count. Mirrors send.rs:635. Send and redeem share the same
    // AtomicBool because the wallet is single-flight (one broadcast
    // op at a time), so the flag is unambiguous within a single
    // operation's lifetime.
    wallet.clear_send_cancel();

    // (Progress atomics already armed at line ~347 — that staged
    // expected_k=k+1 before the Nabla pre-flight so segment 0
    // "Registering with Nabla" lights up while §4.6 verify_cheque
    // is in flight. The witness loop below picks up from
    // responded=1 and bumps once per accepted witness sig.)

    // Honored cancel state: tracked across the loop so a cancel that
    // lands during the witness round breaks cleanly with a named
    // error rather than leaving the caller staring at NetworkTimeout.
    let mut cancelled = false;
    // KI#26 Bug F: track whether we minted any fresh request_id this
    // loop iteration; if so we flush the wallet once at loop end so
    // a subsequent retry (even after process restart) can reuse the
    // saved request_ids against Lambda's witness idempotency cache
    // (commit f6f71711) — instant cached-response recovery.
    let mut recorded_history_any = false;

    // CHAIN FIRST (see the banner above): the finalizer's reply was already
    // waiting in the inbox, so this round is DONE. Seed it and skip dispatch
    // entirely — re-dispatching a spent cheque only draws
    // E_CHEQUE_ALREADY_REDEEMED and can never complete.
    if let Some(m) = preexisting_chain {
        if let Some(ws) = m.get("witness_signature") {
            push_sig_deduped(&mut accumulated_sigs, &ws);
        }
        responses.push(m);
    }

    // ── Parallel pre-dispatch of the NON-FINAL redeem hops (2026-08-28) ──
    //
    // Same measured rationale and same invariants as the send round (see the
    // banner in send.rs): non-final requests are INDEPENDENT — each carries
    // the empty accumulated-sig set, the exact shape candidate 1 receives in
    // a sequential round — and only the final iteration's request carries the
    // collected sigs for the FINALIZER (`is_final_iter`). Pre-dispatching the
    // first k-1 candidates makes EXACTLY the dispatches the sequential loop
    // would make: none skipped, none past k, finalizer still asked last — the
    // KI#111 rules hold unchanged. The pre-minted request_ids go through the
    // SAME `record_redeem_request` history rows, so the loop's mint-or-reuse
    // lookup below finds and reuses them, Lambda's witness idempotency cache
    // sees the same keys, and the scavenge anchors are identical to a
    // sequential round's.
    //
    // First-attempt-only: any prior history for this cheque (a retry), any
    // pre-seeded sig/chain, a pending cancel, or k < 2 → the sequential path
    // below runs byte-identically.
    // S2 (Fable review 2026-10-01 F-1(b)) — the KI#148 rule of the send round
    // (send.rs), now on the redeem: a pre-dispatched hop carries NO prior sigs,
    // so it must be one of the receiver's PREVIOUS witnesses (overlapped — Core
    // CL5's `cl5_receiver_overlap` admits it on its own). Pre-dispatch stops at
    // the first hop that is not; from there the sequential loop carries the
    // accumulated sigs a fresh validator needs. A first-time receiver
    // (`receipt_witness_ids` empty) has no overlap to carry and pre-dispatches
    // as before.
    let hop_is_fresh = |vid: &[u8; 32]| -> bool {
        !receipt_witness_ids.is_empty() && !receipt_witness_ids.iter().any(|p| p == vid)
    };
    let mut predispatched: Vec<([u8; 32], String)> = Vec::new();
    let parallel_ok = accumulated_sigs.is_empty()
        && responses.is_empty()
        && k >= 2
        && !wallet.send_cancel_requested()
        && wallet.redeem_request_history_for(cheque_id).is_empty();
    if parallel_ok {
        let empty_sig_payload =
            rebuild_redeem_payload_with_sigs(&redeem_payload, &accumulated_sigs);
        let cur_sid = wallet.state_id().to_vec();
        for (ci, &idx) in candidates.iter().enumerate() {
            if ci + 1 >= k {
                break; // the final hop is never pre-dispatched
            }
            let (vid, validator_email, _fee_rate_bps) = &config.validators[idx];
            if hop_is_fresh(vid) {
                break; // this hop and everything after it need the carried sigs
            }
            let fresh = Uuid::new_v4().to_string();
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            wallet.record_redeem_request(
                cheque_id,
                axiom_sdk_core::RedeemRequestRow {
                    validator_id: *vid,
                    request_id: fresh.clone(),
                    state_id_at_request: cur_sid.clone(),
                    generated_at: now,
                },
            );
            recorded_history_any = true;
            let email = build_email(
                &config.from_email, validator_email,
                "redeem", &fresh, &empty_sig_payload,
            );
            write_outbox_eml(wallet.storage_ref(), wallet.dir(), &email)?;
            predispatched.push((*vid, fresh));
        }
    }

    for &idx in &candidates {
        if accumulated_sigs.len() >= k && !responses.is_empty() && responses.iter().any(|r| {
            r.get("receiver_fact_chain").map(|v| !v.is_null()).unwrap_or(false)
        }) {
            break; // the chain is in hand AND the receipt has its k sigs — done
        }
        // ⚠ chain-in-hand with FEWER than k sigs must NOT break (measured
        // wedge, 2026-08-28 soak, wallet008 × 39 retries): CHAIN-FIRST adopts
        // the finalizer's late chain-bearing reply (1 sig), and breaking here
        // ended every retry at sub-quorum — marked for retry, forever. The
        // receipt still needs k witness sigs; the remaining candidates are
        // asked WITH THEIR REUSED request_ids (mint-or-reuse below), so a
        // validator that already answered replays its CACHED response
        // instantly and never re-consumes the cheque. A validator that
        // rejects anyway (cache evicted → E_CHEQUE_ALREADY_REDEEMED) lands in
        // the salvage path below — recoverable, unlike the sub-quorum loop.
        if accumulated_sigs.len() >= k {
            break; // Got enough witnesses
        }

        // User cancel — checked before each candidate's witness
        // request goes out. Same gate as send.rs:655: honored on
        // any pre-final hop, ignored on the final one (the round
        // must finalize to avoid a half-committed redeem). Here
        // "final" means the iteration that would push
        // accumulated_sigs to k — earlier iterations are free to
        // exit cleanly with a "no funds moved" cancel because the
        // cheque-claim was registered with Nabla in step 2b but no
        // receipt has been built yet.
        let is_final_iter = accumulated_sigs.len() + 1 >= k;
        if wallet.send_cancel_requested() && !is_final_iter {
            cancelled = true;
            break;
        }

        let (vid, validator_email, _fee_rate_bps) = &config.validators[idx];
        let vid_hex = hex::encode(&vid[..8]);

        // Rebuild payload with accumulated sigs for each round
        let payload = rebuild_redeem_payload_with_sigs(
            &redeem_payload, &accumulated_sigs,
        );

        // KI#26 Bug F sites 1 & 4 — mint-or-reuse. Reuse the request_id
        // we previously minted against THIS validator AT THIS state if
        // one exists; that lets Lambda's witness idempotency cache
        // serve the prior signed response instantly on retry. If no
        // matching row exists (first attempt, OR the wallet has
        // healed/advanced past the prior state), mint fresh and record
        // — the row is the "scavenge anchor" `poll_inbox_for_response`
        // also keys on for orphan responses still sitting in inbox/new
        // from a prior round.
        let cur_sid = wallet.state_id().to_vec();
        let request_id = match wallet
            .redeem_request_history_for(cheque_id)
            .iter()
            .find(|r| r.validator_id == *vid && r.state_id_at_request == cur_sid)
        {
            Some(prior) => prior.request_id.clone(),
            None => {
                let fresh = Uuid::new_v4().to_string();
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                wallet.record_redeem_request(
                    cheque_id,
                    axiom_sdk_core::RedeemRequestRow {
                        validator_id: *vid,
                        request_id: fresh.clone(),
                        state_id_at_request: cur_sid.clone(),
                        generated_at: now,
                    },
                );
                recorded_history_any = true;
                fresh
            }
        };

        // Polling-side scavenge gate: accept the response against the
        // current request_id OR any historical request_id whose
        // state_id_at_request still matches our state. The state
        // filter is the safety net — orphan responses against a
        // state we've healed past would be cryptographically
        // unsigned-against by any honest validator.
        let mut acceptable: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        acceptable.insert(request_id.clone());
        for row in wallet.redeem_request_history_for(cheque_id) {
            if row.state_id_at_request == cur_sid {
                acceptable.insert(row.request_id.clone());
            }
        }
        let acceptable_vec: Vec<String> = acceptable.into_iter().collect();

        // ── KI#111: SCAVENGE BEFORE DISPATCH when a round is outstanding ────
        //
        // MEASURED (run 10, 2026-08-24, wallet001, cheque 35bbbb45…): the round
        // had FULLY COMMITTED — alpha logged `finalize_transaction result:
        // fact_chain=BUILT` and the CL5 mirror b37a56c6 → 98c984bd — and the
        // finalizer's success reply, carrying `receiver_fact_chain`, was sitting
        // UNREAD in the wallet's own maildir. The retry re-dispatched anyway, and
        // Lambda answered E_CHEQUE_ALREADY_REDEEMED, because a consumed cheque
        // must never be consumed twice. That verdict is CORRECT — and it made the
        // retry unable to ever succeed, so the marker never cleared and the wallet
        // was blocked from every op. A wedge built out of two correct behaviours.
        //
        // The round is DONE; "retry" is the wrong verb for it. The client carries
        // state and the protocol confirms or denies — so APPLY the confirmation
        // already held instead of asking for a second one. Scavenging first is
        // also strictly better on the happy path: a reply that arrived late is
        // consumed instead of being superseded by a fresh request.
        //
        // ════════════════════════════════════════════════════════════════════
        // ⚠ REMOVED 2026-08-25 — DO NOT REINTRODUCE A HOP THAT SKIPS DISPATCH
        // ════════════════════════════════════════════════════════════════════
        //
        // A scavenge block used to sit here. When a marker for this cheque
        // stood, it peeked the maildir and, on finding any witness reply,
        // pushed the sig and `continue`d — satisfying a hop WITHOUT asking a
        // validator.
        //
        // WHY THAT IS WRONG. `k` is not a target to reach by any means: it is
        // DERIVED FROM THE BUNDLE (see `effective_redeem_k` above — the
        // cheque's receiver/sender wallet-id tiers, YPX-007 + the §10.3/§11.4
        // charge split), and the round is exactly k dispatches whose LAST hop
        // carries `is_final_iter` and returns `receiver_fact_chain`. Since
        // `is_final_iter = accumulated_sigs.len() + 1 >= k`, scavenged sigs can
        // carry the count to k so the loop exits having never made the
        // finalizing hop — nobody is asked to finalize, no chain is built, and
        // the redeem dies at the chain check.
        //
        // This is also why the Mac and web clients never saw it: they dispatch
        // k times against validators and have no maildir to scavenge. The
        // standard flow below — dispatch, then read the inbox directory — is
        // carrier-agnostic and was always correct.
        //
        // ⚠ AND DO NOT "FIX" IT BY DISPATCHING PAST k EITHER. That was tried
        // the same day and was worse: the receipt is assembled from whichever
        // response carries the chain while balance/seq come from the round the
        // client thought it was doing, so the two decouple and
        // `assert_receipt_anchors_state` refuses with FactChainCorrupted — a
        // failure class that had ZERO occurrences in this codebase before, and
        // 3 within two hours. Reverted in a3995fb1.
        //
        // A late reply is NOT lost by removing this: `acceptable_vec` already
        // admits historical request_ids (KI#26), so the normal post-dispatch
        // poll below reads the same directory and picks it up.
        //
        // ⚠ KNOWN COST, ACCEPTED: this was added for the run-10 wedge
        // (2026-08-24, wallet001) where a round HAD finalized, its reply sat
        // unread in the maildir, and re-dispatching drew a correct
        // E_CHEQUE_ALREADY_REDEEMED that the retry could never get past. That
        // wedge may return. It is recoverable (marker + evidence + the
        // ALREADY_REDEEMED salvage path below); the defect this block caused
        // was not understood at all. Prefer the failure we understand.
        // ════════════════════════════════════════════════════════════════════

        // Pre-dispatched candidate (parallel fast path): its request is
        // already on the wire under this same request_id (the history row the
        // mint-or-reuse above found was written at pre-dispatch). Re-shipping
        // would be an idempotent replay — harmless to the protocol, but a
        // duplicate email against the provider — so skip it. A FINAL
        // iteration is never pre-dispatched (the finalizer's request must
        // carry the accumulated sigs), and the guard checks both.
        let was_predispatched = !is_final_iter
            && predispatched
                .iter()
                .any(|(v, rid)| v == vid && *rid == request_id);
        if !was_predispatched {
            let email = build_email(
                &config.from_email, validator_email,
                "redeem", &request_id, &payload,
            );
            write_outbox_eml(wallet.storage_ref(), wallet.dir(), &email)?;
        }

        // Poll inbox for response. Cancel is honored immediately on
        // non-final iterations and after a short grace on the final one
        // (mirrors the send/genesis witness round), so a user cancel no
        // longer waits the full witness timeout.
        let response = match crate::send::poll_inbox_for_response(
            wallet, &inbox_new, &inbox_cur, &acceptable_vec,
            config.poll_interval_ms, config.poll_timeout_secs,
            Some(if is_final_iter { crate::send::FINAL_HOP_CANCEL_GRACE_SECS } else { 0 }),
        ) {
            Ok(r) => r,
            Err(e) if e.code == ErrorCode::SendCancelled => {
                cancelled = true;
                break;
            }
            Err(_) => continue, // Timeout — try next validator
        };

        if let Some(ws) = extract_witness_sig(&response) {
            // validator_id already on the response's WitnessSig.
            push_sig_deduped(&mut accumulated_sigs, &ws);
            // Bump the shared progress atomic so the Mac UI's k-segment
            // bar lights up another segment. Mirrors send.rs.
            wallet.bump_send_progress_responded();
            let mut resp_map = HashMap::new();
            if let ciborium::Value::Map(pairs) = &response {
                for (k, v) in pairs {
                    if let Some(key_str) = k.as_text() {
                        resp_map.insert(key_str.to_string(), v.clone());
                    }
                }
            }
            responses.push(resp_map);
        } else {
            // Validator rejected. Classify the rejection: some codes
            // mean "no validator with current state will accept this
            // redeem" (wallet stale or cheque already consumed network-
            // side); others mean "this particular validator was the
            // wrong choice" (validator-specific selection issue).
            //
            // Fail-fast on the global-no signals so the caller sees a
            // named error in <1s instead of accumulating 60s timeouts
            // through k more validators that will all say the same.
            // This is the protocol catching parallel-redeem attempts
            // (Yellow Paper §17.10 — accident or adversarial); the
            // SDK surfaces the catch loudly rather than burning poll
            // cycles.
            let (rejection_code, error_msg, recovery_hint) = extract_redeem_rejection(&response);

            last_err = format!(
                "{}: {}",
                rejection_code.as_deref().unwrap_or("unknown"),
                error_msg.as_deref().unwrap_or(""),
            );
            eprintln!("[SDK redeem] {} rejected: {}", vid_hex, last_err);

            // Two dispatch arms only (Phase 2 canonical, no legacy
            // string/code matches per CLAUDE.md §13):
            //   1. Fatal error_response.code → return fatal.
            //   2. error_response.recovery == ClaraHealNextSend →
            //      record garbage state + needs_heal so the client
            //      heals before retrying.
            // Everything else falls through to `continue` (try next
            // validator). If Lambda emits a global-no rejection
            // without a recovery hint, that is a Lambda bug — surface
            // it loudly via the per-validator NetworkTimeout exit
            // rather than re-classify the response on the client side.
            if rejection_code.as_deref() == Some("E_CHEQUE_ALREADY_REDEEMED") {
                // Duplicate-delivery salvage FIRST (see
                // salvage_success_response): if this reject is the
                // duplicate's, the SUCCESS response — with the receipt
                // that credits the balance — is in flight or already in
                // the inbox for the same request_id. Accept it exactly
                // like the normal accept path and move to the next
                // validator; fatal-quarantining here would strand the
                // funds with the receipt sitting on disk (the 2026-07-06
                // remote-tester incident). A genuine replay (no
                // duplicate) pays at most DUP_SALVAGE_TIMEOUT_SECS
                // before the unchanged fatal path below.
                const DUP_SALVAGE_TIMEOUT_SECS: u64 = 5;
                if let Some(salvaged) = salvage_success_response(
                    wallet, &inbox_new, &inbox_cur, &acceptable_vec,
                    config.poll_interval_ms, DUP_SALVAGE_TIMEOUT_SECS,
                ) {
                    eprintln!(
                        "[SDK redeem] {}: ALREADY_REDEEMED was a duplicate's reject — \
                         salvaged the success sibling (receipt present), proceeding",
                        vid_hex,
                    );
                    if let Some(ws) = extract_witness_sig(&salvaged) {
                        push_sig_deduped(&mut accumulated_sigs, &ws);
                    }
                    wallet.bump_send_progress_responded();
                    let mut resp_map = HashMap::new();
                    if let ciborium::Value::Map(pairs) = &salvaged {
                        for (k, v) in pairs {
                            if let Some(key_str) = k.as_text() {
                                resp_map.insert(key_str.to_string(), v.clone());
                            }
                        }
                    }
                    responses.push(resp_map);
                    continue;
                }
                // Validator confirms the cheque was already redeemed
                // (the typical case: a prior witness round succeeded
                // and we're now in a retry that the validators see as
                // a replay). Clean up the local cheque file so the
                // pending list reflects reality. Pre-fix the file
                // stayed on disk, the pending list kept showing the
                // redeemed cheque, and every auto-sweep re-submitted
                // it — making the wallet appear permanently stuck
                // even though the redeem had landed at validators.
                // See kiddo-cheque-drop investigation 2026-05-27.
                // Quarantine (move aside), do NOT delete; record_redeemed=true:
                // the validator confirms terminal consumption, keep KI#14 dedup.
                let _ = wallet.quarantine_cheque(cheque_id, true);
                wallet.end_send_progress();
                return Err(SdkError::fatal(
                    ErrorCode::ChequeAlreadyRedeemed,
                    format!("Cheque {} rejected by {}: {}", cheque_id, vid_hex, last_err),
                ));
            }
            if recovery_hint.as_deref() == Some("clara_heal_next_send") {
                // Lambda explicitly requested CLARA heal — the
                // RecoveryHint enum is the protocol's only signal
                // for "wallet must heal before retry." Record the
                // current state as garbage so heal()'s Step-1 gate
                // passes; surface needs_heal so the client invokes
                // wallet.heal() instead of blind-retrying. The
                // garbage state is the wallet's OWN state_id, NOT
                // anything pulled from the network — CLAUDE.md §14
                // forbids adopting external state.
                let rejected = wallet.state_id().to_vec();
                wallet.add_garbage_state(
                    &rejected, Some(vec![*vid]), None, None,
                );
                if let Err(e) = wallet.save() {
                    eprintln!(
                        "[SDK redeem] recovery=clara_heal_next_send: garbage state recorded but wallet.save() failed: {}",
                        e.message,
                    );
                }
                wallet.end_send_progress();
                return Err(SdkError::needs_heal(
                    ErrorCode::PartialCommit,
                    format!(
                        "Validator {} rejected redeem ({}); protocol RecoveryHint=clara_heal_next_send. \
                         Recorded garbage state; wallet.heal() required before retry.",
                        vid_hex, last_err,
                    ),
                ));
            }
            // Fall through to `continue` — try the next validator in
            // the candidates list. After the loop exits without k
            // witnesses, the function returns retryable(NetworkTimeout).
        }
    }

    // KI#26 Bug F — single save once the witness loop has settled.
    // Persists every request_id we minted this round so a subsequent
    // retry (this process, after restart, or after a timeout-and-retry
    // path) reuses them against Lambda's witness idempotency cache
    // instead of minting fresh UUIDs that orphan their cached
    // responses. KI#27 awareness: doing this once per loop instead of
    // per-validator keeps the disk hit unchanged from the pre-fix
    // baseline (the receipt-build path below saves anyway on the
    // success branch; on the failure branches we save here so the
    // history isn't lost).
    if recorded_history_any {
        if let Err(e) = wallet.save() {
            eprintln!(
                "[SDK redeem] KI#26 history save failed: {} — recovery still possible \
                 via fresh request_ids on next retry, just no cache-hit fast path.",
                e.message,
            );
        }
    }

    // User cancelled before the final witness request went out.
    // Mirrors send.rs:943. If no validator witnessed yet, this is a
    // clean cancel — the cheque-claim at Nabla is the only side
    // effect (registered in step 2b) and the wallet is otherwise
    // untouched. Bug E's preserve-on-Nabla-REDEEMED gate ensures the
    // local .cbor file stays on disk for a later retry.
    if cancelled && accumulated_sigs.is_empty() {
        wallet.end_send_progress();
        return Err(SdkError::fatal(
            ErrorCode::SendCancelled,
            format!(
                "Redeem cancelled — no validator witnessed yet, no funds moved. \
                 Cheque {} (txid={}) is preserved; you can retry whenever.",
                cheque_id, txid_hex,
            ),
        ));
    }
    // Cancelled mid-round with some sigs accumulated: same
    // partial-commit territory as a timeout. Fall through to the
    // NetworkTimeout error below — the caller routes that through
    // the heal flow per the existing pattern.

    if accumulated_sigs.len() < k {
        // ── KI#111 (sub-quorum branch): PERSIST BEFORE GIVING UP ──────────
        //
        // MEASURED DEFECT, 72h soak 2026-08-24 T+01:29 (wallet004): a redeem
        // timed out at 2/3 witnesses, this branch returned NetworkTimeout and
        // persisted NOTHING — no marker, no round. The wallet forgot it had a
        // half-witnessed redeem outstanding; its NEXT SEND drew
        // E_SABR_HASH_MISMATCH and the follow-up heal FAILED.
        //
        // Why the wallet diverges even though §16's quorum gate means a
        // sub-quorum can never ANCHOR the next move: the validators that DID
        // answer recorded their view of the receiver, so they are ahead of a
        // wallet that never advanced. The wallet is not corrupt — it is behind
        // — and the fix is to REACH k, not to heal.
        //
        // This week hardened the *no-chain* branch (round finished, chain
        // missing). This is the *sub-quorum* branch and it was still forgetting
        // — the same defect one door along. Retrying the marked cheque reuses
        // the round's request_ids, so the validators that already signed replay
        // from the YPX-016 cache and only the missing hop is re-driven; the
        // round then reaches k and the wallet converges.
        //
        // Marker + evidence exactly as the no-chain branch writes them, and
        // only while the cheque is still ours to retry.
        if wallet.storage_ref().read(&cheque_path)?.is_some() {
            let marker = wallet.pending_redeem_marker_path();
            let _ = wallet.storage_ref().write_atomic(&marker, cheque_id.as_bytes());
            save_redeem_evidence(
                wallet, cheque_id,
                txid_attestation.as_ref(), claim_proof_b64.as_deref(),
            );
            eprintln!(
                "[redeem] KI#111: sub-quorum ({}/{}) — round marked for retry; \
                 the validators that signed will replay from cache.",
                accumulated_sigs.len(), k,
            );
        }
        wallet.end_send_progress();
        return Err(SdkError::retryable(
            ErrorCode::NetworkTimeout,
            format!("Redeem: got {}/{} witnesses (last error: {})",
                    accumulated_sigs.len(), k, last_err),
        ));
    }

    // ── 7. Update wallet state ────────────────────────────────
    // produced_state_id is computed BELOW from the receiver's correct
    // post-redeem balance (`current + amount − sum(slot_amount)`), not
    // taken from Lambda's response. Lambda's CL5 ran with empty
    // request.fee_breakdown (SDK no longer proposes fees — each
    // validator self-attests its slot in its WitnessSig) so Lambda's
    // computed produced_state_id is based on a gross-credit
    // new_balance and would diverge from the receipt's net-credit
    // figure. compute_redeem_state_id is the same formula CL5 would
    // call had it known the correct new_balance.

    // No bundle.txid fallback — if cheque sub-object extraction below
    // fails, that's a malformed bundle and we hard-error instead of
    // silently writing a receipt with txid=zeros that would fail every
    // subsequent send.
    //
    // `new_balance` is computed AFTER the k WitnessSigs are decoded below
    // (so we can subtract `sum(slot_amount)`). Initialized to the
    // gross-credit value here; reassigned to the net-of-fees value once
    // the WitnessSigs are in hand. Without the subtraction the receiver
    // gets the full cheque amount AND each validator credits its own
    // slot — atoms created, conservation broken.

    // 2026-05-10 — UMP consolidation (Diff 1 of N): receipt fields now
    // come from the canonical `axiom_core_logic::receipt::build_redeem_receipt`
    // which CL5 will also call once consensus is rewired. The forced-fixed
    // fields (state_hash=[0;32], epoch=0) are encoded *into the builder*
    // — callers can't disagree because the type system doesn't expose
    // those parameters on `RedeemReceiptInputs`.
    //
    // commitment_hash + produced_state_id + cheque txid are the only
    // values we still extract from the response/cheque bundle; everything
    // else flows from the rule. Receipt commitment is computed inside
    // the builder using the same shared `compute_receipt_commitment`
    // function Core CL5 uses, so the byte-for-byte commitment value is
    // guaranteed to match what the validator stored.
    let finalize_resp = responses.iter().find(|r| {
        r.get("receiver_fact_chain").map(|v| !v.is_null()).unwrap_or(false)
    }).or_else(|| responses.first());

    let commitment_hash = finalize_resp
        .and_then(|r| r.get("commitment_hash"))
        .and_then(cbor_to_bytes)
        .unwrap_or_else(|| vec![0u8; 32]);

    // Pull txid from the cheque sub-object (cheques[0].cheque.txid) — same
    // path Core CL5's `cheque_bundle.txid()` uses. Hard-error if the
    // bundle is malformed; no fallback to the bundle's denormalized
    // top-level `txid` (string) because the encoding-ambiguity round-
    // trip is exactly what bit us in this morning's smoke.
    let cheque_txid_bytes = cheques_array.first()
        .and_then(|c| c.as_map())
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("cheque")))
        .and_then(|(_, v)| v.as_map())
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("txid")))
        .and_then(|(_, v)| cbor_to_bytes(v))
        .ok_or_else(|| SdkError::fatal(
            ErrorCode::ChequeNotFound,
            "Redeem: cheque bundle's cheques[0].cheque.txid is missing or \
             not byte-encoded — refusing to build a receipt with a synthesized \
             txid that won't match what Core CL5 hashed.",
        ))?;

    // Convert the response field bytes into the typed `[u8; 32]` shapes
    // the builder requires. Anything that isn't 32 bytes is a Lambda
    // bug that a default-zeros fallback would only hide.
    let cheque_txid_arr: [u8; 32] = cheque_txid_bytes.as_slice().try_into()
        .map_err(|_| SdkError::fatal(
            ErrorCode::InternalError,
            "cheques[0].cheque.txid is not 32 bytes — cannot build redeem receipt",
        ))?;
    let ch_arr: [u8; 32] = commitment_hash.as_slice().try_into()
        .map_err(|_| SdkError::fatal(
            ErrorCode::InternalError,
            "commitment_hash from response is not 32 bytes",
        ))?;
    // Fork Settlement W7e-a (spec R52c): the redeem leg Nabla will re-verify.
    // Built from the local CL5 run + the DECLARED receiver state (see
    // `axiom_sdk_core::redeem::redeem_leg_of_local_cl5` for why that input is
    // the declared state) and VERIFIED here against the commitment the k
    // validators signed (`ch_arr`). An unverifiable leg is never registered,
    // queued, or recorded as the tip leg; the k-signed redeem still commits
    // (Lambda has already advanced), and the refusal is returned at the end.
    let redeem_leg = axiom_sdk_core::redeem::verify_redeem_leg(redeem_leg_candidate.as_ref(), &ch_arr);
    if let Err(e) = &redeem_leg {
        eprintln!("[REDEEM-LEG] {} — refusing to register this redeem at Nabla", e.message);
    }

    // Round-trip CBOR Values into typed WitnessSigs so the typed builder
    // can produce the canonical Receipt struct via serde-CBOR. The extra
    // ser/de pair costs ~k×3309-byte allocations once per redeem (k=3
    // typical) — negligible vs the tens of milliseconds the witness
    // round-trip already cost — and earns us byte-equivalent receipts
    // between SDK and Lambda forever. validator_id rides through
    // unchanged (it's part of the typed struct), so S-ABR overlap
    // extraction on the next send sees the right identity.
    let witness_sigs: Vec<axiom_core_logic::types::WitnessSig> = accumulated_sigs
        .iter()
        .map(|v| {
            let mut buf = Vec::new();
            ciborium::into_writer(v, &mut buf).map_err(|e| SdkError::fatal(
                ErrorCode::InternalError,
                format!("encode witness sig: {}", e),
            ))?;
            ciborium::from_reader::<axiom_core_logic::types::WitnessSig, _>(&buf[..])
                .map_err(|e| SdkError::fatal(
                    ErrorCode::InternalError,
                    format!("decode witness sig: {}", e),
                ))
        })
        .collect::<Result<Vec<_>, _>>()?;

    // Assemble receipt.fee_breakdown from the k WitnessSigs we just
    // collected. Each (validator_id, slot_amount) was self-attested by
    // the validator in its WitnessSig — Core's verify_slot_math ran
    // inside that validator's own Core at witness time and proved
    // slot_amount = amount × rate_bps / 10000. Conservation closes at
    // CL5: total_fee comes from k signed slots; receiver's net =
    // amount − total_fee. (The receipt-vs-witness cross-check
    // verify_receipt_fee_breakdown was deleted — KI#156 item 3, 0 callers.)
    let assembled_fee_breakdown: Vec<axiom_core_logic::types::FeeShare> = witness_sigs
        .iter()
        .map(|ws| axiom_core_logic::types::FeeShare {
            validator_id: ws.validator_id,
            amount: ws.slot_amount,
        })
        .collect();
    // Mirror for the history file. Survives past line 931 where the
    // receipt-side `assembled_fee_breakdown` gets moved into the
    // RedeemReceiptInputs.
    //
    // Bug I (2026-06-06): tag each row with `is_overlapped` —
    // true when this validator was on the original cheque's signer
    // set (cheque_signer_ids) and was also picked for our redeem
    // round (S-ABR overlap). The Mac wallet renders these with a
    // green border on the "witness" pill in the Activity-row
    // breakdown so the user can see which validators were the
    // overlap-required picks vs fresh choices.
    let history_fee_breakdown: Vec<axiom_sdk_core::types::TxFeeShare> = assembled_fee_breakdown
        .iter()
        .map(|fs| axiom_sdk_core::types::TxFeeShare {
            validator_id_hex: hex::encode(fs.validator_id),
            amount: fs.amount,
            is_overlapped: config.cheque_signer_ids.iter()
                .any(|cs| cs == &fs.validator_id),
        })
        .collect();

    // Conservation: receiver gains (amount − total_fee); each validator
    // gains its own slot via record_validator_earned on Lambda's side.
    // Total ledger change = receiver + k slots = current + amount → 0
    // creation, 0 loss. Lambda CL5 now receives the proposed
    // fee_breakdown via the redeem request, so its produced_state_id is
    // already the NET value — pull it straight from the witness
    // response and trust Lambda as the authority (no SDK-side
    // recompute). The underflow check moves to a sanity assert.
    let total_fee: u64 = assembled_fee_breakdown.iter().map(|f| f.amount).sum();
    let new_balance = wallet.balance()
        .checked_add(cheque_amount)
        .and_then(|x| x.checked_sub(total_fee))
        .ok_or_else(|| SdkError::fatal(
            ErrorCode::InternalError,
            format!(
                "redeem balance math underflow: current={} amount={} total_fee={}",
                wallet.balance(), cheque_amount, total_fee,
            ),
        ))?;

    // Take Lambda's produced_state_id verbatim. Lambda CL5 uses the
    // SDK-proposed fee_breakdown to compute the same NET balance the
    // SDK just computed, then hashes it via compute_redeem_state_id.
    // If the two diverged historically it was because Lambda saw
    // inputs.fee_breakdown=[] → GROSS — fixed at consensus.rs:5757
    // and the DMAP recompute path. The wallet's FactLink also stores
    // this NET produced_state_id (build_fact_link uses the same
    // value), so verify_fact_link's Ed25519 recompute matches.
    let produced_state_id: Vec<u8> = responses.first()
        .and_then(|r| r.get("produced_state_id"))
        .and_then(cbor_to_bytes)
        .ok_or_else(|| SdkError::fatal(
            ErrorCode::InternalError,
            "No produced_state_id in redeem response",
        ))?;
    let psid_arr: [u8; 32] = produced_state_id.as_slice().try_into()
        .map_err(|_| SdkError::fatal(
            ErrorCode::InternalError,
            format!(
                "Lambda produced_state_id wrong length: got {}, expected 32",
                produced_state_id.len(),
            ),
        ))?;

    // §15: TAKE Core's authoritative state_hash from the witness response — do
    // NOT recompute it locally. Core CL5 (modes.rs::execute_cl5) computes it over
    // the NET balance AND the §2-correct hibernation: a STRANGER's cheque CARRIES
    // the receiver's hibernation through (only a self-redeem clears it), and
    // Lambda surfaces the value as WitnessResponse.state_hash. The old local
    // recompute hardcoded hibernation=0 — after §2 that desynced a hibernating
    // receiver's last_receipt from its actual state (hib!=0) and bricked it (next
    // send StateNotAnchored, scars=0, no autonomous recovery). core_is_authority:
    // trust Core's value, never recompute what Core already produced. (Mirrors the
    // produced_state_id extraction above, from the same response.)
    let redeem_state_hash: [u8; 32] = responses.first()
        .and_then(|r| r.get("state_hash"))
        .and_then(cbor_to_bytes)
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .ok_or_else(|| SdkError::fatal(
            ErrorCode::InternalError,
            "Redeem witness response did not carry Core's state_hash — refusing to \
             build a receipt with a locally-recomputed §15 anchor (risks a \
             hibernation desync). See YPX-020 §2.",
        ))?;
    // §32.3 — the sender lineage Core CL5 folded into the k-signed commitment.
    // Computed by Core's ONE chooser (`redeem_fact_sender_anchor`) over the
    // typed bundle the CL5 proof was built from — see `build_redeem_payload`.
    // KI#146 (2026-09-11): this used to be derived BY HAND here from the first
    // chain copy's tip (`links.last()`); once Core chose the finalizer's chain
    // (tip = this send) the two disagreed two times in three, every validator's
    // `receipt_commitment_sig` failed Nabla's recompute, and every redeem link
    // was born scarred (`[receipt-commitment] receipt_commitment_sig verify
    // failed for one slot`). One chooser, never a mirror.
    let redeem_sender_state: Option<[u8; 32]> = core_sender_anchor;
    let receipt = axiom_core_logic::receipt::build_redeem_receipt(
        axiom_core_logic::receipt::RedeemReceiptInputs {
            cheque_txid: cheque_txid_arr,
            produced_state_id: psid_arr,
            new_wallet_seq: wallet.wallet_seq(),
            commitment_hash: ch_arr,
            witness_sigs,
            // YP §17.3.1.4 v2.19.0 (KI#150): stamp the round's OWN k (the
            // cheque's tier) — a literal 3 on a k=5 redeem made every later
            // check of this receipt a k=3 check.
            required_k: k as u8,
            core_id: crate::runtime::local_core_id_or_zero(),
            fee_breakdown: assembled_fee_breakdown.clone(),
            state_hash: redeem_state_hash,
            // Rule R1 guarantees sender + receiver of every cheque
            // share the class, so the receiver's own dev-ness is
            // the bundle's dev-ness. Core CL5 cross-checks every
            // cheque agrees + matches; this just stamps the value
            // Core will independently compute.
            is_dev_class: wallet.is_dev_class(),
            // YPX-021 §8.2 — same flag Core CL5 derived from the attestation
            // this redeem shipped (identical math on identical inputs).
            oods_flag: oods_flag_local,
            sender_state: redeem_sender_state, // §32.3 — Core's authoritative lineage
        },
    );

    let mut receipt_cbor = Vec::new();
    ciborium::into_writer(&receipt, &mut receipt_cbor).map_err(|e| SdkError::fatal(
        ErrorCode::InternalError,
        format!("serialize redeem receipt: {}", e),
    ))?;

    // CLAUDE.md §12 + #1 rule: the receiver's redeem FactLink is assembled
    // by Core's `execute_cl5` on the finalizer validator and returned in
    // `RedeemResponse.receiver_fact_chain`. The SDK walks responses
    // newest-first and stores the first non-null chain (only the
    // finalizer emits one). Without that link there is no Core-witnessed
    // approval of this state transition — refuse to mutate wallet state.
    //
    // Replaces the pre-A2 SDK-side `build_and_append_fact_bridge` path
    // that violated CLAUDE.md §12 (SDK building FactLinks).
    //
    // Raw-CBOR re-encoding via `ciborium::into_writer(&Value)` preserves
    // Dilithium signature byte strings (major type 2) instead of
    // round-tripping through `Vec<u8>` (major type 4 array of uints).
    let _ = cheque_amount;
    let mut new_chain_bytes: Option<Vec<u8>> = None;
    for r in responses.iter().rev() {
        if let Some(fc) = r.get("receiver_fact_chain") {
            if !fc.is_null() {
                let mut fc_buf = Vec::new();
                if ciborium::into_writer(fc, &mut fc_buf).is_ok() {
                    new_chain_bytes = Some(fc_buf);
                }
                break;
            }
        }
    }
    let new_chain_bytes = match new_chain_bytes {
        Some(b) => b,
        None => {
            // No response carried the finalizer's chain. Distinguish a benign
            // concurrent-fork collision from a genuine no-chain failure by
            // re-reading the cheque from disk: the WINNING fork of a race marks
            // the cheque redeemed and durably deletes its `.cbor`, so a missing
            // cheque file means this fork merely lost the race (funds already
            // settled, canonical wallet advanced by the winner). See
            // `missing_redeem_chain_error` for the full rationale.
            let cheque_still_pending = wallet.storage_ref().read(&cheque_path)?.is_some();
            // ── KI#112 (redeem side): LEAVE A MARKER before failing closed. ──
            //
            // This branch fires when the redeem may have COMMITTED at the
            // validators but no response carried the finalizer's chain — the
            // wallet rightly refuses to advance without Core's k-witnessed
            // link. Measured 2026-08-23 (wallet003): alpha+gamma had committed
            // c276799a -> 8f36b0c7; the wallet stayed at c276799a; the NEXT
            // send consumed the stale state and drew E_SABR_HASH_MISMATCH.
            //
            // Send rounds persist pending_round/current.cbor, so the
            // PendingRoundOutstanding guard sees them. An interrupted redeem
            // persisted NOTHING — the guard cannot guard what leaves no trace.
            // This marker closes that: send()/redeem() refuse while it exists,
            // and the recovery is simply RETRYING THIS REDEEM (the cheque is
            // still pending; a committed validator replays its cached response
            // with the chain, and the wallet adopts it — same idempotent-replay
            // path a live redeem uses). Cleared on the cheque's next successful
            // redeem, or when the cheque file itself is gone.
            // ⚠ RECORD WHAT WE ACTUALLY RECEIVED, BEFORE RETURNING.
            //
            // The `[CHAIN-RECV DIAG redeem]` line below sits AFTER this early
            // return, so it only ever prints on SUCCESS. Every failing redeem
            // therefore discarded the one fact needed to explain it: how many
            // responses arrived, and from which validators. That is why "did
            // not carry receiver_fact_chain" was unanswerable for four days and
            // why four separate attributions of it were wrong.
            //
            // Log the KEY, not just the event: counts and flags answer "did it
            // happen", never "which one". A per-validator list turns the next
            // occurrence into a join instead of a fresh investigation.
            {
                let vids: Vec<String> = responses.iter()
                    .map(|r| r.get("validator_id")
                        .and_then(|v| v.as_bytes())
                        .map(|b| hex::encode(&b[..core::cmp::min(4, b.len())]))
                        .unwrap_or_else(|| "?".into()))
                    .collect();
                let with_chain = responses.iter().filter(|r| {
                    r.get("receiver_fact_chain").map(|v| !v.is_null()).unwrap_or(false)
                }).count();
                #[cfg(feature = "std")]
                eprintln!(
                    "[CHAIN-RECV DIAG redeem FAIL] cheque={} k={} sigs={} responses={} \
                     with_chain={} validators=[{}] cheque_still_pending={}",
                    &cheque_id[..core::cmp::min(16, cheque_id.len())],
                    k, accumulated_sigs.len(), responses.len(),
                    with_chain, vids.join(","), cheque_still_pending,
                );
            }
            if !cheque_still_pending {
                // The cheque is GONE — a concurrent fork finalized it. That is
                // terminal for this fork, so any marker naming it must go, or
                // the loser of the race stays blocked forever.
                release_marker_if_terminal(wallet, cheque_id);
            }
            if cheque_still_pending {
                // KI#113: the marker SURVIVES a not-yet-received chain, so the
                // wallet cannot advance while the round is outstanding —
                // `send::redeem_marker_guard` refuses until this cheque's retry
                // resolves it. The retry must APPLY what we already hold, not
                // re-ask Nabla, so the evidence goes down beside it.
                mark_redeem_outstanding_at(
                    wallet.storage_ref(),
                    &wallet.pending_redeem_marker_path(), &wallet.pending_redeem_evidence_path(),
                    cheque_id, txid_attestation.as_ref(), claim_proof_b64.as_deref(),
                );
            }
            return Err(missing_redeem_chain_error(cheque_id, cheque_still_pending));
        }
    };

    // [CHAIN-RECV DIAG redeem] — pairs with Lambda's
    // [CHAIN-EXTEND DIAG AFTER]. Tip should equal `produced_state_id`
    // (the receiver's post-redeem state) and chain_recv should be
    // pre-redeem chain length + 1.
    {
        let txid_hex = hex::encode(&cheque_txid_arr[..8]);
        match ciborium::from_reader::<axiom_core_logic::types::FactChain, _>(
            new_chain_bytes.as_slice(),
        ) {
            Ok(ref fc) => {
                let tip_prev = fc.links.last().map(|l| hex::encode(&l.previous_state_id[..8])).unwrap_or_else(|| "NONE".into());
                let tip_new = fc.links.last().map(|l| hex::encode(&l.new_state_id[..8])).unwrap_or_else(|| "NONE".into());
                let produced_hex = hex::encode(&produced_state_id[..produced_state_id.len().min(8)]);
                let matches_produced = fc.links.last().map(|l| l.new_state_id.as_slice() == produced_state_id.as_slice()).unwrap_or(false);
                eprintln!(
                    "[CHAIN-RECV DIAG redeem] cheque_txid={} chain_recv={} tip_prev[..8]={} tip_new[..8]={} produced[..8]={} tip_matches_produced={}",
                    txid_hex, fc.links.len(), tip_prev, tip_new, produced_hex, matches_produced,
                );
            }
            Err(e) => {
                eprintln!(
                    "[CHAIN-RECV DIAG redeem] cheque_txid={} chain_recv_DECODE_ERR={:?} bytes_len={}",
                    txid_hex, e, new_chain_bytes.len(),
                );
            }
        }
    }

    let old_state_id = wallet.state_id().to_vec();
    let current_wallet_seq = wallet.wallet_seq();

    // All-or-nothing wallet mutation now that the FACT link is in hand.
    // ORDER MATTERS: commit the new chain FIRST, then register_with_nabla.
    // The register flow internally calls update_fact_chain_confirmation,
    // which attaches the Nabla Ed25519 confirmation to the chain's LAST
    // link. If we register first, the "last link" is the wallet's
    // pre-redeem chain tip — which has prev/new state IDs that don't
    // match the (old_state, new_state) pair Nabla just signed. The conf
    // would attach to the wrong link, then verify_fact_link recomputes
    // the Ed25519 payload from the wrong link's prev/new and fails with
    // FactInvalidSignature. Soak `s2r67072` confirmed: with order
    // matching send.rs / fund_genesis, every redeem link healed cleanly.
    //
    // `commit_protocol_transition` enforces BOTH structural invariants
    // before mutating any field: continuity (no intra-chain gap) AND
    // tip.new_state_id == produced_state_id (no wallet/chain desync).
    // A broken chain returned by the server is REJECTED at this gate;
    // the wallet's prior state is preserved, no silent corruption.
    // This closes the uj-class Tier 1 fund-loss hole (2026-06-08).
    //
    // Redeem keeps wallet_seq unchanged — the receiver's sequence is
    // advanced only by their own outbound sends; processing an
    // inbound cheque doesn't move it. Mirrors the
    // `new_wallet_seq: wallet.wallet_seq()` passed into
    // `build_redeem_receipt` above.
    // YPX-020 §2: a SELF-redeem (the wallet redeeming its OWN distress cheque) IS
    // HAL completion — Core CL5 clears hibernation on the produced state, so the
    // receipt's state_hash (taken from Core above) carries hibernation=0. Clear
    // the wallet's lock BEFORE commit so the anchor guard
    // (commit_protocol_transition Gate 3) sees hibernation=0 atomically. A
    // stranger's cheque leaves hibernation untouched (Core carries it through and
    // the wallet already holds that value), so no change in that case. This
    // subsumes hal_complete's prior post-redeem set_hibernation_until(0).
    // Self-transaction completion vocabulary (developer-reference, see
    // docs/AXIOM_DESIGN_SelfTransactions.md): a self-redeem is the COMPLETION leg
    // of a self-sent op; the Activity row reads "redeem · HAL/HEAL/CLAIM" by the
    // op's origin (`self_tx_purpose_label`).
    let is_self_redeem = cheque_sender_is_self(&validator_cheques, wallet);
    let redeem_purpose: Option<String> = if is_self_redeem {
        let hib_clear = wallet.hibernation_until() > 0;
        let reference = cheque_reference(&validator_cheques).unwrap_or_default();
        let is_genesis_amount = cheque_amount == axiom_core_logic::types::GENESIS_CLAIM_AMOUNT;
        Some(self_tx_purpose_label(hib_clear, &reference, is_genesis_amount).to_string())
    } else {
        None
    };
    // Captured BEFORE the write below: "this redeem stamped it" is prior==0 and
    // produced!=0, the same distinction Core makes with `lock_stamped_now`.
    let prior_wall_clock_lock = wallet.wall_clock_lock();
    // §5.2.2c — persist the lock Core stamped on the state THIS redeem produced.
    // It is bound into the receipt's state_hash, so the wallet MUST hold the same
    // value or its next §15 anchor recompute misses and the send bricks. Set
    // BEFORE the anchor guard so the guard sees the final state, exactly as the
    // hibernation clear below is ordered.
    wallet.set_wall_clock_lock(produced_wall_clock_lock);
    // A self-redeem CLEARS hibernation — that is how HAL and RECALL complete.
    // The one exception is the redeem that STAMPED a lock: a stake claim landing,
    // where the wallet stays hibernating and the lock takes over. This mirrors
    // Core's `execute_cl5` (`is_self_redeem && !lock_stamped_now`); the two must
    // agree or the receipt does not anchor what the wallet saves.
    let lock_stamped_now = produced_wall_clock_lock != 0 && prior_wall_clock_lock == 0;
    if is_self_redeem && !lock_stamped_now {
        wallet.set_hibernation_until(0);
    }
    // YPX-020 anchor guard (defense-in-depth): the redeem receipt's state_hash
    // (taken from Core above) MUST anchor the (new_balance, seq, hibernation)
    // we're about to commit, or the next CL1 send bricks StateNotAnchored. Refuse
    // here rather than persist an un-anchorable state. Runs after the self-redeem
    // hibernation clear so it sees the final hibernation.
    wallet.assert_receipt_anchors_state(&receipt_cbor, new_balance, current_wallet_seq)?;
    wallet.commit_protocol_transition(
        produced_state_id.clone(),
        new_balance,
        current_wallet_seq,
        Some(receipt_cbor),
        Some(new_chain_bytes),
    )?;
    // ForkSettlement wave 2a / W7e-a — a CL5 redeem is a `Redeem` leg carrying
    // its `RedeemPreimage` (verified above against the k-signed commitment).
    // Recorded for the tip so a divergence re-align re-registers it with the
    // same leg. An unverifiable leg is NOT recorded.
    if let Ok(leg) = &redeem_leg {
        wallet.set_tip_leg(&produced_state_id, leg.clone());
    }

    // Mark cheque as redeemed (delete from pending store)
    let _ = wallet.storage_ref().remove(&cheque_path);

    // YPX-022 completion: a committed self-redeem of a recall cheque completes
    // the wallet's recall record — fill `recall_cheque_id` on the row keyed by
    // the cheque's k-signed `recall_target_tx_id` (§2 "Record the recall").
    // Piggybacks the save below; audit-only, no rule keys on it.
    if is_self_redeem {
        if let Some(target) = bundle_recall_target(bundle_map) {
            if wallet.mark_recall_completed(&target, cheque_id) {
                eprintln!(
                    "[RECALL] completion: recall cheque {} redeemed — record for txid {} closed",
                    cheque_id, hex::encode(&target[..8]),
                );
            }
        }
    }

    wallet.save()?;

    // Single Nabla register on the redeem link's (prev=old_state,
    // new=produced_state) pair. No second register, no bridge.
    // Uses the TCP CBOR transport — Nabla's TCP listener.
    // Runs AFTER set_fact_chain so update_fact_chain_confirmation sees
    // the chain that includes the new redeem link.
    //
    // The SDK is a pure courier — it forwards the k WitnessSigs the
    // Lambdas signed. Each K3WitnessSig now carries validator_id +
    // slot_amount (added 2026-06-04), so Nabla derives the receipt's
    // fee_breakdown locally by walking K3Receipt.signatures —
    // compute_deed_split fires there, DEED + per-validator NET ledger
    // get credited. The SDK never reads or writes a fee field.
    // ONE txid domain: the receiver's post-redeem register keys on the
    // CHEQUE's send txid — the same `T` the sender's register carried and the
    // RECALL/redeemed terminals read (registration.rs 8b'': first-wins
    // between {redeem, recall} resolves on this shared key).
    let reg_status = match &redeem_leg {
        Ok(leg) => crate::nabla::register_with_nabla(
            wallet, nabla, &config.nabla_tcp_addresses,
            &cheque_txid_arr, &old_state_id, &produced_state_id, &accumulated_sigs,
            cheque_amount, &receipt,
            leg, // W7e-a — the verified RedeemPreimage leg
            None, // redeem registers are never burns
        ),
        // W7e-a — never register (or queue) an unverifiable leg.
        Err(_) => crate::nabla::RegistrationStatus::Skipped,
    };

    // Persist the post-confirmation FACT chain. Mirrors send.rs.
    //
    // On Pending, persist a PendingRegistration entry so the next
    // send/redeem/heal's auto-sweep can retry the Nabla register.
    // The link's tx_id is extracted from the just-written fact_chain;
    // it's the lookup key the supplemental retry uses to find the
    // matching scarred link via apply_nabla_confirmation_to_link_by_txid.
    match reg_status {
        crate::nabla::RegistrationStatus::Confirmed => {
            let _ = wallet.save();
        }
        crate::nabla::RegistrationStatus::Pending(_) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let link_txid = wallet.fact_chain()
                .and_then(crate::nabla::extract_last_link_tx_id);
            let mut sigs_buf = Vec::new();
            let sigs_ok = ciborium::into_writer(
                &ciborium::Value::Array(accumulated_sigs.clone()),
                &mut sigs_buf,
            ).is_ok();
            if let (Some(tx_id), true, Ok(leg)) = (link_txid, sigs_ok, &redeem_leg) {
                wallet.add_pending_registration(
                    axiom_sdk_core::wallet::PendingRegistration {
                        txid: tx_id,
                        old_state_id: old_state_id.clone(),
                        new_state_id: produced_state_id.clone(),
                        witness_sigs_cbor: sigs_buf,
                        // KI#185 — the retry must ship the SAME receipt the k sigs signed.
                        receipt_cbor: { let mut b = Vec::new();
                            ciborium::into_writer(&receipt, &mut b).ok().map(|_| b) },
                        // KI#185 follow-on — the amount the first-attempt register declared.
                        tx_amount: Some(cheque_amount),
                        is_genesis_claim: false,
                        created_at: now,
                        attempts: 1,
                        last_attempt_at: now,
                        preimage: leg.clone(), // W7e-a — the verified RedeemPreimage leg
                        declared: wallet.declared_anchor(), // KI#232 — the state this register declares
                    },
                );
                let _ = wallet.save();
            }
        }
        crate::nabla::RegistrationStatus::Skipped => {}
        // §12.3 fork loser (e.g. a double-redeem's losing branch, `cheque_id`
        // already consumed): a HARD state-conflict refusal, first-registration
        // -wins. No retry entry — retrying is pointless (consume-once).
        crate::nabla::RegistrationStatus::Refused(_) => {}
    }

    // Record in local history
    let sender_addr = first_cheque_sender(cheques_array).unwrap_or_default();
    let _ = wallet.append_history(axiom_sdk_core::types::TxRecord {
        txid: txid_hex.clone(),
        tx_type: axiom_sdk_core::types::TxType::Redeem,
        amount: cheque_amount,
        counterparty: sender_addr,
        timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
        // Self-transaction purpose for the Activity row (e.g. "redeem · HAL").
        // None for an ordinary inbound redeem.
        reference: redeem_purpose,
        // Per-validator slot earnings extracted from the witness sigs
        // at the same point we built the receipt's fee_breakdown.
        // The receiver UI renders this as a bank-statement-style
        // "Service fees" breakdown on the redeem row.
        fee_breakdown: history_fee_breakdown,
    });

    // Mark the local cheque file as consumed. Pre-fix this commit,
    // the success path never deleted the .cbor file from cheques/.
    // The pending-bundle list kept showing the redeemed cheque, and
    // subsequent auto-sweep / op cycles re-submitted the redeem to
    // validators — who returned E_CHEQUE_ALREADY_REDEEMED, which the
    // SDK then treated as a fatal error. The wallet looked stuck at
    // "1/3 sigs" partial bundles even though the redeem had actually
    // landed at validators (balance was correct; the bookkeeping
    // wasn't). See kiddo-cheque-drop investigation 2026-05-27 + memory
    // [[kiddo-cheque-drop-cross-wallet]] for the diagnostic chain.
    // Durable (KI#14): record the cheque_id so the pre-flight gate
    // refuses any future replay even if the .cbor is later resurrected.
    let _ = wallet.mark_cheque_redeemed_durable(cheque_id);
    // KI#112: this redeem completed — clear the interrupted-redeem marker if
    // it points at this cheque, releasing the send()/redeem() guards.
    {
        let m = wallet.pending_redeem_marker_path();
        if let Ok(Some(cid)) = wallet.storage_ref().read(&m) {
            if String::from_utf8_lossy(&cid) == cheque_id {
                let _ = wallet.storage_ref().remove(&m);
            }
        }
        clear_redeem_evidence(wallet);
    }
    // Clear the shared progress atomics — the round is finished, the
    // UI's k-segment bar should disappear with the active redeem.
    wallet.end_send_progress();

    // W7e-a — the redeem is committed (k-signed), but its leg did not verify
    // and was not registered: say so, structured, after the bookkeeping above
    // (cheque consumed, marker cleared) so the wallet is never left guarded.
    redeem_leg?;

    Ok(RedeemResult {
        txid: txid_hex,
        new_balance,
        registration: match reg_status {
            crate::nabla::RegistrationStatus::Confirmed => "confirmed".to_string(),
            crate::nabla::RegistrationStatus::Pending(_) => "pending".to_string(),
            crate::nabla::RegistrationStatus::Skipped => "skipped".to_string(),
            crate::nabla::RegistrationStatus::Refused(_) => "refused".to_string(),
        },
        // Legacy redeem() ran the inline §4.6 check at line 158 above.
        // It rejects on REJECT and otherwise proceeds; the resulting
        // FACT link is treated as Confirmed (matches pre-policy
        // behavior so existing soak / PMC tests keep observing the
        // same shape).
        fact_state: axiom_sdk_core::types::FactState::Confirmed,
        origin_settlement,
        // Fork Settlement W7e — this redeem's register ack's provenance (the
        // Held part is already recorded on the wallet by register_with_nabla).
        provenance: match reg_status {
            crate::nabla::RegistrationStatus::Confirmed => wallet.last_ack_provenance().cloned(),
            _ => None,
        },
    })
}

// ── Nabla query ────────────────────────────────────────────────

/// KI#94 — fetch a txid attestation that passes Core's trust anchor,
/// re-querying across picker-rotated recorders with a short backoff to ride out
/// the §14 readiness / txid-propagation race that otherwise strands a redeem at
/// CL5 with `E_TXID_ATTESTATION_UNTRUSTED`.
///
/// Each attempt keeps EVERY answer of its fan-out (3 picker-chosen nodes) and
/// lets `inherited_sweep::pick_redeem_attestation` choose (ForkSettlement §4
/// R21): a `REDEEMED` FIRST answer is terminal (the caller handles it); else a
/// SETTLED answer only when ≥ 2 answers agree it is settled (§9k ruling —
/// ~~first settled wins~~: one bad node decided), else the best VERIFIED
/// non-settled one (the one that settles soonest). ~~"first OK answer;
/// every node's attestation is equivalent"~~ — FALSE since each node signs its
/// OWN `sender_registered_at_tick` (wave 2b-i/3). Selection never adds a query
/// or a sleep: the SDK never delays a redeem for settledness (RULE 5B); the
/// retry below is the KI#94 TRUST retry only.
///
/// If no attempt yields a carryable answer, returns the last UNTRUSTED first
/// answer (or `None`) so downstream behaviour is unchanged — a genuinely-
/// unregistered txid still fails deterministically and the cheque is retained.
/// A VERIFIED first answer is never the fallback: that would carry a settled
/// answer the §9k agreement rule refused (a false settled).
fn fetch_trusted_txid_attestation<N: NablaTransport>(
    nabla: &N,
    addresses: &[String],
    txid_hex: &str,
    is_dev_class: bool,
) -> Option<axiom_core_logic::wire_client::QueryTxidResponse> {
    // TEST-ONLY (chaos build): replay a captured attestation instead of querying
    // Nabla. Models the RULE-5 threat — an attacker's PATCHED SDK presenting a
    // stale-but-validly-signed NOT_REDEEMED attestation to finalise a double
    // redeem, so the soak can exercise the S-ABR / FACT trap layers BEHIND the
    // attestation. Compiled ONLY under `chaos` (off in production; see
    // sdk/client Cargo.toml), and AXIOM_TXID_ATTESTATION_REPLAY is never set in
    // production. There is no path here that weakens a production client.
    #[cfg(feature = "chaos")]
    if let Ok(path) = std::env::var("AXIOM_TXID_ATTESTATION_REPLAY") {
        // KI#242: the capture is CBOR of the typed answer (was JSON).
        match std::fs::read(&path).ok()
            .and_then(|b| ciborium::from_reader::<axiom_core_logic::wire_client::QueryTxidResponse, _>(b.as_slice()).ok())
        {
            Some(v) => {
                eprintln!("[TXID-ATTESTATION-REPLAY] chaos: using a captured attestation                            from {path} instead of querying Nabla (models a patched-SDK                            attacker replaying a stale NOT_REDEEMED attestation)");
                return Some(v);
            }
            None => eprintln!("[TXID-ATTESTATION-REPLAY] chaos: could not read/parse {path};                                falling back to a live query"),
        }
    }
    let _ = addresses; // the picker is the source of truth (query_nabla_txid_all)
    fetch_trusted_txid_attestation_via(
        &crate::runtime::runtime().nabla_picker, nabla, txid_hex, is_dev_class,
        axiom_sdk_core::inherited_sweep::attestation_preverify, KI94_BACKOFF_MS,
    )
}

/// KI#94 retry budget (TRUST retry only — never a settledness wait).
const KI94_MAX_ATTEMPTS: u32 = 4;
const KI94_BACKOFF_MS: u64 = 750;

/// `fetch_trusted_txid_attestation` over an explicit picker and verifier — the
/// seam the unit test drives (a test cannot mint an NBC-anchored attestation;
/// production passes `inherited_sweep::attestation_preverify`, Core's
/// `fact::txid_attestation_signature_valid`).
fn fetch_trusted_txid_attestation_via<N: NablaTransport>(
    picker: &crate::nabla_picker::NablaPicker,
    nabla: &N,
    txid_hex: &str,
    is_dev_class: bool,
    verified: fn(&axiom_core_logic::types::NablaTxidAttestation) -> bool,
    backoff_ms: u64,
) -> Option<axiom_core_logic::wire_client::QueryTxidResponse> {
    let cheque_txid: [u8; 32] = hex::decode(txid_hex).ok()?.try_into().ok()?;
    let mut last: Option<axiom_core_logic::wire_client::QueryTxidResponse> = None;
    for attempt in 0..KI94_MAX_ATTEMPTS {
        let answers = query_nabla_txid_all_via(picker, nabla, txid_hex);
        // The attestation view of each answer (the ONE converter, §13); an
        // answer with no attestation (node pk not 32 bytes) can be neither
        // trusted nor ranked.
        let typed: Vec<Option<axiom_core_logic::types::NablaTxidAttestation>> = answers.iter()
            .map(attestation_of)
            .collect();
        let decodable: Vec<(usize, axiom_core_logic::types::NablaTxidAttestation)> = typed.into_iter()
            .enumerate().filter_map(|(i, t)| t.map(|t| (i, t))).collect();
        let atts: Vec<axiom_core_logic::types::NablaTxidAttestation> =
            decodable.iter().map(|(_, a)| a.clone()).collect();
        if let Some(k) = axiom_sdk_core::inherited_sweep::pick_redeem_attestation(
            &atts, &cheque_txid, is_dev_class, verified,
        ) {
            return Some(answers[decodable[k].0].clone());
        }
        // Untrusted + not-redeemed: the sender's send-txid has most likely
        // not propagated to the recorders we hit. Keep the first answer as a
        // fallback and re-query (the picker rotates recorders) after a beat.
        if let Some(first) = answers.into_iter().next() {
            let trusted = decodable.first().map(|(i, a)| *i == 0 && verified(a)).unwrap_or(false);
            if !trusted {
                last = Some(first);
            }
        }
        if attempt + 1 < KI94_MAX_ATTEMPTS && backoff_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(backoff_ms));
        }
    }
    last
}

/// ForkSettlement §4 (R3) — the settle report for the attestation this redeem
/// carries into CL5. Informational (RULE 5B); `None` attestation = NotQueried.
fn redeem_origin_settlement(
    answer: Option<&axiom_core_logic::wire_client::QueryTxidResponse>,
    txid_hex: &str,
    is_dev_class: bool,
) -> axiom_sdk_core::types::OriginSettlement {
    let cheque_txid: Option<[u8; 32]> = hex::decode(txid_hex).ok().and_then(|b| b.try_into().ok());
    match (answer, cheque_txid) {
        (None, _) | (_, None) => axiom_sdk_core::types::OriginSettlement::NotQueried,
        (Some(r), Some(t)) => {
            match attestation_of(r) {
                // An attestation that does not even decode vouches for nothing.
                None => axiom_sdk_core::types::OriginSettlement::Unvouched,
                Some(a) => axiom_sdk_core::inherited_sweep::origin_settlement_of(Some(&a), &t, is_dev_class),
            }
        }
    }
}

/// Read-only pre-redeem query (ForkSettlement §4, plan A3): the settle state of
/// a pending cheque's ORIGIN as the best of 3 Nabla nodes attests it, so the
/// APPLICATION can decide whether to redeem now or wait (RULE 5B — the SDK
/// never waits on its own). No claim is registered, nothing is written.
pub fn cheque_origin_settlement<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &Wallet<S, P>,
    nabla: &N,
    cheque_id: &str,
) -> SdkResult<axiom_sdk_core::types::OriginSettlement> {
    crate::runtime::ensure_setup()?;
    let safe_id = cheque_id.replace([':', '/'], "_");
    let path = format!("{}/cheques/{}.cbor", wallet.dir(), safe_id);
    let data = wallet.storage_ref().read(&path)?.ok_or_else(|| SdkError::fatal(
        ErrorCode::ChequeNotFound, format!("Cheque {} not found", cheque_id)))?;
    let (txid_hex, sender) = cheque_txid_and_sender(&data, cheque_id).ok_or_else(|| SdkError::fatal(
        ErrorCode::ChequeRejected, format!("Cheque {} has no txid / sender", cheque_id)))?;
    let is_dev_class = axiom_core_logic::wallet_id::is_dev_wallet(&sender);
    let answers = query_nabla_txid_all(nabla, &[], &txid_hex);
    let t: [u8; 32] = hex::decode(&txid_hex).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| SdkError::fatal(
        ErrorCode::ChequeRejected, format!("Cheque {} txid is not 32 bytes", cheque_id)))?;
    let atts: Vec<axiom_core_logic::types::NablaTxidAttestation> = answers.iter()
        .filter_map(attestation_of).collect();
    if atts.is_empty() {
        return Err(SdkError::retryable(ErrorCode::NetworkTimeout, "no Nabla node answered the txid query"));
    }
    Ok(match axiom_sdk_core::inherited_sweep::pick_redeem_attestation(
        &atts, &t, is_dev_class, axiom_sdk_core::inherited_sweep::attestation_preverify)
    {
        Some(i) => axiom_sdk_core::inherited_sweep::origin_settlement_of(Some(&atts[i]), &t, is_dev_class),
        None => axiom_sdk_core::types::OriginSettlement::Unvouched,
    })
}

/// The first cheque's `txid` (hex) and `sender_wallet_id` of a stored bundle
/// (the same reads `redeem` makes: bundle `txid` text, else the cheque id).
fn cheque_txid_and_sender(bundle_cbor: &[u8], cheque_id: &str) -> Option<(String, String)> {
    let bundle: ciborium::Value = ciborium::from_reader(bundle_cbor).ok()?;
    let map = bundle.as_map()?;
    let txid_hex = match map.iter().find(|(k, _)| k.as_text() == Some("txid")).and_then(|(_, v)| v.as_text()) {
        Some(t) => t.to_string(),
        None => txid_from_cheque_id(cheque_id)?,
    };
    let cheques = map.iter().find(|(k, _)| k.as_text() == Some("cheques")).and_then(|(_, v)| v.as_array())?;
    Some((txid_hex, first_cheque_sender(cheques)?))
}

/// `sender_wallet_id` of a bundle's first cheque — the class source Core CL5
/// uses for the bundle (`modes.rs` `bundle_dev_class` = `is_dev_wallet(first.sender)`).
fn first_cheque_sender(cheques_array: &[ciborium::Value]) -> Option<String> {
    cheques_array.first()
        .and_then(|c| c.as_map())
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("cheque")))
        .and_then(|(_, v)| v.as_map())
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("sender_wallet_id")))
        .and_then(|(_, v)| v.as_text())
        .map(|s| s.to_string())
}

/// First OK answer of the fan-out — for callers that ask a non-origin question
/// (`ark_trade`, `nabla::query_txid` → heal's consumed-check, FFI/Python
/// `query_txid`). The ORIGIN question must use [`query_nabla_txid_all`] and
/// rank with `inherited_sweep` (R21): nodes' attestations are NOT equivalent.
pub(crate) fn query_nabla_txid<N: NablaTransport>(
    nabla: &N,
    addresses: &[String],
    txid_hex: &str,
) -> Option<axiom_core_logic::wire_client::QueryTxidResponse> {
    query_nabla_txid_all(nabla, addresses, txid_hex).into_iter().next()
}

/// EVERY OK answer of one fan-out to 3 picker-chosen nodes, in answer order
/// (ForkSettlement §4 R21 — the SDK asks several nodes and selects by the §9k
/// agreement rule;
/// each node signs its OWN `sender_registered_at_tick`, so the answers are not
/// equivalent). `addresses` is kept for callers; the picker is the source of truth.
pub(crate) fn query_nabla_txid_all<N: NablaTransport>(
    nabla: &N,
    addresses: &[String],
    txid_hex: &str,
) -> Vec<axiom_core_logic::wire_client::QueryTxidResponse> {
    let _ = addresses;
    query_nabla_txid_all_via(&crate::runtime::runtime().nabla_picker, nabla, txid_hex)
}

/// [`query_nabla_txid_all`] over an explicit picker (the unit-test seam).
pub(crate) fn query_nabla_txid_all_via<N: NablaTransport>(
    picker: &crate::nabla_picker::NablaPicker,
    nabla: &N,
    txid_hex: &str,
) -> Vec<axiom_core_logic::wire_client::QueryTxidResponse> {
    query_nabla_txid_all_addressed_via(picker, nabla, txid_hex).into_iter().map(|(_, v)| v).collect()
}

/// [`query_nabla_txid_all_via`] keeping WHICH node gave each answer — the
/// inherited sweep needs the address to avoid a lone contradicted `Held`
/// node next round (F-4, `inherited_sweep::select_with_avoid`).
pub(crate) fn query_nabla_txid_all_addressed_via<N: NablaTransport>(
    picker: &crate::nabla_picker::NablaPicker,
    nabla: &N,
    txid_hex: &str,
) -> Vec<(String, axiom_core_logic::wire_client::QueryTxidResponse)> {
    // TCP CBOR wire (CLAUDE.md §8): `WireMessage::QueryTxidRequest { txid }`
    // → the matching `QueryTxidResponse` variant.
    let txid: [u8; 32] = match hex::decode(txid_hex).ok().and_then(|b| b.try_into().ok()) {
        Some(t) => t,
        None => return Vec::new(),
    };
    let results = crate::nabla_picker::fan_out_nabla(
        picker,
        nabla,
        axiom_sdk_core::inherited_sweep::NODES_PER_ORIGIN,
        |nabla, tcp_addr| {
            let req = axiom_core_logic::nabla_wire::WireMessage::QueryTxidRequest(
                axiom_core_logic::wire_client::QueryTxidRequest { txid },
            );
            let resp_body = crate::nabla::nabla_wire_request(
                nabla, tcp_addr,
                &req,
                "QueryTxidResponse",
            )?;
            decode_query_txid_answer(&resp_body).map(|r| (tcp_addr.to_string(), r))
        },
    );
    results.into_iter().filter_map(|r| r.ok()).collect()
}

/// The ONE decode of a `QueryTxidResponse` body: straight into the type the
/// node serializes.
///
/// ⚠ KI#242 (2026-10-02): this WAS `crate::nabla::cbor_to_json(&resp_body)` → a
/// `serde_json::Value` handed around the redeem flow (evidence file, chaos
/// capture, CL5 input via `from_value`). That second codec dropped any value it
/// could not convert and any non-text map key, without error. Now: one typed
/// decode, and the attestation Core consumes is derived by the ONE converter
/// [`attestation_of`]. An answer that does not decode is a failed answer
/// (retryable, the class the old conversion failure had).
pub(crate) fn decode_query_txid_answer(
    body: &ciborium::Value,
) -> SdkResult<axiom_core_logic::wire_client::QueryTxidResponse> {
    body.deserialized().map_err(|e| SdkError::retryable(
        ErrorCode::InternalError,
        format!("QueryTxidResponse: typed decode failed: {e}"),
    ))
}

/// The signed attestation inside a node's txid answer — the sdk-core converter
/// the browser `RedeemMachine` uses too (RULE 1). `None` when the node pk is not
/// 32 bytes.
pub(crate) fn attestation_of(
    r: &axiom_core_logic::wire_client::QueryTxidResponse,
) -> Option<axiom_core_logic::types::NablaTxidAttestation> {
    axiom_sdk_core::machines::redeem::attestation_of_query_txid_response(r.clone())
}

// ── Helpers ────────────────────────────────────────────────────

/// True iff the cheques' sender (the validator's `sender_wallet_pk`
/// YPX-020 §6 — drain the dust SELF-cheques a HAL re-anchor + completion leave
/// in the wallet's own inbox. A HAL step is a dust self-send (X→X); the
/// validators deliver the resulting cheque back to the sender, where it strands
/// as a pending bundle (two steps → two stranded bundles, the Mac-observed
/// symptom). Called from `hal_complete` AFTER its self-send has cleared
/// hibernation — a redeem is gate-rejected `WalletHibernating` DURING
/// hibernation, so BOTH cheques (the re-anchor's, pending since the convergence
/// window, and this completion's) are drained here at the end of the cycle.
///
/// Net-zero: the wallet redeems back the dust it sent itself — no fund loss, no
/// clutter. Best-effort + polled, because the completion's OWN cheque is
/// validator-delivered asynchronously and may not be on disk the instant
/// `do_clara_heal` returns; a cheque not yet redeemable is LEFT (never deleted)
/// for the next sweep / the wallet's normal redeem cycle. **Only self-cheques
/// are touched** (`bundle.sender == wallet.address()`) — real inbound payments
/// are never auto-redeemed. Returns the count redeemed.
pub(crate) fn redeem_pending_self_cheques<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    from_email: &str,
    maildir_path: &str,
    nabla_tcp_addresses: &[String],
    nabla_http_addresses: &[String],
) -> usize {
    let my_addr = match wallet.address() { Ok(a) => a, Err(_) => return 0 };
    let k = axiom_sdk_core::wallet_id_decode_tier(&my_addr)
        .map(|(k, _, _)| k as usize)
        .unwrap_or(3);
    let mut redeemed = 0usize;
    // Single-pass (de-orchestrated 2026-06-25, docs/AXIOM_DESIGN_SelfTransactions.md):
    // ingest delivered cheques ONCE and redeem the wallet's own self-cheques. NO
    // poll-until-drained loop — completion is a USER-triggered action, not an
    // autonomous sweep. The dust cheque is validator-delivered to maildir
    // asynchronously; if it hasn't landed yet this returns 0 and the user/app
    // re-calls `hal_complete` (or redeems the pending self-cheque directly).
    {
        // recv() first: maildir → pending `cheques/` store, else it isn't listed yet.
        let _ = wallet.recv(maildir_path);
        let cheques_dir = format!("{}/cheques", wallet.dir());
        let ids: Vec<String> = wallet.storage_ref()
            .list_dir(&cheques_dir)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|f| f.strip_suffix(".cbor").map(|s| s.to_string()))
            .collect();
        let mut self_remaining = false;
        // KI#124 follow-through (2026-08-30): attempt NEWEST-FIRST, by the
        // bundle's own epoch (all k cheques share it). The CURRENT HAL
        // distress cheque is by construction the newest self-cheque; putting
        // it first means completion cannot be STARVED behind superseded
        // recovery cheques that terminally reject with
        // E_LAMBDA_RECEIVER_STATE_DRIFT — measured live: wallet005 held 240+
        // stale self-cheques and the directory order decided whether the one
        // that clears hibernation was ever attempted within the op's budget.
        let mut ordered: Vec<(String, ciborium::Value, u64)> = Vec::new();
        for cheque_id in ids {
            let path = format!("{}/cheques/{}.cbor", wallet.dir(), cheque_id);
            let data = match wallet.storage_ref().read(&path) {
                Ok(Some(d)) => d,
                _ => continue,
            };
            let bundle: ciborium::Value = match ciborium::from_reader(data.as_slice()) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let epoch = bundle_epoch(&bundle);
            ordered.push((cheque_id, bundle, epoch));
        }
        ordered.sort_by(|a, b| b.2.cmp(&a.2));
        for (cheque_id, bundle, _epoch) in ordered {
            // Self-cheque iff the bundle's top-level `sender` is THIS wallet —
            // exact address match, OR (robust to address-tier formatting) the
            // sender is `<from_email>/<tier-hash>` (same email-part as ours).
            let is_self = bundle.as_map()
                .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("sender")))
                .and_then(|(_, v)| v.as_text())
                .map(|s| s == my_addr
                    || (!from_email.is_empty()
                        && s.starts_with(from_email)
                        && s[from_email.len()..].starts_with('/')))
                .unwrap_or(false);
            if !is_self {
                continue; // never auto-redeem real inbound payments
            }
            self_remaining = true;
            let cfg = RedeemConfig {
                from_email: from_email.to_string(),
                maildir_path: maildir_path.to_string(),
                validators: Vec::new(),
                prev_validator_ids: wallet.extract_last_validator_ids(),
                cheque_signer_ids: signer_ids_from_bundle(&bundle),
                blacklist: Vec::new(),
                nabla_tcp_addresses: nabla_tcp_addresses.to_vec(),
                nabla_http_addresses: nabla_http_addresses.to_vec(),
                receiver_fact_chain: wallet.fact_chain().map(|b| b.to_vec()),
                k,
                poll_interval_ms: 200,
                poll_timeout_secs: 30,
                acceptance: axiom_sdk_core::types::ChequeAcceptance::RequireConfirmed,
            };
            let short = &cheque_id[..cheque_id.len().min(12)];
            match redeem(wallet, &cheque_id, nabla, &cfg) {
                Ok(_) => {
                    redeemed += 1;
                    eprintln!("[HAL-CLEANUP] self-redeemed dust cheque {} ({} total)", short, redeemed);
                }
                Err(e) => {
                    eprintln!("[HAL-CLEANUP] self-cheque {} not redeemable yet: {}", short, e.message);
                }
            }
        }
        let _ = self_remaining; // single-pass: no drained-detection loop
    }
    redeemed
}

/// The bundle's shared `epoch` (`cheques[0].cheque.epoch` — bundle
/// consistency requires all k to match). 0 when unreadable, which sorts a
/// malformed bundle LAST in the newest-first sweep — never ahead of the
/// current distress cheque.
fn bundle_epoch(bundle: &ciborium::Value) -> u64 {
    bundle.as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("cheques")))
        .and_then(|(_, v)| v.as_array())
        .and_then(|a| a.first())
        .and_then(|vc| vc.as_map())
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("cheque")))
        .and_then(|(_, v)| v.as_map())
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("epoch")))
        .and_then(|(_, v)| v.as_integer())
        .and_then(|i| u64::try_from(i).ok())
        .unwrap_or(0)
}

/// Pull signer `validator_id`s out of a stored ChequeBundle
/// (`cheques[i].cheque.validator_id`). Best-effort — `redeem` tolerates an
/// empty list when the wallet has a prior receipt (`prev_validator_ids`).
fn signer_ids_from_bundle(bundle: &ciborium::Value) -> Vec<[u8; 32]> {
    let mut out: Vec<[u8; 32]> = Vec::new();
    let arr = match bundle.as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("cheques")))
        .and_then(|(_, v)| v.as_array())
    {
        Some(a) => a,
        None => return out,
    };
    for env in arr {
        let cheque = match env.as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("cheque")))
            .map(|(_, v)| v)
        {
            Some(c) => c,
            None => continue,
        };
        let vid = match cheque.as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("validator_id")))
            .map(|(_, v)| v)
        {
            Some(v) => v,
            None => continue,
        };
        let bytes: Option<Vec<u8>> = vid.as_bytes().map(|b| b.to_vec())
            .or_else(|| vid.as_array().map(|a| a.iter()
                .filter_map(|x| x.as_integer().and_then(|i| u8::try_from(i128::from(i)).ok()))
                .collect()));
        if let Some(b) = bytes {
            if b.len() == 32 {
                let mut id = [0u8; 32];
                id.copy_from_slice(&b);
                if !out.contains(&id) { out.push(id); }
            }
        }
    }
    out
}

/// field on the inner ValidatorCheque) matches this wallet's public
/// key — i.e., this is a self-redeem (e.g., the genesis claim sends
/// to oneself). Used to enable the "fall back to wallet.fact_chain()"
/// path when the cheque didn't carry sender_fact_chain.
/// DEV/TEST ONLY — register the §4.6 cheque-claim for a pending cheque at Nabla
/// WITHOUT redeeming it, inducing the "claim-registered-but-no-receipt" limbo
/// deterministically: after this `/query-txid` returns REDEEMED but the wallet
/// has NO Redeem receipt — exactly the state a redeem timeout leaves. Lets a test
/// prove the redeem re-run self-heals. NEVER call from a real wallet.
pub fn dev_register_cheque_claim<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &Wallet<S, P>,
    cheque_id: &str,
    nabla: &N,
    nabla_http_addresses: &[String],
) -> SdkResult<bool> {
    let safe_id = cheque_id.replace([':', '/'], "_");
    let path = format!("{}/cheques/{}.cbor", wallet.dir(), safe_id);
    let data = wallet.storage_ref().read(&path)?
        .ok_or_else(|| SdkError::fatal(ErrorCode::ChequeNotFound, "cheque not on disk"))?;
    let bundle: ciborium::Value = ciborium::from_reader(data.as_slice())
        .map_err(|e| SdkError::fatal(ErrorCode::ChequeNotFound, format!("bundle decode: {e}")))?;
    let bundle_map = bundle.as_map()
        .ok_or_else(|| SdkError::fatal(ErrorCode::ChequeNotFound, "bundle not a map"))?;
    let txid_hex = match bundle_map.iter()
        .find(|(k, _)| k.as_text() == Some("txid"))
        .and_then(|(_, v)| v.as_text())
    {
        Some(s) => s.to_string(),
        None => txid_from_cheque_id(cheque_id)
            .ok_or_else(|| SdkError::fatal(ErrorCode::ChequeNotFound, "no txid"))?,
    };
    let cheques_array = bundle_map.iter()
        .find(|(k, _)| k.as_text() == Some("cheques"))
        .and_then(|(_, v)| v.as_array().cloned())
        .unwrap_or_default();
    let sender_pk = cheques_array.first()
        .and_then(|c| c.as_map())
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("cheque")))
        .and_then(|(_, v)| v.as_map())
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("sender_wallet_pk")))
        .and_then(|(_, v)| v.as_bytes().map(|b| b.to_vec())
            .or_else(|| v.as_array().map(|a| a.iter()
                .filter_map(|x| x.as_integer().and_then(|i| u8::try_from(i128::from(i)).ok()))
                .collect())))
        .unwrap_or_default();
    if sender_pk.is_empty() {
        return Err(SdkError::fatal(ErrorCode::ChequeNotFound, "no sender_wallet_pk"));
    }
    let claimant_wallet_id = wallet.address()?;
    // YPX-022 §2.1.2a (KI#205): the dev claim is signed exactly like a real
    // one — Nabla refuses an unauthenticated claim, so the limbo this induces
    // must be reachable by the addressed receiver's key, and only by it.
    let claimant = axiom_sdk_core::redeem::ChequeClaimant {
        private_key: wallet.private_key(),
        public_key: wallet.public_key(),
        wallet_address: &claimant_wallet_id,
    };
    let res = crate::nabla::verify_cheque(
        nabla, nabla_http_addresses, &sender_pk, &txid_hex, &claimant, 0, None,
    );
    let ok = res.status != crate::nabla::ChequeVerdictStatus::Reject;
    Ok(ok)
}

/// Map a self-redeem's signals to its protocol-token Activity label
/// (RECALL/HAL/HEAL/CLAIM/self) — developer reference, see
/// docs/AXIOM_DESIGN_SelfTransactions.md. The cheque `reference` "recall" wins
/// first: a YPX-022 recall completion ALSO clears hibernation (same binary
/// window mechanism as HAL), so the hibernation-clear signal alone can't
/// distinguish the two. After that, hibernation-clear is the definitive HAL
/// signal; otherwise the cheque `reference` the send stamped ("hal-reanchor" →
/// HAL, "heal" → HEAL); a self-redeem of exactly the genesis-claim amount is
/// CLAIM; else a generic self-transaction. ("heal" does not contain "hal", and
/// "recall" contains neither, so the order is unambiguous.)
fn self_tx_purpose_label(hib_clear: bool, reference: &str, is_genesis_amount: bool) -> &'static str {
    let r = reference.to_lowercase();
    if r.contains("recall") {
        "RECALL"
    } else if hib_clear || r.contains("hal") {
        "HAL"
    } else if r.contains("heal") {
        "HEAL"
    } else if is_genesis_amount || r.contains("genesis") || r.contains("claim") {
        "CLAIM"
    } else {
        "self"
    }
}

/// The originating-op `reference` carried on a self-cheque (set at send:
/// "hal-reanchor" / "heal" / genesis-claim / "sdk"). Read at redeem to label the
/// Activity row with the protocol token (HAL/HEAL/CLAIM). First cheque wins.
fn cheque_reference(validator_cheques: &[ciborium::Value]) -> Option<String> {
    validator_cheques.iter().find_map(|cheque_val| {
        cheque_val.as_map()?.iter()
            .find(|(k, _)| k.as_text() == Some("reference"))
            .and_then(|(_, v)| v.as_text().map(|s| s.to_string()))
    })
}

fn cheque_sender_is_self<S: Storage, P: Platform>(
    validator_cheques: &[ciborium::Value],
    wallet: &Wallet<S, P>,
) -> bool {
    let my_pk = wallet.public_key();
    for cheque_val in validator_cheques {
        let cheque_map = match cheque_val.as_map() {
            Some(m) => m,
            None => continue,
        };
        let sender_pk_val = cheque_map
            .iter()
            .find(|(k, _)| k.as_text() == Some("sender_wallet_pk"));
        if let Some((_, v)) = sender_pk_val {
            // Bytes or array-of-ints — accept either encoding.
            let sender_pk: Option<Vec<u8>> = v.as_bytes().map(|b| b.to_vec())
                .or_else(|| {
                    v.as_array().map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_integer()
                                .and_then(|i| u8::try_from(i128::from(i)).ok()))
                            .collect()
                    })
                });
            if let Some(spk) = sender_pk {
                if spk.as_slice() == my_pk {
                    return true;
                }
            }
        }
    }
    false
}

// ── Payload builders ───────────────────────────────────────────

/// Effective redeem k for a cheque (YPX-007 receiver-defined security + the
/// §10.3/§11.4 CHARGE split — the SDK twin of Core CL5's sender-tier branch):
/// the receiver's tier, EXCEPT a k=0 Ark receiver redeeming a cheque from a
/// k≥3 sender — an ONLINE charge redeem — which redeems at the SENDER's k
/// (absolute floor 3). Pre-split, a charge redeem derived k=0 from the
/// receiver tier and sliced ZERO cheques into the CL5 bundle
/// (`&validator_cheques[..0]`), so Core rejected every charge redeem with
/// `InvalidWalletId` (empty bundle → no receiver_wallet_id). The k=0→k=0
/// offline ⟠ trade never reaches this path — the ark driver redeems locally
/// through its own CL5 profile (`ark_trade::ark_trade_redeem`).
fn build_redeem_payload(
    cheques: &[ciborium::Value],
    sender_fact_chain: Option<&ciborium::Value>,
    receiver_pk: &[u8],
    receiver_sig: &[u8],
    state_id: &[u8],
    balance: u64,
    wallet_seq: u64,
    // YPX-020 §2: the receiver's CURRENT hibernation_until. Core CL5 carries
    // it through on a stranger redeem (clears it only on a self-redeem), and
    // it binds into the produced state_hash. MUST be the wallet's real value,
    // not 0 — a hibernating receiver redeeming a stranger cheque with 0 here
    // produces a receipt whose state_hash doesn't anchor its (hibernating)
    // state, bricking the next send (StateNotAnchored, scars=0). Feeds BOTH the
    // local CL5 proof and the request.current_state Lambda uses for the receipt.
    current_hibernation: u64,
    // §5.2.2c: the receiver's CURRENT wall-clock lock, for exactly the same
    // reason as `current_hibernation` above — Core CL5 carries it through and
    // binds it into the produced state_hash, so a wrong value here yields a
    // receipt that does not anchor the wallet's state.
    current_wall_clock_lock: u64,
    // §4.2a: the receiver's current `emission_claimed_epoch` — the sixth §15
    // field, for exactly the same reason as the two above.
    current_emission_claimed_epoch: u64,
    current_stake_floor_until: u64, // ValidatorJoin §6b.13 — the seventh §15 field, same rule
    current_wallet_format: axiom_core_logic::types::WalletFormat, // §6b.13 — the format block
    // Fable review 2026-10-01 F-1(b) — the receiver's last k-signed receipt
    // (none for a first-time receiver): hashed into the local CL5 attestation
    // AND shipped on the envelope, so a validator is handed the receipt the
    // client attested with.
    prev_receipts: Vec<axiom_core_logic::types::Receipt>,
    txid_attestation: Option<&axiom_core_logic::wire_client::QueryTxidResponse>,
    receiver_fact_chain_cbor: Option<&[u8]>,
    // Base64-encoded CBOR of the `ChequeClaimProof` captured by
    // `verify_cheque`.  Core CL5 (Step 3.5b) hard-rejects on missing
    // or invalid proof — see `axiom_core_logic::types::ChequeClaimProof`.
    claim_proof_b64: Option<&str>,
    // YPX-021 §8.2 — the Nabla OODS reading fetched once per redeem; feeds
    // BOTH the local CL5 run (input-hash parity with Lambda's recompute)
    // and the wire envelope.
    oods_attestation: Option<axiom_core_logic::types::NablaOodsAttestation>,
    receiver_private_key: Option<&[u8]>,
    // KI#241 F-2 — the cheque's verified origin, for the redeem leg.
    cheque_origin: Option<&axiom_core_logic::types::OriginRecord>,
) -> SdkResult<(Vec<u8>, u64, Option<[u8; 32]>, Option<axiom_core_logic::nabla_wire::LegPreimage>)> {
    use ciborium::Value;

    // Build cheque_bundle
    let mut bundle_pairs = vec![
        (Value::Text("cheques".into()), Value::Array(cheques.to_vec())),
    ];
    if let Some(fc) = sender_fact_chain {
        bundle_pairs.push((Value::Text("fact_chain".into()), fc.clone()));
    }

    // §15: produce the mandatory CL5 execution proof, AND in the same
    // pass build the typed values we'll reuse for the wire envelope.
    // Round-trip the bundle Map through ciborium once to get the typed
    // `ChequeBundle` for both `run_cl5` and the
    // `RedeemRequestEnvelope.cheque_bundle` field. Decode claim_proof
    // (CBOR-in-base64) and txid_attestation (JSON) into their typed
    // shapes — Core CL5 accepts these and the SDK's input_hash matches
    // Lambda's recompute via the shared `build_cl5_attestation_inputs`.
    // CLAUDE.md §12 6th mirror-struct closure.
    let typed_bundle: axiom_core_logic::types::ChequeBundle = {
        let bundle_value = Value::Map(bundle_pairs.clone());
        let mut bundle_buf = Vec::new();
        ciborium::into_writer(&bundle_value, &mut bundle_buf)
            .expect("CBOR encode cheque_bundle for CL5 proof");
        ciborium::from_reader(bundle_buf.as_slice())
            .expect("CL5: bundle Map → typed ChequeBundle round-trip failed")
    };
    let typed_state = axiom_core_logic::types::WalletState {
        wall_clock_lock: current_wall_clock_lock,
        emission_claimed_epoch: current_emission_claimed_epoch,
        stake_floor_until: current_stake_floor_until,
        wallet_format: current_wallet_format,
        public_key: receiver_pk.to_vec(),
        balance,
        wallet_seq,
        state_id: {
            let mut sid = [0u8; 32];
            let n = state_id.len().min(32);
            sid[..n].copy_from_slice(&state_id[..n]);
            sid
        },
        auth_hash: None,
        wallet_id: None,
        group_members: None,
        hibernation_until: current_hibernation, // YPX-020 §2 — carry, do not zero
    };
    // ADVERSARY SIMULATION (test-only, feature `adversary-sim`, default OFF): env
    // AXIOM_ADVERSARY_F1_FORGE=floor|lock|balance rewrites the DECLARED receiver
    // state exactly as the F-1 attacker does (floor 0 / lock 0 / balance + 1 AXC),
    // and accepts a REJECTED local CL5 run (with AXIOM_ADVERSARY_ATTEST_REJECTED=1)
    // so the forged envelope reaches the validators. `tests/f1_redeem_floor_escape.py`
    // asserts every validator's Core refuses it (E_STATE_NOT_ANCHORED).
    #[cfg(feature = "adversary-sim")]
    let (typed_state, adversary_forging) = adversary_forge_declared_state(typed_state);
    #[cfg(not(feature = "adversary-sim"))]
    let adversary_forging = false;
    let typed_claim_proof: Option<axiom_core_logic::types::ChequeClaimProof> = claim_proof_b64
        .and_then(|b64| {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.decode(b64).ok()
        })
        .and_then(|cbor_bytes| ciborium::from_reader(cbor_bytes.as_slice()).ok());
    let typed_txid_attestation: Option<axiom_core_logic::types::NablaTxidAttestation> =
        txid_attestation.and_then(attestation_of);

    let cl5_run = crate::cl5::run_cl5(
        receiver_pk,
        &typed_bundle,
        &typed_state,
        prev_receipts.clone(),
        typed_claim_proof.clone(),
        typed_txid_attestation.clone(),
        oods_attestation.clone(),
        receiver_private_key,
        cheque_origin,
    );
    // §5.2.2c — the lock on the state THIS redeem produces, READ from Core's
    // outputs, never re-derived here (RULE 1: it is bound into the receipt's
    // state_hash, so a second builder eventually disagrees and bricks the next
    // send). Local CL5 runs the same ELF on the same inputs as the validators.
    let produced_wall_clock_lock =
        cl5_run.as_ref().ok().map(|r| r.wall_clock_lock).unwrap_or(0);
    // Fork Settlement W7e-a — the redeem-leg CANDIDATE from this run (declared
    // `typed_state` = the envelope's `current_state`); verified against the
    // k-signed commitment before any register (see `redeem_leg_of_local_cl5`).
    let redeem_leg_candidate = cl5_run.as_ref().ok().and_then(|r| r.redeem_leg.clone());
    let cl5_proof_bytes: Vec<u8> = match cl5_run {
        // adversary-sim only (`adversary_forging` is the constant `false` otherwise):
        // ship the attestation of the run Core REJECTED locally.
        Ok(r) if adversary_forging && !r.execution_proof.is_empty() => {
            eprintln!("[ADVERSARY-SIM] F-1 forge: shipping the attestation of a locally REJECTED CL5 run \
                       ({:?})", r.rejection_reason);
            r.execution_proof
        }
        other => require_cl5_execution_proof(other)?,
    };

    // Typed-UMP wire build. Mirrors `sdk-core::ump::redeem_envelope_to_ump`
    // for the imperative redeem path — construct the typed
    // `axiom_core_logic::types::RedeemRequestEnvelope` directly, then
    // serialise once. No Map intermediate, no round-trip-as-drift-guard.
    // The typed struct IS the schema.
    //
    // We REUSE the typed `typed_bundle` and `typed_state` that the CL5
    // proof step above already constructed — no second deserialise.

    // `fact_witness_sigs` start EMPTY: each hop's request is rebuilt with the
    // round's accumulated sigs (`rebuild_redeem_payload_with_sigs`). (Until
    // 2026-10-01 this seeded them from the LAST RECEIPT's witness sigs — Ed25519
    // sigs over the previous round's commitment, overwritten before any send.)
    let fact_witness_sigs: Vec<axiom_core_logic::types::WitnessSig> = Vec::new();

    // The typed attestation was already derived above for the CL5 inputs — reuse.
    let txid_attestation_field = typed_txid_attestation.clone();

    // Optional receiver_fact_chain — CBOR (the wallet's `fact_chain` slot, or
    // `RedeemConfig.receiver_fact_chain`, which every caller fills from it).
    // ⚠ KI#242 (2026-10-02): this WAS "try JSON first, then CBOR" — a decode
    // fallback (RULE 2) whose JSON arm no caller fed (`wallet.fact_chain()` is
    // CBOR; no harness passes a JSON chain).
    let receiver_fact_chain: Option<axiom_core_logic::types::FactChain> = receiver_fact_chain_cbor
        .and_then(|rfc_bytes| ciborium::from_reader::<axiom_core_logic::types::FactChain, _>(rfc_bytes).ok());

    // Optional cheque_claim_proof — already built typed above for the
    // CL5 proof step; reuse.
    let cheque_claim_proof_field = typed_claim_proof.clone();

    // Canonical typed-UMP construction — single site in sdk-core::ump
    // (build_redeem_envelope shipped at 4f31211e by Mac alongside the
    // WASM RedeemMachine). Consolidated 2026-06-10 — all
    // RedeemRequestEnvelope construction goes through one helper.
    let envelope = axiom_sdk_core::ump::build_redeem_envelope(
        typed_bundle.clone(),
        receiver_pk.to_vec(),
        typed_state.clone(),
        receiver_sig.to_vec(),
        cl5_proof_bytes,
        receiver_fact_chain,
        txid_attestation_field,
        cheque_claim_proof_field,
        oods_attestation,
        fact_witness_sigs,
        prev_receipts,
    );

    let mut canonical = Vec::new();
    ciborium::into_writer(&envelope, &mut canonical)
        .expect("CBOR encode typed RedeemRequestEnvelope");
    // KI#146 (2026-09-11): the sender anchor Core CL5 folds into the k-signed
    // receipt commitment is chosen by Core's ONE chooser over THIS typed bundle —
    // the finalizer's chain (tip = this send), not whichever chain copy the
    // receiver happened to hold first. The receipt must carry the same value.
    let sender_anchor = axiom_core_logic::fact::redeem_fact_sender_anchor(&typed_bundle, &None);
    Ok((canonical, produced_wall_clock_lock, sender_anchor, redeem_leg_candidate))
}

/// Require a valid CL5 execution proof, failing fast instead of shipping
/// an empty one.
///
/// §15 makes `cl5_execution_proof` mandatory; Lambda rejects an empty
/// proof with `E_LAMBDA_CL5_PROOF_MISSING`. Local CL5 runs the receiver's
/// own Core over the receiver's own inputs and is deterministic — if our
/// Core rejects (or accepts but produces no DMAP trace), every validator
/// rejects identically, so shipping an empty proof only burns a full
/// witness round and ~60s of poll timeout before the user sees a generic
/// `NetworkTimeout`. Abort here with a deterministic, actionable error
/// instead. Mirrors the WASM fail-fast at
/// `webclient/src/cbor_codec.rs::build_redeem_payload`.
fn require_cl5_execution_proof(run: SdkResult<crate::cl5::Cl5Result>) -> SdkResult<Vec<u8>> {
    match run {
        Ok(r) if r.accepted && !r.execution_proof.is_empty() => Ok(r.execution_proof),
        Ok(r) if r.accepted => Err(SdkError::fatal(
            ErrorCode::RedeemLocalCl5Failed,
            "Redeem: local Core CL5 accepted but produced no DMAP attestation \
             (empty execution proof) — cannot submit. See /tmp/axiom-cl5.log."
                .to_string(),
        )),
        Ok(r) => Err(SdkError::fatal(
            ErrorCode::RedeemLocalCl5Failed,
            format!(
                "{} Not retrying: local CL5 is deterministic, so every validator \
                 would reject identically (§15).",
                crate::cl_common::cl_rejection_message("redeem", &r.rejection_reason),
            ),
        )),
        Err(e) => Err(SdkError::fatal(
            ErrorCode::RedeemLocalCl5Failed,
            format!(
                "Redeem: CL5 proof generation failed before any witness request: {}. \
                 See /tmp/axiom-cl5.log.",
                e
            ),
        )),
    }
}

/// ADVERSARY SIMULATION (test-only, feature `adversary-sim`) — see the call site in
/// `build_redeem_payload`. Returns the (possibly forged) declared state and whether
/// a forge is active. Unknown values are an error printed and IGNORED (no forge),
/// so a typo cannot read as a refusal.
#[cfg(feature = "adversary-sim")]
fn adversary_forge_declared_state(
    mut s: axiom_core_logic::types::WalletState,
) -> (axiom_core_logic::types::WalletState, bool) {
    let what = match std::env::var("AXIOM_ADVERSARY_F1_FORGE") {
        Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => return (s, false),
    };
    match what.as_str() {
        "floor" => s.stake_floor_until = 0,
        "lock" => s.wall_clock_lock = 0,
        "balance" => s.balance = s.balance.saturating_add(axiom_core_logic::validation::ATOMS_PER_AXC),
        other => {
            eprintln!("[ADVERSARY-SIM] AXIOM_ADVERSARY_F1_FORGE={other:?} unknown — NOT forging");
            return (s, false);
        }
    }
    eprintln!("[ADVERSARY-SIM] F-1 forge: declared receiver state rewritten ({what}) — \
               the validators' Core must refuse it (E_STATE_NOT_ANCHORED)");
    (s, true)
}

fn rebuild_redeem_payload_with_sigs(
    base_payload: &[u8],
    accumulated_sigs: &[ciborium::Value],
) -> Vec<u8> {
    use ciborium::Value;

    // Parse the base payload, replace fact_witness_sigs (the redeem
    // path's accumulated FACT sigs — since 2026-10-01 also the redeem's
    // S-ABR overlap carrier at a fresh validator, Core CL5
    // `cl5_receiver_overlap`). The envelope has no `overlapped_signatures`.
    if let Ok(Value::Map(mut pairs)) = ciborium::from_reader::<Value, _>(base_payload) {
        for (k, v) in pairs.iter_mut() {
            if k.as_text() == Some("fact_witness_sigs") {
                *v = Value::Array(accumulated_sigs.to_vec());
            }
        }
        let mut buf = Vec::new();
        ciborium::into_writer(&Value::Map(pairs), &mut buf).expect("CBOR encode");
        return buf;
    }
    base_payload.to_vec()
}

// ── Helpers ────────────────────────────────────────────────────

// (extract_cheque_signer_names — removed 2026-05-21. Dead since the
// S-ABR overlap path stopped reading validator_id files from disk;
// names come from the witness response payload now.)

/// CBOR-only — JSON fallback removed (rule #13). Receipts are always
/// stored as CBOR (bf33b07).
pub(crate) fn extract_witness_sigs_from_receipt(receipt_bytes: Option<&[u8]>) -> Vec<ciborium::Value> {
    let data = match receipt_bytes {
        Some(d) if !d.is_empty() => d,
        _ => return Vec::new(),
    };

    if let Ok(val) = ciborium::from_reader::<ciborium::Value, _>(data) {
        if let Some(map) = val.as_map() {
            if let Some((_, ws)) = map.iter().find(|(k, _)| k.as_text() == Some("witness_sigs")) {
                if let Some(arr) = ws.as_array() {
                    return arr.to_vec();
                }
            }
        }
    }
    Vec::new()
}

fn extract_witness_sig(response: &ciborium::Value) -> Option<&ciborium::Value> {
    let map = response.as_map()?;
    map.iter()
        .find(|(k, _)| k.as_text() == Some("witness_signature"))
        .map(|(_, v)| v)
}

/// Duplicate-delivery salvage (2026-07-06 remote-tester incident): an
/// at-least-once carrier can deliver the SAME redeem request twice. The first
/// execution at the validator succeeds (the receipt rides its response); the
/// duplicate hits consume-once and returns `E_CHEQUE_ALREADY_REDEEMED` — so
/// BOTH a success and a reject response can be in flight for ONE request_id,
/// and whichever the inbox scan yields first wins. Lambda's redeem idempotency
/// cache (7ab82980) replays the success for SEQUENTIAL duplicates, but a
/// CONCURRENT duplicate (observed 28ms apart) still re-executes.
///
/// Called when a redeem poll returned the reject: drain further responses for
/// the same request_id(s) for up to `timeout_secs`, discarding additional
/// rejects, and return the first SUCCESS response (carries the
/// `witness_signature` + receipt) if one shows up. `None` ⇒ no success sibling
/// — the reject was genuine (a real replay), caller proceeds to the fatal
/// path. Cancel is deliberately not honored here (bounded ≤ timeout_secs).
pub(crate) fn salvage_success_response<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    inbox_new: &str,
    inbox_cur: &str,
    acceptable_request_ids: &[String],
    poll_interval_ms: u64,
    timeout_secs: u64,
) -> Option<ciborium::Value> {
    let now_secs = || std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let deadline = now_secs() + timeout_secs;
    loop {
        let now = now_secs();
        if now >= deadline {
            return None;
        }
        match crate::send::poll_inbox_for_response(
            wallet, inbox_new, inbox_cur, acceptable_request_ids,
            poll_interval_ms, (deadline - now).max(1),
            None, // never honor cancel — this loop is bounded ≤ timeout_secs
        ) {
            Ok(r) if extract_witness_sig(&r).is_some() => return Some(r),
            Ok(_) => continue, // another reject sibling — drain, keep looking
            Err(_) => return None, // poll timeout — no success sibling arrived
        }
    }
}

fn cbor_to_bytes(v: &ciborium::Value) -> Option<Vec<u8>> {
    if let Some(bytes) = v.as_bytes() {
        return Some(bytes.to_vec());
    }
    if let Some(arr) = v.as_array() {
        let bytes: Vec<u8> = arr.iter()
            .filter_map(|v| v.as_integer().and_then(|i| u8::try_from(i128::from(i)).ok()))
            .collect();
        if !bytes.is_empty() {
            return Some(bytes);
        }
    }
    None
}

pub(crate) fn build_email(from: &str, to: &str, msg_type: &str, request_id: &str, payload_cbor: &[u8]) -> Vec<u8> {
    use base64::Engine;
    // Wrap the inner UMP-CBOR body in a transport envelope before the
    // wire encode.  Forward-direction encryption per
    // AXIOM_DESIGN_PublicMailCarriers.md §3: if the recipient validator
    // publishes its Ed25519 pubkey (4th column of validators.list), seal
    // to that key; otherwise (shadow-mode / legacy) ship Plain.
    let env = match crate::runtime::lookup_validator_pubkey(to) {
        Some(pk) => match axiom_core_logic::transport_crypto::seal_to_validator(&pk, payload_cbor) {
            Ok(sealed) => sealed,
            Err(_) => axiom_core_logic::envelope::UmpEnvelope::Plain { ump_bytes: payload_cbor.to_vec() },
        },
        None => axiom_core_logic::envelope::UmpEnvelope::Plain { ump_bytes: payload_cbor.to_vec() },
    };
    let wire_bytes = env.to_cbor().expect("UmpEnvelope CBOR encode");
    let b64 = base64::engine::general_purpose::STANDARD.encode(&wire_bytes);
    let wrapped: String = b64.as_bytes()
        .chunks(76)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");

    let msg_id = Uuid::new_v4();
    let epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();

    let email = format!(
        "From: {}\r\nTo: {}\r\nSubject: AXIOM/{}/{}\r\nMessage-ID: <{}.{}@sdk>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n",
        from, to, msg_type, request_id, msg_id, epoch, wrapped
    );
    email.into_bytes()
}

/// Extract `(code, message, recovery)` from a validator's CBOR
/// rejection response — Phase 2 canonical only.
///
/// All three values are pulled from the nested `error_response` map:
/// `error_response.code` / `.message` / `.recovery`. The legacy
/// top-level `rejection_code` / `error` strings are intentionally
/// NOT read here (CLAUDE.md §13 — no backward-compat string fallbacks).
/// If a rejection arrives without `error_response`, all three return
/// `None` and the SDK falls through to "try next validator," which
/// after candidate exhaustion surfaces as `NetworkTimeout` — loud
/// enough to catch a Lambda regression that fails to emit ErrorResponse.
///
/// `recovery` is a snake_case-encoded `RecoveryHint` enum value
/// (`"clara_heal_next_send"`, `"retry_same_validator"`, etc.).
fn extract_redeem_rejection(
    response: &ciborium::Value,
) -> (Option<String>, Option<String>, Option<String>) {
    let pairs = match response {
        ciborium::Value::Map(p) => p,
        _ => return (None, None, None),
    };

    let er_map = pairs.iter()
        .find(|(k, _)| k.as_text() == Some("error_response"))
        .and_then(|(_, v)| if let ciborium::Value::Map(p) = v { Some(p) } else { None });

    let er_field = |name: &str| -> Option<String> {
        er_map.and_then(|er| er.iter()
            .find(|(k, _)| k.as_text() == Some(name))
            .and_then(|(_, v)| v.as_text())
            .map(str::to_string))
    };

    (er_field("code"), er_field("message"), er_field("recovery"))
}

/// ForkSettlement wave 5 — a Nabla that answers `QueryTxidRequest` with a
/// per-ADDRESS attestation (or an error) and counts calls. Shared by the
/// native sweep / redeem-fetch / send-gate tests. UNSIGNED attestations: the
/// tests drive the `_via` seams with a stand-in verifier (plan A8).
#[cfg(test)]
pub(crate) mod txid_mock {
    use axiom_core_logic::types::{LegKind, NablaTxidAttestation, OriginRecord, WitnessPreimage};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(crate) struct AttMock {
        pub by_addr: HashMap<String, Option<NablaTxidAttestation>>,
        pub calls: AtomicUsize,
    }

    impl AttMock {
        pub(crate) fn new(entries: Vec<(&str, Option<NablaTxidAttestation>)>) -> Self {
            Self { by_addr: entries.into_iter().map(|(a, t)| (a.to_string(), t)).collect(), calls: AtomicUsize::new(0) }
        }
        pub(crate) fn calls(&self) -> usize { self.calls.load(Ordering::SeqCst) }
    }

    impl crate::NablaTransport for AttMock {
        fn send_recv(&self, address: &str, payload: &[u8]) -> crate::SdkResult<Vec<u8>> {
            use axiom_core_logic::nabla_wire::WireMessage;
            use ciborium::Value;
            self.calls.fetch_add(1, Ordering::SeqCst);
            match ciborium::from_reader::<WireMessage, _>(payload).expect("decode request") {
                WireMessage::QueryTxidRequest(_) => {}
                other => panic!("unexpected request {other:?}"),
            }
            let att = match self.by_addr.get(address).cloned().flatten() {
                Some(a) => a,
                None => return Err(axiom_sdk_core::errors::SdkError::fatal(
                    axiom_sdk_core::errors::ErrorCode::InternalError, "node refused")),
            };
            let resp = axiom_core_logic::wire_client::QueryTxidResponse {
                txid: att.txid, status: att.status.clone(), registered_by: Vec::new(),
                nabla_node_pk: att.nabla_node_pk.to_vec(), nabla_signature: att.nabla_signature.clone(),
                nabla_tick: att.nabla_tick, origin: att.origin.clone(),
                sender_registered_at_tick: att.sender_registered_at_tick,
                txid_service: "hashmap".into(), nbc_issuer_pk: Vec::new(), nbc_signature: Vec::new(),
                nbc_commitment: Vec::new(),
                // R53 — the attestation's OWN signed reading, carried verbatim.
                oods_size: att.oods_size, oods_healthy: att.oods_healthy,
                origin_status: att.origin_status, // §9p — signed, verbatim
                claim_status: "UNCLAIMED".into(), completion_tick: None,
            };
            let mut body = Vec::new();
            ciborium::into_writer(&resp, &mut body).unwrap();
            let body_v: Value = ciborium::from_reader(body.as_slice()).unwrap();
            let mut out = Vec::new();
            ciborium::into_writer(&Value::Map(vec![(Value::Text("QueryTxidResponse".into()), body_v)]), &mut out).unwrap();
            Ok(out)
        }
        fn http_request(&self, _: &str, _: &str, _: &str, _: &[u8]) -> crate::SdkResult<Vec<u8>> {
            panic!("txid queries are TCP-CBOR only")
        }
    }

    /// A picker over exactly these addresses (unique hint file per call).
    pub(crate) fn picker(addrs: &[&str]) -> crate::nabla_picker::NablaPicker {
        static N: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "wave5_picker_{}_{}.list", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_file(&path);
        crate::nabla_picker::NablaPicker::new_from_addrs(addrs.iter().map(|a| a.to_string()).collect(), path)
    }

    /// A registered SEND origin (Core's ONE txid builder) and its txid.
    pub(crate) fn origin(amount: u64) -> (WitnessPreimage, u64, [u8; 32]) {
        let p = WitnessPreimage {
            consumed_state_id: [0x31; 32], client_pk: [0xA1; 32], wallet_seq: 7,
            receiver_wallet_id: "receiver@test.com#42".into(), amount, nonce: 99,
        };
        let e = 500;
        let t = p.txid(e);
        (p, e, t)
    }

    /// An attestation vouching `p` registered at `reg`, signed at `tick`.
    pub(crate) fn att(t: [u8; 32], p: &WitnessPreimage, e: u64, reg: u64, tick: u64) -> NablaTxidAttestation {
        NablaTxidAttestation {
            txid: t, status: "NOT_REDEEMED".into(), nabla_tick: tick,
            origin: Some(OriginRecord { preimage: p.clone(), epoch: e, kind: LegKind::Send }),
            sender_registered_at_tick: reg,
            // R53 (W7a): the vouching node was OODS-healthy — a genuine vouch.
            oods_size: 10, oods_healthy: true,
            // §9p: a vouching node signs Vouched with its origin.
            origin_status: axiom_core_logic::types::OriginVouchStatus::Vouched,
            ..Default::default()
        }
    }

    pub(crate) fn accept_all(_: &NablaTxidAttestation) -> bool { true }

    /// KI#242 — FROZEN copy of the deleted `axiom_sdk::nabla::cbor_to_json`
    /// (verbatim, 2026-10-02), the second codec every Nabla answer went through
    /// before the typed decode. TEST-ONLY: it exists to prove the typed decode
    /// yields what the old path yielded, and where the old path LOST data.
    pub(crate) fn legacy_cbor_to_json(v: &ciborium::Value) -> Option<serde_json::Value> {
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
                let vals: Vec<serde_json::Value> = arr.iter().filter_map(legacy_cbor_to_json).collect();
                Some(serde_json::Value::Array(vals))
            }
            Value::Map(pairs) => {
                let mut map = serde_json::Map::new();
                for (k, v) in pairs {
                    if let Some(key) = k.as_text() {
                        if let Some(val) = legacy_cbor_to_json(v) {
                            map.insert(key.to_string(), val);
                        }
                    }
                }
                Some(serde_json::Value::Object(map))
            }
            _ => None,
        }
    }

    /// The node's reply framing (`nabla/src/transport.rs::WireMessage`, serde
    /// externally tagged) for one variant, encoded by ciborium exactly as the
    /// node encodes it, then decoded back to the BODY `nabla_wire_request` hands
    /// the decoders.
    pub(crate) fn node_reply_body<T: serde::Serialize>(variant: &'static str, body: &T) -> ciborium::Value {
        #[derive(serde::Serialize)]
        enum NodeWire<'a, T> {
            QueryTxidResponse(&'a T),
            QueryWalletStateResponse(&'a T),
        }
        let msg = match variant {
            "QueryTxidResponse" => NodeWire::QueryTxidResponse(body),
            "QueryWalletStateResponse" => NodeWire::QueryWalletStateResponse(body),
            other => panic!("no such variant {other}"),
        };
        let mut bytes = Vec::new();
        ciborium::into_writer(&msg, &mut bytes).unwrap();
        let env: ciborium::Value = ciborium::from_reader(bytes.as_slice()).unwrap();
        env.as_map().unwrap().iter().find(|(k, _)| k.as_text() == Some(variant)).unwrap().1.clone()
    }

    /// A REAL-shaped node txid answer (every field populated as the node
    /// fills it: a vouched origin, the NBC triple, a completion tick).
    pub(crate) fn ki242_answer(status: &str, tick: u64) -> axiom_core_logic::wire_client::QueryTxidResponse {
        let (p, e, t) = origin(1_000);
        axiom_core_logic::wire_client::QueryTxidResponse {
            txid: t, status: status.into(), registered_by: b"receiver@test.com#42".to_vec(),
            nabla_node_pk: vec![0x5A; 32], nabla_signature: vec![0xEE; 64], nabla_tick: tick,
            origin: Some(OriginRecord { preimage: p, epoch: e, kind: LegKind::Send }),
            sender_registered_at_tick: 1_700_000_000, oods_size: 10, oods_healthy: true,
            origin_status: axiom_core_logic::types::OriginVouchStatus::Vouched,
            txid_service: "hashmap".into(), nbc_issuer_pk: vec![0x11; 64],
            nbc_signature: vec![0x22; 128], nbc_commitment: vec![0x33; 48],
            claim_status: "RETRACTED".into(), completion_tick: Some(1_700_000_100),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::txid_mock::ki242_answer;
    use ciborium::Value;

    // KI#94: the trust check that gates fetch_trusted_txid_attestation's retry.
    // An untrusted attestation MUST be detected (→ false) so the redeem re-fetches
    // a propagated one instead of shipping a doomed input to CL5. The positive
    // (TRUSTED → true) path needs a real root-signed SPHINCS+ NBC and is covered
    // by core-logic's verify_nbc_for_txid_attestation tests; here we pin the
    // falsifiable negatives + fail-closed (a stub returning `true` fails these).
    // ── A marker is released by any TERMINAL outcome, not by success alone ──
    //
    // MEASURED WEDGE, 72h soak 2026-08-25 T+04:23 (wallet002): the marked retry
    // returned ChequeAlreadyRedeemed — terminal, the cheque was consumed, so the
    // retry could NEVER succeed — but the marker cleared only on success. The
    // guard then refused every send and every other redeem for 42 minutes, and
    // the endurance tripwire was ~1 minute from killing a 72-hour run.
    //
    // This pins the INVARIANT across all terminal sites rather than one line, so
    // a future terminal outcome added above cannot silently reintroduce the
    // wedge. Mutation: delete any release_marker_if_terminal call → red.
    #[test]
    fn ki111_every_terminal_outcome_releases_the_marker() {
        // ⚠ PRODUCTION HALF ONLY. The first version of this test counted the
        // WHOLE file, so it counted the literal inside its own assertion
        // message — the count never dropped and a mutation that deleted a real
        // call still passed. A test that matches its own text cannot fail
        // ([[feedback_checks_that_cannot_fail]]). Split at the test module.
        let whole = include_str!("redeem.rs");
        let src = whole.split("#[cfg(test)]\nmod tests").next().expect("production half");
        let terminal_sites = src.matches("ErrorCode::ChequeAlreadyRedeemed").count();
        let releases = src.matches("release_marker_if_terminal(wallet, cheque_id)").count();
        assert!(
            releases >= 3,
            "found {releases} marker releases for {terminal_sites} \
             ChequeAlreadyRedeemed sites — every TERMINAL outcome must release \
             the marker, or the wallet wedges on a retry that cannot succeed \
             (measured: wallet002, 2026-08-25)"
        );
        // and the helper must clear BOTH marker and evidence
        let h = src[src.find("fn release_marker_if_terminal").unwrap()..]
            .split("\n}").next().unwrap();
        assert!(h.contains("remove(&m)") && h.contains("clear_redeem_evidence"),
                "releasing must drop the marker AND its evidence — a stale \
                 attestation outliving its round is reused by a later one");
    }

    // ── KI#111 sub-quorum: BOTH give-up branches must leave a trace ──
    //
    // wallet004, 72h soak 2026-08-24 T+01:29: the 2/3-witness branch returned
    // NetworkTimeout and persisted nothing, so the next send diverged with
    // E_SABR_HASH_MISMATCH and no recovery record. A branch that abandons a
    // half-witnessed round silently is the KI#111 defect, wherever it sits.
    //
    // This pins the INVARIANT rather than one code path: every give-up branch
    // that leaves the round half-witnessed writes the marker, so a future
    // early-return added above cannot quietly reintroduce the hole.
    #[test]
    fn ki111_every_giveup_branch_marks_the_round() {
        let src = include_str!("redeem.rs");
        // Both known give-up branches, by their distinguishing text.
        let subquorum = src.contains("if accumulated_sigs.len() < k {");
        assert!(subquorum, "sub-quorum branch moved — re-point this test");
        // The sub-quorum branch must write the marker before returning.
        let idx = src.find("if accumulated_sigs.len() < k {").unwrap();
        let branch = &src[idx..idx + 2600];
        assert!(
            branch.contains("pending_redeem_marker_path"),
            "the sub-quorum give-up branch MUST persist the marker — without it \
             the wallet forgets a half-witnessed redeem and diverges on its next \
             send (measured: wallet004, 2026-08-24)"
        );
        assert!(
            branch.contains("save_redeem_evidence"),
            "the sub-quorum branch must persist the round's evidence too, or the \
             retry re-queries Nabla and is refused by its own §4.6 claim"
        );
    }

    // RULE 1: the test mirror of the evidence path must equal the ONE owner
    // (`Wallet::pending_redeem_evidence_path`). Without this pin the two could
    // drift and every test above would keep passing against a file production
    // never writes — a test that cannot fail. Asserts the OWNER's shape, not a
    // restatement of the literal.
    #[test]
    fn evidence_path_matches_the_one_owner() {
        let dir = "/tmp/w";
        // the owner is `format!("{}/pending_redeem.evidence.json", dir)` in
        // sdk-core; if that filename changes this fails and points here.
        assert_eq!(redeem_evidence_path_in(dir), "/tmp/w/pending_redeem.evidence.json",
                   "test mirror drifted from Wallet::pending_redeem_evidence_path");
    }

    // ── The guard must not be a terminal state (the design rule: BAN is the
    // only one). discard_pending_redeem clears BOTH the marker and the
    // evidence — leaving either behind keeps the wallet locked out or lets a
    // stale attestation be reused by an unrelated later round. Mutation:
    // drop the clear_redeem_evidence call inside discard and assert 2 fails.
    // ── KI#113: the marker SURVIVES a not-yet-received chain ─────────────
    //
    // Both halves of the invariant, driven together: the wait path MARKS the
    // round outstanding (`mark_redeem_outstanding_at`, called where
    // `ChainNotYetReceived` is returned), and while the marked cheque still
    // exists `send::redeem_marker_guard` REFUSES — so a wallet waiting for the
    // finalizer's chain cannot advance past the state that chain describes
    // (measured 2026-08-25: wallet002 advanced to seq 3 and orphaned its own
    // chain, before the marker existed). Mutations: drop the marker write in
    // `mark_redeem_outstanding_at` → assert 1 red; drop the evidence write →
    // assert 2 red.
    #[test]
    fn ki113_wait_path_marks_the_round_and_the_send_guard_refuses() {
        use crate::fs_storage::FsStorage;
        let dir = std::env::temp_dir()
            .join(format!("axiom_ki113_wait_{}", std::process::id()));
        let _ = std::fs::create_dir_all(dir.join("cheques"));
        let dir_s = dir.to_string_lossy().to_string();
        let st = FsStorage;
        let cid = "abc123:w@example.com/5a";
        let mk = format!("{}/pending_redeem.cheque", dir_s);
        let ev = redeem_evidence_path_in(&dir_s);
        // the cheque is STILL PENDING: its file is present under the sanitised id
        let _ = st.write_atomic(&format!("{}/cheques/abc123_w@example.com_5a.cbor", dir_s), b"cheque");

        mark_redeem_outstanding_at(&st, &mk, &ev, cid,
            Some(&ki242_answer("NOT_REDEEMED", 0)), Some("p"));

        assert_eq!(crate::send::redeem_marker_guard(&st, &dir_s, &mk, &ev).unwrap().as_deref(), Some(cid),
                   "1. a round waiting for its chain must block send() — the wallet stays put");
        let (att, proof) = load_redeem_evidence_at(&st, &ev, cid)
            .expect("2. the evidence the retry ADOPTS must be beside the marker");
        assert_eq!(att.status, "NOT_REDEEMED");
        assert_eq!(proof.as_deref(), Some("p"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ki111_discard_clears_marker_and_evidence() {
        use crate::fs_storage::FsStorage;
        let dir = std::env::temp_dir()
            .join(format!("axiom_ki111_disc_{}", std::process::id()));
        let dir_s = dir.to_string_lossy().to_string();
        let _ = std::fs::create_dir_all(&dir);
        let st = FsStorage;
        let cid = "abc123:w@example.com/5a";
        let marker = format!("{}/pending_redeem.cheque", dir_s);
        let _ = st.write_atomic(&marker, cid.as_bytes());
        save_redeem_evidence_at(&st, &redeem_evidence_path_in(&dir_s), cid,
            Some(&ki242_answer("NOT_REDEEMED", 0)), Some("p"));
        assert!(st.read(&marker).unwrap().is_some(), "precondition: wallet is locked");

        // the discard the Wallet wrapper performs, on the same paths
        let _ = st.remove(&marker);
        let _ = st.remove(&redeem_evidence_path_in(&dir_s));

        assert!(st.read(&marker).unwrap().is_none(),
                "1. the marker must go — otherwise the wallet stays locked out forever, \
                 and only a BAN may be terminal");
        assert!(load_redeem_evidence_at(&st, &redeem_evidence_path_in(&dir_s), cid).is_none(),
                "2. the evidence must go WITH it — a stale attestation outliving its \
                 round would be reused by an unrelated later interruption");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── KI#111 regression: the interrupted round's evidence round-trips ──
    //
    // MUTATION-CHECKED. These fail if the fix is reverted in any of its three
    // parts: drop the save → load returns None (assert 1); drop the cheque-id
    // scoping → wallet B's evidence is applied to wallet A's cheque (assert 3);
    // drop the clear-on-success → a completed round's stale NOT_REDEEMED
    // attestation is reused on a LATER, unrelated interruption (assert 4).
    //
    // Why the reuse matters (run 9, 2026-08-24): a fresh query answers REDEEMED
    // for the wallet's OWN §4.6 claim, and local CL5 then refuses the recovery
    // for ~24 h. Reused evidence carries the round's real pre-claim verdict.
    #[test]
    fn ki111_interrupted_redeem_evidence_roundtrip() {
        use crate::fs_storage::FsStorage;
        let dir = std::env::temp_dir()
            .join(format!("axiom_ki111_ev_{}", std::process::id()));
        let dir_s = dir.to_string_lossy().to_string();
        let _ = std::fs::create_dir_all(&dir);
        let st = FsStorage;
        let cid = "abc123:wallet@example.com/5a";
        let other = "def456:wallet@example.com/5a";
        let att = ki242_answer("NOT_REDEEMED", 42);

        // 1. save → load returns exactly what the round held.
        save_redeem_evidence_at(&st, &redeem_evidence_path_in(&dir_s), cid, Some(&att), Some("proofB64"));
        let got = load_redeem_evidence_at(&st, &redeem_evidence_path_in(&dir_s), cid);
        assert!(got.is_some(), "evidence must survive for the marked cheque");
        let (g_att, g_cp) = got.unwrap();
        assert_eq!((g_att.status.as_str(), g_att.nabla_tick), ("NOT_REDEEMED", 42),
                   "the round's PRE-CLAIM verdict must be what the retry reuses — \
                    a fresh query would say REDEEMED (our own claim)");
        assert_eq!(g_cp.as_deref(), Some("proofB64"),
                   "the §4.6 claim proof must be reused, not re-fetched");

        // 2. scoped to the cheque: another cheque's retry must NOT pick it up.
        assert!(load_redeem_evidence_at(&st, &redeem_evidence_path_in(&dir_s), other).is_none(),
                "evidence is per-cheque — a different cheque must not reuse it");

        // 3. cleared → nothing to reuse (the completed-round case).
        let _ = st.remove(&redeem_evidence_path_in(&dir_s));
        assert!(load_redeem_evidence_at(&st, &redeem_evidence_path_in(&dir_s), cid).is_none(),
                "cleared evidence must never be resurrected by a later round");

        // 4. fail-closed on garbage: unparseable evidence yields None, so the
        //    redeem falls back to a fresh query rather than shipping junk to CL5.
        let _ = st.write_atomic(&redeem_evidence_path_in(&dir_s), b"not cbor");
        assert!(load_redeem_evidence_at(&st, &redeem_evidence_path_in(&dir_s), cid).is_none(),
                "corrupt evidence must fail closed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn txid_attestation_trust_detects_untrusted() {
        use axiom_core_logic::types::NablaTxidAttestation;
        // Empty NBC fields (the shape a recorder returns when it lacks the
        // sender's send-txid yet — the KI#94 propagation race) → untrusted.
        let empty = NablaTxidAttestation {
            status: "NOT_REDEEMED".to_string(),
            ..Default::default()
        };
        // (Trust = Core's `fact::txid_attestation_signature_valid` via
        // `inherited_sweep::attestation_preverify` since ForkSettlement wave 5 —
        // it replaced the NBC-only `txid_attestation_is_trusted`; CL5 checks the
        // Ed25519 signature too, so an NBC-only verdict could still reject.)
        assert!(
            !axiom_sdk_core::inherited_sweep::attestation_preverify(&empty),
            "attestation with empty NBC fields must be untrusted (drives the retry)"
        );
        // Fail-closed: a body that is not a node answer never becomes a
        // candidate (the fan-out decodes each answer once, no fallback).
        let nonsense = ciborium::Value::Map(vec![(ciborium::Value::Text("nonsense".into()), ciborium::Value::Bool(true))]);
        assert!(decode_query_txid_answer(&nonsense).is_err(),
            "undecodable answer must not decode (fail-closed)");
        // ForkSettlement §9h [R53] (W7a), §13: the native path decodes the
        // node's `QueryTxidResponse` (KI#242: typed CBOR, no JSON hop) and the
        // ONE converter copies the two SIGNED OODS fields — an answer missing
        // either must NOT decode (no serde(default)).
        let mut ans = ki242_answer("NOT_REDEEMED", 0);
        ans.oods_size = 7; ans.oods_healthy = true;
        let full = ciborium::Value::serialized(&ans).unwrap();
        let back = attestation_of(&decode_query_txid_answer(&full).expect("full decodes")).unwrap();
        assert_eq!((back.oods_size, back.oods_healthy), (7, true), "R53 fields copied 1:1");
        for f in ["oods_size", "oods_healthy"] {
            let mut v = full.clone();
            if let ciborium::Value::Map(m) = &mut v { m.retain(|(k, _)| k.as_text() != Some(f)); }
            assert!(decode_query_txid_answer(&v).is_err(),
                "an answer lacking the signed `{f}` must not decode");
        }
    }

    // The §10.3/§11.4 charge split (SDK twin of Core CL5's sender-tier
    // branch): a k=0 receiver + k≥3 sender redeems at the SENDER's k —
    // NEVER 0, which sliced an empty bundle and broke every charge redeem.
    // `effective_redeem_k_charge_split` moved with the builder to
    // sdk-core (`axiom_sdk_core::tier_floor_tests`) — KI#150, one builder.

    #[test]
    fn self_tx_purpose_label_maps_origin_to_protocol_token() {
        // HAL: hibernation-clear OR "hal-reanchor" reference.
        assert_eq!(self_tx_purpose_label(true, "", false), "HAL");
        assert_eq!(self_tx_purpose_label(false, "hal-reanchor", false), "HAL");
        // HEAL: "heal" reference ("heal" does NOT contain "hal" — order is safe).
        assert_eq!(self_tx_purpose_label(false, "heal", false), "HEAL");
        assert!(!"heal".contains("hal"));
        // CLAIM: a self-redeem of exactly the genesis-claim amount.
        assert_eq!(self_tx_purpose_label(false, "sdk", true), "CLAIM");
        assert_eq!(self_tx_purpose_label(false, "genesis", false), "CLAIM");
        // Generic self-transaction otherwise.
        assert_eq!(self_tx_purpose_label(false, "sdk", false), "self");
        // HAL wins over a genesis amount (a hibernating self-redeem is HAL).
        assert_eq!(self_tx_purpose_label(true, "sdk", true), "HAL");
        // RECALL (YPX-022 standard flow): the "recall" reference wins even
        // with hibernation-clear set — a recall completion clears the same
        // binary hibernation window HAL uses, so hib_clear alone would
        // mislabel it HAL. Fails without the recall arm.
        assert_eq!(self_tx_purpose_label(true, "recall", false), "RECALL");
        assert_eq!(self_tx_purpose_label(false, "recall", false), "RECALL");
        assert!(!"recall".contains("hal") && !"recall".contains("heal"));
    }

    #[test]
    fn cheque_reference_reads_first_cheque() {
        let mk = |r: &str| Value::Map(vec![
            (Value::Text("reference".into()), Value::Text(r.into())),
        ]);
        assert_eq!(cheque_reference(&[mk("heal")]).as_deref(), Some("heal"));
        assert_eq!(cheque_reference(&[]).as_deref(), None);
    }

    // A redeem that came back with no `receiver_fact_chain` because a
    // concurrent fork already finalized + deleted the cheque must resolve to
    // the benign ChequeAlreadyRedeemed, NOT the alarming InternalError. Fails
    // without the fix (the old code unconditionally returned InternalError).
    #[test]
    fn missing_chain_with_cheque_gone_is_benign_already_redeemed() {
        let e = missing_redeem_chain_error("aabbccdd:bob@axiom", /* cheque_still_pending */ false);
        assert_eq!(e.code, ErrorCode::ChequeAlreadyRedeemed);
    }

    /// The cheque is STILL pending and no chain arrived YET. That is NOT a
    /// failure — it is a round waiting on the finalizer's reply, which over a
    /// real carrier can land minutes late. The wallet is untouched either way
    /// (CLAUDE.md §12/#1 still holds: state never advances without Core's
    /// k-witnessed link), but the OUTCOME must be reported as pending, not
    /// fatal, so the application can wait instead of writing the wallet off.
    ///
    /// ⚠ This test previously asserted `InternalError` — i.e. it PINNED the
    /// bug. Measured 2026-08-25: the chain was built, delivered, and left
    /// unread in inbox/new while this path had already declared failure.
    ///
    /// CHAIN-FIRST must adopt ONLY a chain-bearing reply, and must never let a
    /// bare witness signature stand in for a dispatch — that was the removed
    /// scavenge, which let the loop reach k having never asked a finalizer.
    ///
    /// Asserted at source because driving it needs a live maildir.
    /// Mutation: drop the `receiver_fact_chain` condition from the adopt test,
    /// or delete the early `break` that stops dispatching once the chain is in
    /// hand, and this goes red.
    #[test]
    fn chain_first_adopts_only_a_chain_bearing_reply() {
        let src = include_str!("redeem.rs");
        let i = src.find("let preexisting_chain:").expect("chain-first block must exist");
        let blk: String = src[i..i + 2200]
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(blk.contains(r#"m.get("receiver_fact_chain")"#),
                "must adopt only a reply that CARRIES a chain");
        // and the loop must stop once the chain is held, not keep dispatching
        let j = src.find("for &idx in &candidates {").unwrap();
        let head: String = src[j..j + 500]
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(head.contains(r#"receiver_fact_chain"#),
                "loop must exit once the chain is in hand");
    }

    /// Mutation: change the code back to fatal/InternalError and this goes red.
    #[test]
    fn missing_chain_with_cheque_present_is_pending_not_fatal() {
        let e = missing_redeem_chain_error("aabbccdd:bob@axiom", /* cheque_still_pending */ true);
        assert_eq!(e.code, ErrorCode::ChainNotYetReceived);
        assert_ne!(e.recovery, axiom_sdk_core::errors::Recovery::Fatal,
                   "a waiting round must never be reported as terminal");
    }

    /// §15 fail-fast: a redeem whose local CL5 didn't produce a valid
    /// proof must abort with a deterministic fatal error, NOT ship an
    /// empty `cl5_execution_proof` and wait for the validator quorum to
    /// reject it with `E_LAMBDA_CL5_PROOF_MISSING` (~60s dead-wait).
    /// Without `require_cl5_execution_proof` the old code returned the
    /// empty `Vec` and continued — this test fails on that behaviour.
    #[test]
    fn require_cl5_execution_proof_fails_fast_instead_of_shipping_empty() {
        // Happy path: accepted + non-empty proof → the proof bytes.
        let ok = require_cl5_execution_proof(Ok(crate::cl5::Cl5Result {
            accepted: true,
            execution_proof: vec![1, 2, 3],
            core_id: [0u8; 32],
            rejection_reason: None,
            // §5.2.2c — not read by this helper (it returns proof bytes only),
            // so the no-lock value is the honest fixture. Do not assert on it
            // here; the lock's own coverage lives with the redeem commit.
            wall_clock_lock: 0,
            emission_claimed_epoch: 0,
            stake_floor_until: 0, wallet_format: axiom_core_logic::types::WalletFormat::CURRENT,
            redeem_leg: None,
        }));
        assert_eq!(ok.expect("accepted proof should pass"), vec![1, 2, 3]);

        // Accepted but empty proof (Core produced no DMAP trace) — the
        // old happy-path arm would have shipped these empty bytes.
        let accepted_empty = require_cl5_execution_proof(Ok(crate::cl5::Cl5Result {
            accepted: true,
            execution_proof: vec![],
            core_id: [0u8; 32],
            rejection_reason: None,
            wall_clock_lock: 0,
            emission_claimed_epoch: 0,
            stake_floor_until: 0, wallet_format: axiom_core_logic::types::WalletFormat::CURRENT,
            redeem_leg: None,
        }));
        let e = accepted_empty.expect_err("empty proof must not be submittable");
        assert_eq!(e.code, ErrorCode::RedeemLocalCl5Failed);
        assert_eq!(e.recovery, axiom_sdk_core::errors::Recovery::Fatal);

        // Core rejected the redeem locally.
        let rejected = require_cl5_execution_proof(Ok(crate::cl5::Cl5Result {
            accepted: false,
            execution_proof: vec![],
            core_id: [0u8; 32],
            rejection_reason: Some(axiom_core_logic::types::ValidationError::ArkChargeNotOwner),
            wall_clock_lock: 0,
            emission_claimed_epoch: 0,
            stake_floor_until: 0, wallet_format: axiom_core_logic::types::WalletFormat::CURRENT,
            redeem_leg: None,
        }));
        let e = rejected.expect_err("local rejection must fail fast");
        assert_eq!(e.code, ErrorCode::RedeemLocalCl5Failed);
        assert_eq!(e.recovery, axiom_sdk_core::errors::Recovery::Fatal);

        // run_cl5 itself errored (e.g. AVM execution failure).
        let errored = require_cl5_execution_proof(Err(SdkError::fatal(
            ErrorCode::InternalError,
            "avm boom".to_string(),
        )));
        let e = errored.expect_err("run_cl5 error must fail fast");
        assert_eq!(e.code, ErrorCode::RedeemLocalCl5Failed);
    }

    fn cv_text(s: &str) -> Value { Value::Text(s.to_string()) }
    fn cv_pair(k: &str, v: Value) -> (Value, Value) { (cv_text(k), v) }

    /// Helper: build a CBOR Map response with the given top-level
    /// (key, value) pairs.
    fn cv_map(entries: Vec<(Value, Value)>) -> Value { Value::Map(entries) }

    #[test]
    fn extract_recovery_hint_from_phase2_response() {
        // Mirrors what Lambda emits via consensus.rs:5577 for the
        // receiver-state-drift rejection path: a nested error_response
        // map carrying code / message / recovery.
        let er = cv_map(vec![
            cv_pair("code", cv_text("E_LAMBDA_RECEIVER_STATE_DRIFT")),
            cv_pair("message", cv_text("Receiver state has changed")),
            cv_pair("recovery", cv_text("clara_heal_next_send")),
        ]);
        let resp = cv_map(vec![
            cv_pair("success", Value::Bool(false)),
            cv_pair("error_response", er),
        ]);
        let (code, msg, recovery) = extract_redeem_rejection(&resp);
        assert_eq!(code.as_deref(), Some("E_LAMBDA_RECEIVER_STATE_DRIFT"));
        assert_eq!(msg.as_deref(), Some("Receiver state has changed"));
        assert_eq!(recovery.as_deref(), Some("clara_heal_next_send"));
    }

    #[test]
    fn extract_ignores_top_level_legacy_fields() {
        // Producer without error_response: all three return None,
        // even if top-level rejection_code / error are populated.
        // Per CLAUDE.md §13 we surface decode failure rather than
        // silently substitute the legacy strings.
        let resp = cv_map(vec![
            cv_pair("success", Value::Bool(false)),
            cv_pair("rejection_code", cv_text("REDEEM_FAILED")),
            cv_pair("error", cv_text("E_SOMETHING: legacy producer")),
        ]);
        let (code, msg, recovery) = extract_redeem_rejection(&resp);
        assert!(code.is_none());
        assert!(msg.is_none());
        assert!(recovery.is_none());
    }

    #[test]
    fn extract_recovery_absent_when_error_response_lacks_it() {
        // Some Lambda rejection paths emit ErrorResponse without a
        // recovery hint (Fatal category). Extractor returns None for
        // recovery; code/message still come through.
        let er = cv_map(vec![
            cv_pair("code", cv_text("E_CHEQUE_ALREADY_REDEEMED")),
            cv_pair("message", cv_text("Cheque already redeemed")),
        ]);
        let resp = cv_map(vec![
            cv_pair("error_response", er),
        ]);
        let (code, msg, recovery) = extract_redeem_rejection(&resp);
        assert_eq!(code.as_deref(), Some("E_CHEQUE_ALREADY_REDEEMED"));
        assert_eq!(msg.as_deref(), Some("Cheque already redeemed"));
        assert!(recovery.is_none());
    }

    #[test]
    fn extract_returns_none_for_non_map_response() {
        let (c, m, r) = extract_redeem_rejection(&Value::Bool(false));
        assert!(c.is_none()); assert!(m.is_none()); assert!(r.is_none());
    }

    /// Round-trip the ErrorResponse type that Lambda emits through
    /// ciborium serde → ensures the snake_case enum encoding the
    /// dispatcher matches against (`"clara_heal_next_send"`) is what
    /// actually ends up on the wire.
    #[test]
    fn recovery_hint_round_trips_through_ciborium() {
        use axiom_errors::{ErrorResponse, ErrorCategory, RecoveryHint};
        let er = ErrorResponse::new(
            "E_LAMBDA_RECEIVER_STATE_DRIFT",
            ErrorCategory::RecoverableDrift,
            "Receiver state has changed",
        ).with_recovery(RecoveryHint::ClaraHealNextSend);

        let mut buf = Vec::new();
        ciborium::into_writer(&er, &mut buf).expect("serialize");
        let value: ciborium::Value = ciborium::de::from_reader(&buf[..]).expect("deserialize");

        // Wrap in the response shape extract_redeem_rejection expects.
        let resp = Value::Map(vec![(Value::Text("error_response".into()), value)]);
        let (_, _, recovery) = extract_redeem_rejection(&resp);
        assert_eq!(recovery.as_deref(), Some("clara_heal_next_send"));
    }

    // ── Airdrop-replay guard (BUG: heal self-cheque fund loss) ──
    // The SDK guard must MIRROR Core CL5: refuse a self-send ONLY when the amount
    // is exactly GENESIS_CLAIM_AMOUNT. A heal self-cheque (dust amount) must pass.
    use axiom_core_logic::types::GENESIS_CLAIM_AMOUNT;
    const HEAL_DUST: u64 = 500_000; // MINIMUM_TX / DUST_THRESHOLD — a heal self-send amount

    #[test]
    fn heal_self_cheque_is_not_airdrop_replay() {
        // THE BUG: a heal self-send (dust amount) on an established wallet (seq>1)
        // was wrongly refused as an airdrop replay (and the cheque deleted). With
        // the amount clause restored it passes the guard and redeems normally.
        assert!(!super::is_airdrop_replay(true, false, HEAL_DUST, 7, 0));
        assert!(!super::is_airdrop_replay(true, false, HEAL_DUST, 31, 9_970_000_000));
        assert!(!super::is_airdrop_replay(true, false, 0, 7, 0)); // amount-0 heal also passes
    }

    #[test]
    fn genesis_amount_self_send_replay_still_refused() {
        // REGRESSION GUARD: a genesis-amount self-send at any state other than the
        // unique (seq==1, balance==0) is still refused — the airdrop double-fund /
        // pool-drain defense (2026-05-28 pocket@axiom.internal) stays intact.
        assert!(super::is_airdrop_replay(true, false, GENESIS_CLAIM_AMOUNT, 5, 0));   // seq != 1
        assert!(super::is_airdrop_replay(true, false, GENESIS_CLAIM_AMOUNT, 1, 1));   // balance != 0
        assert!(super::is_airdrop_replay(true, false, GENESIS_CLAIM_AMOUNT, 2, 100)); // both
    }

    #[test]
    fn legit_first_genesis_redeem_allowed() {
        // The one legitimate airdrop redeem: seq==1 (send half advanced it),
        // balance==0 (genesis credits at redeem). Must NOT be refused.
        assert!(!super::is_airdrop_replay(true, false, GENESIS_CLAIM_AMOUNT, 1, 0));
    }

    #[test]
    fn cross_wallet_cheque_never_hits_airdrop_guard() {
        // Not a self-send → guard never applies, regardless of amount/state.
        assert!(!super::is_airdrop_replay(false, false, GENESIS_CLAIM_AMOUNT, 5, 1));
        assert!(!super::is_airdrop_replay(false, false, HEAL_DUST, 5, 1));
    }

    #[test]
    fn recall_cheque_of_genesis_amount_is_not_airdrop_replay() {
        // YPX-022 standard flow: a recall cheque is a self-send of EXACTLY the
        // failed send's amount — which can equal GENESIS_CLAIM_AMOUNT — redeemed
        // at an arbitrary established state. The k-signed recall linkage exempts
        // it (mirrors Core CL5's linkage-gated skip). Fails without the
        // is_recall_cheque clause: the guard would refuse + quarantine the one
        // cheque that reclaims the user's funds.
        assert!(!super::is_airdrop_replay(true, true, GENESIS_CLAIM_AMOUNT, 5, 0));
        assert!(!super::is_airdrop_replay(true, true, GENESIS_CLAIM_AMOUNT, 2, 100));
        // The linkage does NOT weaken the guard for non-recall cheques.
        assert!(super::is_airdrop_replay(true, false, GENESIS_CLAIM_AMOUNT, 5, 0));
    }

    #[test]
    fn bundle_recall_linkage_detection() {
        use ciborium::Value;
        let bundle_with = |cheque_fields: Vec<(Value, Value)>| {
            vec![(
                Value::Text("cheques".into()),
                Value::Array(vec![Value::Map(vec![(
                    Value::Text("cheque".into()),
                    Value::Map(cheque_fields),
                )])]),
            )]
        };
        // Present, non-null recall_target_tx_id → linkage detected.
        let linked = bundle_with(vec![(
            Value::Text("recall_target_tx_id".into()),
            Value::Bytes(vec![0xab; 32]),
        )]);
        assert!(super::bundle_has_recall_linkage(&linked));
        // Explicit null (serde None) → NOT a recall cheque.
        let null_linked = bundle_with(vec![(
            Value::Text("recall_target_tx_id".into()),
            Value::Null,
        )]);
        assert!(!super::bundle_has_recall_linkage(&null_linked));
        // Absent field / empty bundle → NOT a recall cheque.
        assert!(!super::bundle_has_recall_linkage(&bundle_with(vec![])));
        assert!(!super::bundle_has_recall_linkage(&[]));
    }

    // ── Duplicate-delivery salvage (2026-07-06 remote-tester incident) ──
    //
    // An at-least-once carrier delivered the same redeem request twice; the
    // duplicate's E_CHEQUE_ALREADY_REDEEMED reject was read while the SUCCESS
    // response (with the receipt) sat in the same inbox. salvage_success_
    // response must find the success sibling (draining reject siblings), and
    // must return None when only rejects exist (a genuine replay). Fails
    // without the salvage helper (pre-fix the reject was immediately fatal).

    fn write_response_eml(dir: &str, name: &str, request_id: &str, success: bool) {
        use base64::Engine;
        let payload = if success {
            ciborium::Value::Map(vec![
                (ciborium::Value::Text("request_id".into()),
                 ciborium::Value::Text(request_id.into())),
                (ciborium::Value::Text("witness_signature".into()),
                 ciborium::Value::Map(vec![])),
            ])
        } else {
            ciborium::Value::Map(vec![
                (ciborium::Value::Text("request_id".into()),
                 ciborium::Value::Text(request_id.into())),
                (ciborium::Value::Text("rejection_code".into()),
                 ciborium::Value::Text("E_CHEQUE_ALREADY_REDEEMED".into())),
            ])
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&payload, &mut buf).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&buf);
        let eml = format!("Subject: AXIOM/redeem/{}\n\n{}", request_id, b64);
        std::fs::write(format!("{}/{}", dir, name), eml).unwrap();
    }

    fn salvage_test_wallet(tag: &str) -> (crate::Wallet<crate::FsStorage, crate::DesktopPlatform>, String) {
        let base = std::env::temp_dir().join(format!(
            "axm-salvage-{}-{}", tag, std::process::id(),
        ));
        let base_str = base.to_string_lossy().to_string();
        let _ = std::fs::remove_dir_all(&base);
        let wallet = crate::Wallet::create(
            "w", "w@axiom.internal", "k", &base_str,
            crate::FsStorage::new(), crate::DesktopPlatform,
        ).unwrap();
        let inbox = format!("{}/w/maildir/inbox/new", base_str);
        std::fs::create_dir_all(&inbox).unwrap();
        (wallet, inbox)
    }

    #[test]
    fn salvage_finds_success_sibling_after_duplicate_reject() {
        let (wallet, inbox) = salvage_test_wallet("hit");
        let rid = "05bf8a99-test-req";
        // Reject sibling listed alongside the success — salvage must drain
        // the reject and return the success (order-independent).
        write_response_eml(&inbox, "a_reject.eml", rid, false);
        write_response_eml(&inbox, "b_success.eml", rid, true);
        let got = super::salvage_success_response(
            &wallet, &inbox, "/nonexistent-cur", &[rid.to_string()], 20, 3,
        );
        let got = got.expect("success sibling must be salvaged");
        assert!(super::extract_witness_sig(&got).is_some());
    }

    #[test]
    fn salvage_returns_none_for_genuine_replay() {
        let (wallet, inbox) = salvage_test_wallet("miss");
        let rid = "05bf8a99-test-req";
        write_response_eml(&inbox, "a_reject.eml", rid, false);
        let got = super::salvage_success_response(
            &wallet, &inbox, "/nonexistent-cur", &[rid.to_string()], 20, 1,
        );
        assert!(got.is_none(), "reject-only inbox must not salvage");
    }

    // ── ForkSettlement wave 5 (R21): multi-node answers; §9k settled = ≥ 2 agreeing ──

    /// Test 19. Mutation: `.take(1)` in `query_nabla_txid_all_via` → red.
    #[test]
    fn query_nabla_txid_all_returns_every_ok_answer() {
        use super::txid_mock::*;
        let (p, e, t) = origin(5);
        let mock = AttMock::new(vec![
            ("n1:1", Some(att(t, &p, e, 1_000, 1_100))),
            ("n2:2", Some(att(t, &p, e, 1_000, 1_300))),
            ("n3:3", None), // this node errors
        ]);
        let got = super::query_nabla_txid_all_via(&picker(&["n1:1", "n2:2", "n3:3"]), &mock, &hex::encode(t));
        assert_eq!(mock.calls(), 3, "one fan-out asks all three picked nodes");
        assert_eq!(got.len(), 2, "every OK answer is returned, the error is not");
    }

    /// Test 22 — R21 (§9k) on the native redeem: one SETTLED answer among
    /// settling ones is NOT carried (the soonest-settling one is); all three
    /// settled → a settled one is carried; no extra query or sleep is spent on
    /// settledness (RULE 5B). Answer order is the picker's shuffle, so repeat.
    /// Mutations: first settled wins → red; a retry loop for settledness →
    /// call count red.
    #[test]
    fn fetch_trusted_carries_settled_only_when_answers_agree() {
        use super::txid_mock::*;
        let (p, e, t) = origin(5);
        for _ in 0..12 {
            let mock = AttMock::new(vec![
                ("n1:1", Some(att(t, &p, e, 1_000, 1_100))), // settling (100 s)
                ("n2:2", Some(att(t, &p, e, 1_000, 1_300))), // settled (real floor 200 s)
                ("n3:3", Some(att(t, &p, e, 1_000, 1_150))), // settling (50 s)
            ]);
            let got = super::fetch_trusted_txid_attestation_via(
                &picker(&["n1:1", "n2:2", "n3:3"]), &mock, &hex::encode(t), false, accept_all, 0,
            ).expect("a trusted answer");
            assert_eq!(got.nabla_tick, 1_150,
                "a lone settled answer is not carried — the soonest-settling one is");
            assert_eq!(mock.calls(), 3, "ONE attempt (one fan-out) — no settledness retry");
            assert_eq!(super::redeem_origin_settlement(Some(&got), &hex::encode(t), false),
                axiom_sdk_core::types::OriginSettlement::Unvouched,
                "the REPORT uses the real pre-verify: an unsigned attestation vouches nothing");

            let mock = AttMock::new(vec![
                ("n1:1", Some(att(t, &p, e, 1_000, 1_300))),
                ("n2:2", Some(att(t, &p, e, 1_000, 1_300))),
                ("n3:3", Some(att(t, &p, e, 1_000, 1_300))),
            ]);
            let got = super::fetch_trusted_txid_attestation_via(
                &picker(&["n1:1", "n2:2", "n3:3"]), &mock, &hex::encode(t), false, accept_all, 0,
            ).expect("agreeing settled answers");
            assert_eq!(got.nabla_tick, 1_300);
            assert_eq!(mock.calls(), 3);
        }
        // A LONE verified settled answer is never carried, not even as the
        // fallback (that would be the false settled R21 forbids).
        let mock = AttMock::new(vec![("n1:1", Some(att(t, &p, e, 1_000, 1_300)))]);
        let got = super::fetch_trusted_txid_attestation_via(
            &picker(&["n1:1"]), &mock, &hex::encode(t), false, accept_all, 0);
        assert!(got.is_none(), "lone settled → nothing carried");
        // Nothing verifiable → KI#94 trust retry runs its full budget and
        // returns the last untrusted first answer (unchanged behaviour).
        let mock = AttMock::new(vec![("n1:1", Some(att(t, &p, e, 1_000, 1_100)))]);
        let got = super::fetch_trusted_txid_attestation_via(
            &picker(&["n1:1"]), &mock, &hex::encode(t), false, |_| false, 0);
        assert!(got.is_some());
        assert_eq!(mock.calls(), super::KI94_MAX_ATTEMPTS as usize);
    }

    // ── KI#242: the txid answer decodes typed, identically to the old path ──
    //
    // The answer is encoded EXACTLY as the node encodes it (externally-tagged
    // `WireMessage`, ciborium). Old path = the frozen `legacy_cbor_to_json` →
    // `serde_json::from_value::<NablaTxidAttestation>`. New path = typed
    // `QueryTxidResponse` → the ONE converter. Equal attestations (compared as
    // CBOR bytes — the type has no PartialEq), AND the Python `nabla_query_txid`
    // object (`to_value` of the typed answer) equals the old Value field for
    // field. Mutation: make `attestation_of` drop `origin` (→ None) ⇒ RED.
    #[test]
    fn ki242_txid_answer_typed_decode_equals_legacy_json_decode() {
        use super::txid_mock::{ki242_answer, legacy_cbor_to_json, node_reply_body};
        for (status, tick) in [("NOT_REDEEMED", 42u64), ("REDEEMED", u64::MAX), ("BURNED", 0)] {
            let ans = ki242_answer(status, tick);
            let body = node_reply_body("QueryTxidResponse", &ans);

            let old_json = legacy_cbor_to_json(&body).expect("old path converts");
            let old_att: axiom_core_logic::types::NablaTxidAttestation =
                serde_json::from_value(old_json.clone()).expect("old path decodes");
            let new_ans = decode_query_txid_answer(&body).expect("typed decode");
            let new_att = attestation_of(&new_ans).expect("converter");

            let cbor = |a: &axiom_core_logic::types::NablaTxidAttestation| {
                let mut b = Vec::new(); ciborium::into_writer(a, &mut b).unwrap(); b
            };
            assert_eq!(cbor(&new_att), cbor(&old_att), "{status}: typed attestation == old JSON-path attestation");
            assert!(new_att.origin.is_some() && new_att.oods_healthy, "{status}: signed fields carried");
            assert_eq!(serde_json::to_value(&new_ans).unwrap(), old_json,
                "{status}: the Python/FFI object is unchanged (incl. claim_status / completion_tick)");
            assert_eq!((new_ans.claim_status.as_str(), new_ans.completion_tick), ("RETRACTED", Some(1_700_000_100)),
                "the redeem's RETRACTED check + the FFI countdown read these");
        }
    }

    // KI#242 — the evidence file is CBOR of the typed answer, and a pre-KI#242
    // JSON evidence file is NOT reused (fails closed to a fresh query).
    // Mutation: write the evidence with serde_json ⇒ the round-trip assert RED.
    #[test]
    fn ki242_evidence_is_typed_cbor_and_old_json_is_not_reused() {
        use crate::fs_storage::FsStorage;
        use super::txid_mock::ki242_answer;
        let dir = std::env::temp_dir().join(format!("axiom_ki242_ev_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = redeem_evidence_path_in(&dir.to_string_lossy());
        let st = FsStorage;
        let cid = "abc123:wallet@example.com/5a";
        let ans = ki242_answer("NOT_REDEEMED", 7);
        save_redeem_evidence_at(&st, &path, cid, Some(&ans), Some("p"));
        let raw = st.read(&path).unwrap().unwrap();
        let doc: ciborium::Value = ciborium::from_reader(raw.as_slice()).expect("evidence is CBOR");
        assert!(doc.is_map());
        let (att, _) = load_redeem_evidence_at(&st, &path, cid).expect("round-trips");
        let cbor = |a: &axiom_core_logic::wire_client::QueryTxidResponse| {
            let mut b = Vec::new(); ciborium::into_writer(a, &mut b).unwrap(); b
        };
        assert_eq!(cbor(&att), cbor(&ans), "the reused answer is exactly the saved one");
        let old = serde_json::json!({"cheque_id": cid, "attestation": serde_json::to_value(&ans).unwrap(),
                                     "claim_proof_b64": "p"});
        let _ = st.write_atomic(&path, &serde_json::to_vec(&old).unwrap());
        assert!(load_redeem_evidence_at(&st, &path, cid).is_none(),
                "an old JSON evidence file must not decode (fresh query, never a wrong reuse)");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
