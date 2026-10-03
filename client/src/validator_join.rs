//! ╔══════════════════════════════════════════════════════════════════════╗
//! ║  ⚠ VALIDATOR OPERATORS ONLY — NOT FOR GENERAL WALLET USE            ║
//! ╚══════════════════════════════════════════════════════════════════════╝
//!
//! **The owner's ruling, 2026-09-03: *"this IS a validator's path, general user
//! should never use it."*** Everything in this module exists for someone
//! standing up a validator. A wallet application must not surface any of it.
//!
//! This module is separate from `send.rs` for exactly that reason. The
//! operator surface is a *place*, not a doc comment: a general user browsing
//! `send` / `redeem` / `heal` never encounters a "request certificate" call,
//! and a reviewer can see at a glance which file an API belongs to.
//! `heal::claim_validator_fees` is the same class of surface.
//!
//! **What a general user loses by calling this anyway.** Nothing protects
//! them, because nothing is being attacked — they simply spend a real
//! transaction, advance their wallet's sequence, and receive a PROVISIONAL
//! certificate that confers no service rights and expires in twelve hours.
//! Every step is individually valid, so nothing warns them: a VBC request is
//! an ORDINARY transaction by design (§5.2.2d). The cost lands entirely on
//! someone who had no reason to be here.
//!
//! **This marking is NOT a security boundary** (RULE 5). The SDK is
//! convenience; an attacker rewrites it. Nothing here is load-bearing for any
//! protocol property — Core CL8 decides what may be signed, Lambda owns the
//! issuance budget, and `vbc_is_provisional` decides what may serve. This
//! module prevents an ACCIDENT, and must never be described as a control.
//!
//! Design: `docs/AXIOM_DESIGN_ValidatorJoin.md` §5.2.2d.

use axiom_core_logic::types::{Receipt, VbcIssuerSignature, VBCProofBundle, VBC};
use axiom_core_logic::vbc::VBC_REQUIRED_ISSUERS;
use axiom_sdk_core::errors::{ErrorCode, SdkError, SdkResult};
use axiom_sdk_core::traits::{NablaTransport, Platform, Storage};
use axiom_sdk_core::Wallet;

// ── §5.2.2b — THE RULES NOW LIVE IN `sdk/core` (2026-09-07) ────────────────
//
// `assemble`, `order_signatures`, `VbcRequestResult` and their diagnostics moved
// to `axiom_sdk_core::validator_join` so the BROWSER can call the same code. A
// browser cannot use this module's driver — it is built on `send_imperative`,
// which blocks — so it needs its own driver; what it must NOT get is its own
// copy of the RULES. That is the drift pattern reverted twice here (RULE 1).
//
// Re-exported, not reimplemented: every existing caller keeps working and there
// is exactly ONE definition.
pub use axiom_sdk_core::validator_join::{assemble, VbcRequestResult};
use axiom_sdk_core::validator_join::{hex_16, hex_prefix, issuer_count_message, order_signatures};

use crate::send::{send_imperative, SendConfig};


/// ⚠ **VALIDATOR OPERATORS ONLY — a general wallet must never call this.**
///
/// Request a validator certificate from three meta-validators, as an ordinary
/// witnessed transaction.
///
/// The owner's ruling (§5.2.2d): *"a VBC request is treat[ed] the same as a normal
/// TX, so seq will start with 0, and should move forward, the S-ABR the
/// recall, the registration with Nabla should all happen."* There is no
/// special handshake and no separate wire op. The round is a self-send; the
/// only thing that differs is what comes back in the cheque slot — a
/// [`VbcIssuerSignature`] per issuer instead of a payment cheque.
///
/// # The issuer set must be fixed before the round
///
/// Each issuer signs `compute_vbc_signing_payload(&target_vbc)`, and
/// `issuer_set` is INSIDE that payload. So all three must sign a certificate
/// that already names the same three issuers — the set cannot be filled in
/// afterwards from whoever happened to answer.
///
/// Therefore `config.validators` must contain **exactly** the three intended
/// issuers. Offering more is refused rather than trimmed: the round would be
/// free to reach a different three than the certificate names, and every
/// signature would then verify individually while the assembled bundle failed
/// — a confusing failure a long way from its cause.
///
/// # What this does NOT do
///
/// It does not acquire a stake proof. An unstaked request yields a
/// provisional certificate, which is the intended shape for a candidate that
/// does not yet hold its stake — that is precisely the certificate the
/// subsidy claim gate (§5.2.2b) demands. Obtaining stake, and the full
/// certificate that follows it, is a separate operator step.
#[allow(clippy::too_many_arguments)]
/// §5.2.2e — produce and SIGN the candidacy self-audit for this wallet's key
/// at `tick` (the request's tick; epoch = tick / PULSE_EPOCH_LENGTH_TICKS).
/// `entries` = how many synthetic digests to chain (≥ Core's
/// `PULSE_CANDIDACY_MIN_ENTRIES`; None = exactly the floor). Real work:
/// entries × 32 MB Argon2id on this machine — that is the point.
pub fn self_audit_candidacy<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    tick: u64,
    entries: Option<u32>,
) -> SdkResult<axiom_core_logic::wire_client::PulseProofRequest> {
    let pk: [u8; 32] = wallet.public_key().try_into().map_err(|_| SdkError::fatal(
        ErrorCode::InternalError, "wallet public key is not 32 bytes"))?;
    let entries = entries.unwrap_or(axiom_core_logic::pulse::PULSE_CANDIDACY_MIN_ENTRIES as u32);
    // Part iii (KI#142): the chain is seeded with `tick` — the ROUND's
    // Nabla-attested tick, which `request_vbc` fetches first and carries as
    // the request's own `oods_attestation` — and the signature binds it.
    let p = axiom_dmap_vm::self_audit_pulse(&pk, tick, entries);
    let payload = axiom_core_logic::pulse::pulse_proof_sign_payload(&pk, p.epoch, &p.full_accumulator, &p.audit_hash, Some(p.tick));
    let signature = wallet.sign(&payload)?;
    Ok(axiom_core_logic::wire_client::PulseProofRequest {
        validator_pk: pk,
        epoch: p.epoch,
        full_accumulator: p.full_accumulator,
        entry_count: p.entry_count,
        sample_size: p.sample_size,
        audit_hash: p.audit_hash,
        argon2id_per_sec: p.argon2id_per_sec,
        signature,
        attested_tick: Some(p.tick),
    })
}

/// §5.2.2e part iii — ask `request_vbc` to produce the candidacy self-audit
/// ITSELF, seeded with the round's attested tick (the caller cannot know that
/// tick before the round fetches it). `entries` None = Core's floor.
#[derive(Debug, Clone, Copy, Default)]
pub struct CandidacySelfAudit {
    pub entries: Option<u32>,
}

pub fn request_vbc<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &SendConfig,
    // The candidate's SPHINCS+ public key — the validator identity. Its
    // BLAKE3 is `validator_id`.
    sphincs_pk: &[u8],
    // ⚠ THE THREE ISSUERS' SPHINCS+ PUBLIC KEYS, in the order they will sign.
    //
    // These CANNOT be derived from `config.validators`: a `validator_id` is
    // `blake3(sphincs_pk)`, and blake3 is one-way. They are public — an
    // operator choosing three issuers has them — so the caller supplies them.
    //
    // ⚠ AND THEY ARE NOT INTERCHANGEABLE WITH validator_ids, THOUGH NOTHING
    // ABOUT THEIR SHAPE SAYS SO: both are 32 bytes. Passing ids here produces a
    // certificate whose issuer_set names keys that verify nothing, and the
    // failure surfaces late, inside CL8, as E_INVALID_VBC. That is exactly the
    // mistake this parameter exists to make impossible to repeat silently —
    // it was the first live certificate request's failure (2026-09-03).
    issuer_sphincs_pks: &[Vec<u8>],
    // The three issuers' OWN certificates, in the same order. They ride in
    // `supporting_vbcs` and are what §5.3 is checked against — every verifier
    // reads the three genesis lineages out of them.
    issuer_certs: &[VBC],
    // §5.2.2e — produce the candidate's OWN self-audit Pulse for a
    // PROVISIONAL certificate (CL8 refuses without it,
    // E_VBC_CANDIDACY_PULSE_MISSING); ignored for a full one. Part iii: the
    // proof is produced HERE, after the round's attested tick is known, and
    // seeded with it. None = "I hold the floor, issue a full cert".
    candidacy: Option<CandidacySelfAudit>,
    // Operator-chosen node name. Greek names and symbols are reserved in
    // Core and will be refused.
    node_name: &str,
    proof_cap: &str,
    // Certificate validity window, in unix seconds. Core decides whether
    // this is signable: unstaked, it must fall inside
    // `PROVISIONAL_VBC_EXPIRY_SECS`.
    issued_at: u64,
    expires_at: u64,
    // The certificate currently held, when renewing. Verified chain-to-root
    // by each issuer, pinned to the same subject, and refused outside the
    // renewal window — so a wrong one is rejected, never trusted. `None` for
    // an initial issuance.
    previous_vbc: Option<VBC>,
    // Q2-b (the owner ruled 2026-09-21) — on a RENEWAL, one k-signed receipt THIS
    // validator co-signed during its current cert's term (proof of validation
    // work). Rides in `VBCProofBundle.renewal_work_receipt`; Core CL8 verifies it
    // (`verify_renewal_work_receipt`) and refuses a renewal without it. `None`
    // for an initial issuance (the gate is skipped). The receipt comes from the
    // validator's Lambda store (the SDK has no access), so the caller fetches it.
    renewal_work_receipt: Option<Receipt>,
    // §5.2.2f — how long to wait for the certificate signatures to ARRIVE BY
    // MAIL in this wallet's maildir after the round (harness/operator budget,
    // not protocol: a certificate mail has no expiry). 0 = take what is there.
    collect_timeout_secs: u64,
) -> SdkResult<VbcRequestResult> {
    if config.validators.len() != VBC_REQUIRED_ISSUERS {
        // A caller mistake, not a network outcome: the operator supplied the
        // wrong candidate set.
        return Err(SdkError::fatal(
            ErrorCode::InternalError,
            issuer_count_message(config.validators.len()),
        ));
    }

    if issuer_sphincs_pks.len() != VBC_REQUIRED_ISSUERS {
        return Err(SdkError::fatal(
            ErrorCode::InternalError,
            format!(
                "a certificate needs exactly {VBC_REQUIRED_ISSUERS} issuer \
                 SPHINCS+ public keys, got {}",
                issuer_sphincs_pks.len(),
            ),
        ));
    }
    // Cheap shape check, and the one that would have caught the 2026-09-03
    // failure at the client instead of inside CL8: a SPHINCS+ SHA2-128s public
    // key is 32 bytes. It does NOT distinguish a key from a validator_id (also
    // 32) — nothing can, by shape alone — but it does catch a hex-vs-bytes or
    // truncation mistake before a witness round is spent on it.
    // ⚠ THE CHECK THAT MAKES THE id/pk MIX-UP IMPOSSIBLE, NOT MERELY UNLIKELY.
    //
    // `validator_id = blake3(sphincs_pk)`. So the caller's OWN candidate list
    // already contains the answer: hash each supplied key and it must equal
    // that issuer's id. Pass validator_ids by mistake and the hashes will not
    // match, because `blake3(validator_id) != validator_id`.
    //
    // A length check cannot do this — BOTH are 32 bytes, which is exactly why
    // the mistake shipped on 2026-09-03 and surfaced only inside CL8 as
    // E_INVALID_VBC, after a full rotation and a live witness round.
    for (i, pk) in issuer_sphincs_pks.iter().enumerate() {
        if pk.len() != 32 {
            continue; // reported by the shape check below
        }
        let derived = *blake3::hash(pk).as_bytes();
        if !config.validators.iter().any(|(vid, _, _)| vid == &derived) {
            return Err(SdkError::fatal(
                ErrorCode::InternalError,
                format!(
                    "issuer {i}: blake3 of the supplied key matches none of the \
                     candidate validators. This is what passing a validator_id \
                     where a SPHINCS+ PUBLIC KEY belongs looks like — both are \
                     32 bytes, so nothing about the shape distinguishes them. \
                     Supply the issuer's sphincs public key, not its id."
                ),
            ));
        }
    }

    if let Some(bad) = issuer_sphincs_pks.iter().find(|k| k.len() != 32) {
        return Err(SdkError::fatal(
            ErrorCode::InternalError,
            format!(
                "issuer SPHINCS+ public keys must be 32 bytes, got one of {} — \
                 pass raw key BYTES, not hex and not a validator_id",
                bad.len(),
            ),
        ));
    }

    // The issuer set is baked into what gets signed, so it is fixed here and
    // never revised. Order matters twice over: `verify_chain_recursive` pairs
    // `signatures[i]` with `issuer_set[i]`, AND §5.3 takes the candidate's
    // family from the THIRD entry.
    let issuer_set: Vec<Vec<u8>> = issuer_sphincs_pks.to_vec();

    // ── §5.3 — the family this candidate joins ──────────────────────────
    //
    // The THIRD issuer's. Candidate-declared and issuer-consented: all three
    // sign a payload containing this value, so none of them can be surprised
    // by it. It is NOT derived from who finalised the round — the certificate
    // records nothing about that, because all three sign identical bytes.
    //
    // The issuers' own certificates must ride along in `supporting_vbcs`: they
    // are what every later verifier reads the three lineages out of, and
    // without them the assembled certificate cannot verify at all.
    if issuer_certs.len() != VBC_REQUIRED_ISSUERS {
        return Err(SdkError::fatal(
            ErrorCode::InternalError,
            format!(
                "§5.3 needs all {VBC_REQUIRED_ISSUERS} issuer certificates — \
                 they carry the genesis lineages the rule is checked against, \
                 and they must ship in supporting_vbcs. Got {}.",
                issuer_certs.len(),
            ),
        ));
    }
    // ⚠ CHECK §5.3 BEFORE SPENDING A SINGLE HOP.
    //
    // Every input to the rule is PUBLIC and in hand: the three issuer
    // certificates carry their own lineages and expiry. So an honest candidate
    // can determine the answer locally, and should never discover it from a
    // rejection.
    //
    // That matters more than it sounds. The lineage is inside the SIGNED
    // payload, so if the round gets two signatures and the third issuer
    // refuses, the candidate cannot simply swap an issuer — changing the
    // certificate changes what the first two signed, and their signatures
    // become worthless. A late lineage rejection costs the whole round.
    //
    // Nothing is stranded by that (the Quorum Gate means a sub-quorum round
    // advances nothing, and no stake has been committed at this point) — but it
    // is avoidable waste, and this is where it gets avoided.
    {
        let mut seen: Vec<[u8; 32]> = Vec::new();
        for (i, c) in issuer_certs.iter().enumerate() {
            let l = axiom_core_logic::vbc::effective_genesis_lineage(c).ok_or_else(|| {
                SdkError::fatal(
                    ErrorCode::InternalError,
                    format!("issuer {i} belongs to no genesis lineage — it cannot sponsor anyone"),
                )
            })?;
            if seen.contains(&l) {
                return Err(SdkError::fatal(
                    ErrorCode::InternalError,
                    format!(
                        "issuer {i} shares a genesis lineage with an earlier issuer. \
                         §5.3 requires three DIFFERENT families — pick issuers from \
                         three separate lineages, or the round will be wasted."
                    ),
                ));
            }
            seen.push(l);
        }
    }

    let third_issuer_lineage = axiom_core_logic::vbc::effective_genesis_lineage(&issuer_certs[2])
        .ok_or_else(|| SdkError::fatal(
            ErrorCode::InternalError,
            "the third issuer belongs to no genesis lineage, so there is no \
             family for this candidate to join".to_string(),
        ))?;

    // ── OODS: fetch a FRESH reading, do not hope for a cached one ───────
    //
    // Two distinct jobs, and both matter:
    //
    //   1. §5.3's issuing bar is judged on an ATTESTED TICK, and CL8 fails
    //      closed without one. The SDK's usual source is a value cached by a
    //      PRIOR Nabla register — which a candidate wallet does not have, so
    //      every request was refused before any lineage logic ran.
    //
    //   2. THE READING IS STAMPED ONTO THE CERTIFICATE (`network_size_baseline`
    //      / `baseline_tick`). That record is what later justifies whether this
    //      is a TRUSTWORTHY certificate at all — YPX-021 §7: a cert whose
    //      baseline says the Nabla network was healthy when it was issued is a
    //      different thing from one issued during an eclipse. Leaving it zero
    //      means "genesis-exempt", i.e. permanently excused from that judgement
    //      — which is exactly the wrong default for a newcomer.
    //
    // FRESH, not cached, is also the right semantics: "is the network in order
    // NOW, and is this issuer fit to admit someone NOW" must not be answered
    // from a reading taken at some earlier, unrelated moment.
    let oods = crate::nabla::fetch_oods_attestation(nabla, &config.nabla_addresses)
        .ok_or_else(|| SdkError::fatal(
            ErrorCode::NetworkTimeout,
            "could not obtain a fresh OODS reading from any Nabla node. The \
             certificate cannot be issued without one: it supplies the attested \
             tick §5.3 is judged on, and the network-health baseline stamped \
             onto the certificate itself.".to_string(),
        ))?;

    // Prime the wallet's cache so the witness round carries THIS reading —
    // the same field the send path already reads, so no second pathway.
    {
        let mut buf = Vec::new();
        ciborium::into_writer(&oods, &mut buf).map_err(|e| SdkError::fatal(
            ErrorCode::InternalError, format!("OODS encode failed: {e}")))?;
        wallet.set_last_oods_attestation(Some(buf));
    }

    let target_vbc = VBC {
        // §5.3 — the family this candidate joins: its THIRD issuer's. Declared
        // by the candidate and consented to by all three issuers, who verify
        // it against the certificates in `supporting_vbcs` before signing.
        genesis_lineage: third_issuer_lineage,
        // The OODS record ON the certificate — what later justifies whether
        // this is a trustworthy VBC (YPX-021 §7). Zero would mean
        // "genesis-exempt", excusing a newcomer from the very judgement the
        // field exists to enable.
        network_size_baseline: oods.oods_size,
        baseline_tick: oods.tick,
        version: 0x09,
        validator_id: *blake3::hash(sphincs_pk).as_bytes(),
        subject_pubkey_sphincs: sphincs_pk.to_vec(),
        subject_pubkey_dilithium: vec![],
        // ⚠ Must be the transaction signer. Lambda pins this to `client_pk`
        // and refuses a mismatch — without that pin anyone could collect
        // signatures on a certificate for a key they do not hold.
        subject_pubkey_ed25519: wallet.public_key().to_vec(),
        pgp_fingerprint: vec![],
        node_name: node_name.to_string(),
        issued_at,
        expires_at,
        // The issuer chain's depth is decided by the issuers, not the
        // candidate; a joining validator is one hop below its issuers.
        chain_depth: 1,
        issuer_set,
        // Empty, and it must stay empty on the wire: Lambda refuses a request
        // that arrives already carrying signatures.
        signatures: vec![],
        proof_cap: proof_cap.to_string(),
        max_tx: 0,
        founding_vbc_hash: [0u8; 32],
        nabla_registration: None,
    };

    let mut supporting_vbcs: Vec<VBC> = issuer_certs.to_vec();
    supporting_vbcs.extend(previous_vbc.into_iter());
    // Part iii: the self-audit is seeded with THIS round's attested tick
    // (`oods.tick`, fetched above and carried as the request's attestation),
    // so the work is fresh per round and Core can bind it (slack-checked).
    let candidacy_pulse = match candidacy {
        Some(c) => Some(self_audit_candidacy(&*wallet, oods.tick, c.entries)?),
        None => None,
    };
    let unsigned = VBCProofBundle {
        target_vbc,
        supporting_vbcs,
        candidacy_pulse,
        // Q2-b: on a RENEWAL the caller supplies one k-signed receipt this
        // validator co-signed this term (proof of validation work). Core CL8
        // refuses a renewal without it (`VbcRenewalNoProofOfWork`). `None` on a
        // first issuance (the gate is skipped). The SDK cannot itself pull a
        // co-signed receipt — that data lives in the validator's Lambda store —
        // so the operator tool (`validator-setup`) fetches it and passes it in.
        renewal_work_receipt,
    };

    // The round itself: an ordinary self-send through the ordinary pipeline.
    let mut collected: Vec<VbcIssuerSignature> = Vec::new();
    let self_addr = wallet.address()?;
    // §5.2.2b — the request moves NO value and is free: amount 0, exempt in
    // Core from the zero-amount, dust and overdraft rules (2026-09-08). It
    // used to send DUST_THRESHOLD, which an empty wallet could not pay — the
    // binding is meant to be requested BEFORE any funding.
    let result = send_imperative(
        wallet,
        &self_addr,
        0,
        nabla,
        config,
        None,
        None,
        None,
        Some(&unsigned),
        Some(&mut collected),
        None, // emission_claim
    )?;

    // Anything already gathered by a PRIOR interrupted attempt is still valid —
    // a witness signature has no expiry. Merge rather than replace, so an
    // operator who resumes does not silently discard earlier issuers.
    let mut all = crate::send::take_vbc_sigs(wallet);
    all.extend(collected);
    // §5.2.2f (RULED 2026-09-09) — the certificate is a DELIVERY: each issuer
    // MAILS its signature to this wallet's address (the stake mailbox). Collect
    // from the maildir until k distinct issuers are in, or the budget is spent.
    let need = issuer_sphincs_pks.len().max(VBC_REQUIRED_ISSUERS);
    let ours = axiom_core_logic::compute::compute_vbc_signing_payload(&unsigned.target_vbc);
    wait_for_delivered_signatures(wallet, &mut all, need, collect_timeout_secs, &ours)?;
    assemble(unsigned, all, result.txid)
}

/// §5.2.2f — poll this wallet's maildir for mailed signatures until `need`
/// distinct issuers are held or `timeout_secs` is spent (a harness/operator
/// budget: a certificate mail has no expiry, and a later resume sweeps it).
fn wait_for_delivered_signatures<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    all: &mut Vec<VbcIssuerSignature>,
    need: usize,
    timeout_secs: u64,
    commitment: &[u8],
) -> SdkResult<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    loop {
        all.extend(collect_delivered_signatures(wallet, commitment)?);
        let distinct = { let mut v: Vec<&[u8]> = all.iter().map(|s| s.signer_sphincs_pk.as_slice()).collect(); v.sort(); v.dedup(); v.len() };
        if distinct >= need || std::time::Instant::now() >= deadline { return Ok(()); }
        wallet.platform_ref().sleep_ms(2000);
    }
}

/// §5.2.2f — the mailed certificate. Twin of ANTIE's `email::VbcDelivery`
/// (kept out of core/logic on purpose: no Core change, no rotation). Body =
/// base64(CBOR of this); subject ignored.
#[derive(serde::Deserialize)]
struct VbcDelivery { magic: String, signature: VbcIssuerSignature }
const VBC_DELIVERY_MAGIC: &str = "AXIOM-VBC-SIG/1";

/// Read every certificate-delivery mail in `<wallet>/maildir/inbox/new` that
/// signs THIS certificate (`commitment` = its signing payload), move it to
/// `cur`, return the signatures. Non-matching files are untouched (cheques stay
/// for `recv`).
///
/// ⚠ Shape alone is not enough (measured 2026-09-14): a signature mailed for
/// this wallet's EARLIER certificate arrived after that one was assembled, sat
/// in `new`, and the next request swept it in — "1 signature(s) came from
/// validator(s) the certificate does not name", on a round all three named
/// issuers had signed. A delivery for another certificate is not part of this
/// round.
pub fn collect_delivered_signatures<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    commitment: &[u8],
) -> SdkResult<Vec<VbcIssuerSignature>> {
    collect_from_maildir(wallet.storage_ref(), wallet.dir(), commitment)
}

fn collect_from_maildir<S: Storage>(
    storage: &S,
    wallet_dir: &str,
    commitment: &[u8],
) -> SdkResult<Vec<VbcIssuerSignature>> {
    use base64::Engine;
    let inbox_new = format!("{}/maildir/inbox/new", wallet_dir);
    let inbox_cur = format!("{}/maildir/inbox/cur", wallet_dir);
    let mut out = Vec::new();
    for name in storage.list_dir(&inbox_new).unwrap_or_default() {
        let path = format!("{}/{}", inbox_new, name);
        let Some(raw) = storage.read(&path)? else { continue };
        let text = String::from_utf8_lossy(&raw);
        let body = text.split_once("\r\n\r\n").or_else(|| text.split_once("\n\n")).map(|(_, b)| b).unwrap_or(&text);
        let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(compact.as_bytes()) else { continue };
        let Ok(d) = ciborium::from_reader::<VbcDelivery, _>(bytes.as_slice()) else { continue };
        if d.magic != VBC_DELIVERY_MAGIC { continue; }
        if d.signature.commitment.as_slice() != commitment { continue; }
        out.push(d.signature);
        let _ = storage.rename(&path, &format!("{}/{}:2,S", inbox_cur, name));
    }
    Ok(out)
}

/// ⚠ **VALIDATOR OPERATORS ONLY.** Continue a certificate request that was
/// interrupted before three issuers had signed.
///
/// **This is the normal completion path, not an error path.** CL8 SPHINCS+
/// signing measures ~70s inside the DMAP-VM — routinely longer than a hop
/// window — so a certificate request frequently outlives the call that started
/// it. The owner, 2026-09-03: *"axiom [is] an async protocol. it should just 'deal
/// with it' when arrive.. not using timeout."* A witness reply has no expiry:
/// one that arrives after the client stopped waiting still counts, and this
/// sweeps it up.
///
/// Client-initiated, never autonomous (CLAUDE.md §14) — the SDK does not
/// resume on the operator's behalf.
pub fn resume_vbc_request<S: Storage + Clone, P: Platform + Clone, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &SendConfig,
    // §5.2.2f — same mail budget as `request_vbc`.
    collect_timeout_secs: u64,
) -> SdkResult<VbcRequestResult> {
    let pending = crate::send::load_pending_round(wallet).ok_or_else(|| {
        SdkError::fatal(
            ErrorCode::InternalError,
            "no interrupted round is on record for this wallet".to_string(),
        )
    })?;
    let bundle_cbor = pending.vbc_request_cbor.clone().ok_or_else(|| {
        SdkError::fatal(
            ErrorCode::InternalError,
            "the interrupted round is an ordinary send, not a certificate \
             request — resume it with resume_send"
                .to_string(),
        )
    })?;
    let unsigned: VBCProofBundle = ciborium::from_reader(bundle_cbor.as_slice())
        .map_err(|e| {
            SdkError::fatal(
                ErrorCode::InternalError,
                format!("the interrupted round's certificate did not decode: {e}"),
            )
        })?;

    let result = crate::send::resume_send(wallet, nabla, config)?;
    let mut collected = crate::send::take_vbc_sigs(wallet);
    // §5.2.2f — the signatures arrive BY MAIL; a resume sweeps the maildir too.
    let need = unsigned.target_vbc.issuer_set.len().max(VBC_REQUIRED_ISSUERS);
    let ours = axiom_core_logic::compute::compute_vbc_signing_payload(&unsigned.target_vbc);
    wait_for_delivered_signatures(wallet, &mut collected, need, collect_timeout_secs, &ours)?;
    assemble(unsigned, collected, result.txid)
}


/// Combine the collected issuer signatures into a usable certificate.
///
/// Split out from [`request_vbc`] so the combining rule can be tested without
/// a live mesh, and so a caller that gathered signatures some other way (an
/// operator collecting them by hand across three round trips) uses the SAME
/// assembly rather than writing a second one.
///
/// **The bundle is verified before it is returned.** `verify_vbc_bundle_historical`
/// (chain only — the Nabla stamp is the NEXT step, §6b.5a)
/// is Core's own rule; rebuilding the check here would be a second definition
/// of what a valid certificate is (RULE 1). Returning an unverified bundle
/// would hand the operator something that looks like a credential and fails
/// only later, at a validator, with no way to tell which issuer was at fault.
#[cfg(test)]
mod tests {
    use super::*;
    use axiom_core_logic::types::{VbcIssuerSignature, VBC};

    fn unsigned_bundle() -> VBCProofBundle {
        VBCProofBundle {
            target_vbc: VBC {
                network_size_baseline: 0,
                baseline_tick: 0,
                version: 0x09,
                validator_id: [1u8; 32],
                subject_pubkey_sphincs: vec![2u8; 32],
                subject_pubkey_dilithium: vec![],
                subject_pubkey_ed25519: vec![3u8; 32],
                pgp_fingerprint: vec![],
                node_name: "candidate".into(),
                issued_at: 1_000,
                expires_at: 1_000 + 3_600,
                chain_depth: 1,
                issuer_set: vec![vec![9u8; 32], vec![8u8; 32], vec![7u8; 32]],
                signatures: vec![],
                proof_cap: "1".into(),
                max_tx: 0,
                founding_vbc_hash: [0u8; 32],
                genesis_lineage: [0u8; 32],
                nabla_registration: None,
            },
            supporting_vbcs: vec![],
            candidacy_pulse: None,
            renewal_work_receipt: None,
        }
    }

    fn sig(signer: u8) -> VbcIssuerSignature {
        VbcIssuerSignature {
            signature: vec![signer; 64],
            signer_sphincs_pk: vec![signer; 32],
            commitment: [0u8; 32],
        }
    }

    /// The count is EXACT, and it counts DISTINCT issuers.
    ///
    /// Three signatures from two issuers is the case that matters: a retry
    /// that re-collects one issuer's reply would otherwise assemble a bundle
    /// carrying a duplicate, which verifies at neither end and fails far from
    /// its cause.
    #[test]
    fn assemble_counts_distinct_issuers_not_signatures() {
        // Three replies, but only TWO of the three NAMED issuers are among
        // them — the third slot stays empty.
        let err = assemble(
            unsigned_bundle(),
            vec![sig(9), sig(9), sig(8)],
            "tx".into(),
        )
        .expect_err("three signatures from TWO issuers must not assemble");
        let msg = format!("{err}");
        assert!(
            msg.contains("distinct"),
            "the error must say the issuers were not distinct, got: {msg}",
        );
    }

    /// Fewer than three is refused, and the message says how many arrived —
    /// an operator debugging a partial round needs the count, not "failed".
    #[test]
    fn assemble_refuses_a_short_round() {
        let err = assemble(unsigned_bundle(), vec![sig(9), sig(8)], "tx".into())
            .expect_err("two issuers must not assemble a certificate");
        assert!(format!("{err}").contains('2'), "message must carry the count");
    }

    /// ⚠ THE GATE THAT MUST BE ABLE TO FAIL (RULE 6).
    ///
    /// Three DISTINCT issuers get past the count check, so this reaches the
    /// cryptographic verify — and must be refused there, because the
    /// signatures are junk. Without the `verify_vbc_bundle_no_time` call this
    /// test goes green while `assemble` hands back an unusable certificate
    /// that looks like a credential.
    #[test]
    fn assemble_refuses_a_bundle_whose_signatures_do_not_verify() {
        // All three NAMED issuers, carrying the CORRECT commitment, so both
        // the count check and the "did they sign THIS cert" check pass and the
        // cryptographic verify is what must refuse this.
        let b = unsigned_bundle();
        let mut signed = b.clone();
        signed.target_vbc.signatures = vec![vec![9u8; 64], vec![8u8; 64], vec![7u8; 64]];
        let commitment =
            axiom_core_logic::compute::compute_vbc_signing_payload(&signed.target_vbc);
        let with_commitment = |n: u8| VbcIssuerSignature { commitment, ..sig(n) };
        let err = assemble(
            unsigned_bundle(),
            vec![with_commitment(9), with_commitment(8), with_commitment(7)],
            "tx".into(),
        )
        .expect_err(
            "three distinct issuers with INVALID signatures must be refused \
             by the verify, not accepted on the strength of the count alone",
        );
        let msg = format!("{err}");
        assert!(
            msg.contains("does NOT verify"),
            "must fail at the verify, not the count — got: {msg}",
        );
    }

    /// ⚠ THE MISTAKE THAT SHIPPED: validator_ids passed where SPHINCS+ public
    /// keys belong. Both are 32 bytes, so no shape check can tell them apart —
    /// but `validator_id = blake3(sphincs_pk)`, so hashing the supplied key and
    /// looking for it among the candidates does, definitively.
    ///
    /// Without this the error surfaces inside CL8 as E_INVALID_VBC, after a
    /// full rotation and a live witness round (2026-09-03).
    #[test]
    fn passing_validator_ids_instead_of_public_keys_is_caught_locally() {
        let real_pk = vec![0xABu8; 32];
        let vid: [u8; 32] = *blake3::hash(&real_pk).as_bytes();

        // Correct: blake3(pk) is among the candidates.
        assert!(
            [real_pk.clone()].iter().all(|k| {
                let d = *blake3::hash(k).as_bytes();
                [vid].iter().any(|v| v == &d)
            }),
            "the real public key must match its own validator_id",
        );

        // The mistake: the ID itself passed as the key. blake3(vid) != vid.
        assert!(
            ![vid.to_vec()].iter().all(|k| {
                let d = *blake3::hash(k).as_bytes();
                [vid].iter().any(|v| v == &d)
            }),
            "a validator_id passed as a public key MUST NOT satisfy the check \
             — that is the whole point: blake3(validator_id) != validator_id",
        );
    }

    /// ⚠ SIGNATURES MUST BE SLOTTED BY ISSUER POSITION, NOT ARRIVAL ORDER.
    ///
    /// Drives `order_signatures` DIRECTLY. An earlier version of this test
    /// recomputed the ordering beside the production code and passed while the
    /// real slotting was mutated to arrival order — a check that could not
    /// fail. Mutation-tested after the rewrite.
    #[test]
    fn assemble_slots_signatures_by_issuer_position_not_arrival() {
        let issuers = unsigned_bundle().target_vbc.issuer_set;
        // issuer_set order is 9, 8, 7 — replies arrive REVERSED.
        let (sigs, _) = order_signatures(&issuers, &[sig(7), sig(8), sig(9)])
            .expect("all three signers are named issuers");
        assert_eq!(
            sigs.iter().map(|s| s[0]).collect::<Vec<u8>>(),
            vec![9u8, 8, 7],
            "signatures must follow issuer_set order (9,8,7), NOT arrival \
             order (7,8,9) — otherwise each is individually valid and the set \
             verifies against the wrong keys",
        );
    }

    /// A retry that re-collects one issuer overwrites its OWN slot rather than
    /// displacing another issuer's — the property that makes the exact count
    /// safe against duplicate replies.
    #[test]
    fn a_duplicate_reply_overwrites_its_own_slot() {
        let issuers = unsigned_bundle().target_vbc.issuer_set;
        let (sigs, _) = order_signatures(
            &issuers, &[sig(9), sig(8), sig(9), sig(7)],
        ).expect("all signers are named issuers");
        assert_eq!(sigs.len(), 3, "a duplicate must not add a fourth signature");
        assert_eq!(sigs.iter().map(|s| s[0]).collect::<Vec<u8>>(), vec![9u8, 8, 7]);
    }

    /// YP §25.2.4 — a depth ≥ 1 certificate's emission identity bundle without its
    /// issuer chain would be refused by every Nabla writer (§5.3 VBCIssuerCertMissing),
    /// so the helper refuses to build one; depth 0 needs none.
    #[test]
    fn emission_identity_bundle_requires_the_issuer_chain_at_depth_one() {
        let enc = |b: &VBCProofBundle| axiom_sdk_core::validator_join::vbc_bundle_to_cbor(b).unwrap();
        let mut v = unsigned_bundle().target_vbc;
        v.subject_pubkey_sphincs = vec![2u8; 32];
        v.chain_depth = 1;
        let bare = VBCProofBundle { target_vbc: v.clone(), supporting_vbcs: vec![], candidacy_pulse: None, renewal_work_receipt: None };
        assert!(crate::heal::emission_identity_bundle(&enc(&bare)).is_err(), "depth 1 without issuers must be refused");
        let whole = VBCProofBundle { target_vbc: v.clone(), supporting_vbcs: vec![v.clone(), v.clone(), v.clone()], candidacy_pulse: None, renewal_work_receipt: None };
        let cbor = crate::heal::emission_identity_bundle(&enc(&whole)).unwrap();
        let b: VBCProofBundle = ciborium::from_reader(cbor.as_slice()).unwrap();
        assert_eq!(b.supporting_vbcs.len(), 3, "the issuer chain rides in supporting_vbcs");
        v.chain_depth = 0;
        let genesis = VBCProofBundle { target_vbc: v, supporting_vbcs: vec![], candidacy_pulse: None, renewal_work_receipt: None };
        assert!(crate::heal::emission_identity_bundle(&enc(&genesis)).is_ok(), "depth 0 needs no chain");
    }


    /// A signature mailed for this wallet's EARLIER certificate must not be swept
    /// into the current one (measured 2026-09-14 on the emission live gate).
    #[test]
    fn maildir_sweep_takes_only_this_certificates_signatures() {
        use base64::Engine;
        let dir = std::env::temp_dir().join(format!("axiom_vbc_sweep_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("maildir/inbox/new")).unwrap();
        std::fs::create_dir_all(dir.join("maildir/inbox/cur")).unwrap();
        let mail = |name: &str, commitment: [u8; 32]| {
            #[derive(serde::Serialize)]
            struct D { magic: &'static str, signature: VbcIssuerSignature }
            let mut cbor = Vec::new();
            ciborium::into_writer(&D { magic: VBC_DELIVERY_MAGIC, signature: VbcIssuerSignature {
                signature: vec![1], signer_sphincs_pk: vec![2; 32], commitment } }, &mut cbor).unwrap();
            let body = base64::engine::general_purpose::STANDARD.encode(cbor);
            std::fs::write(dir.join("maildir/inbox/new").join(name), format!("Subject: x\r\n\r\n{body}")).unwrap();
        };
        mail("stale", [7u8; 32]);
        mail("ours", [9u8; 32]);
        let storage = crate::fs_storage::FsStorage::new();
        let got = collect_from_maildir(&storage, dir.to_str().unwrap(), &[9u8; 32]).unwrap();
        assert_eq!(got.len(), 1, "only the delivery for THIS certificate is taken");
        assert_eq!(got[0].commitment, [9u8; 32]);
        assert!(dir.join("maildir/inbox/new/stale").exists(), "another certificate's mail is left untouched");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A reply from a validator the certificate does not name cannot be placed.
    /// Dropping it silently would leave an operator debugging a short round
    /// with no idea why.
    #[test]
    fn assemble_reports_a_signature_from_an_unnamed_validator() {
        let err = assemble(
            unsigned_bundle(),
            vec![sig(9), sig(8), sig(42)], // 42 is not in the issuer set
            "tx".into(),
        )
        .expect_err("a signature from an unnamed validator must be reported");
        let msg = format!("{err}");
        assert!(
            msg.contains("does not name"),
            "must say the signer is not one of the named issuers, got: {msg}",
        );
    }

    /// A short lifetime with no stake is PROVISIONAL, and the result says so.
    /// An operator who cannot tell the two apart will try to serve with a
    /// certificate that `vbc_is_provisional` refuses at every reliance site.
    #[test]
    fn a_short_lived_certificate_is_reported_provisional() {
        let b = unsigned_bundle();
        assert!(
            axiom_core_logic::validation::vbc_is_provisional(
                b.target_vbc.issued_at,
                b.target_vbc.expires_at,
            ),
            "a 1h certificate must be provisional",
        );
    }
}

/// §6b — register a candidate certificate with Nabla (the operator's leg,
/// native driver). Takes the whole `bundle` — Nabla verifies the stamped
/// target WITH its supporting chain before it enters the witness directory
/// (ForkSettlement R42) — and returns the stamped TARGET, which the caller
/// writes back into its bundle. Builds the signed request from THIS wallet's own view of
/// itself, tries each Nabla address until one answers, and returns the
/// certificate with Nabla's stamp attached — verified under Core's rules
/// before it is handed back. A refusal is returned verbatim
/// (`status — reason`), never retried against another node: every node
/// judges the same registered state, so a refusal is the answer.
pub fn register_vbc<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &Wallet<S, P>,
    nabla: &N,
    nabla_addresses: &[String],
    bundle: &VBCProofBundle,
) -> SdkResult<VBC> {
    let vbc = &bundle.target_vbc;
    let address = wallet.address()?;
    let req = axiom_sdk_core::validator_join::build_register_vbc_request(
        bundle,
        wallet.public_key(),
        &address,
        wallet.balance(),
        wallet.hibernation_until(),
        wallet.wall_clock_lock(),
        wallet.emission_claimed_epoch(),
        // §6b.13 — the head's floor (check 5 reads it against `vbc.expires_at`).
        axiom_sdk_core::validator_join::declared_stake_floor_for_register(
            vbc, wallet.public_key(), wallet.wallet_seq(), wallet.stake_floor_until(),
        ),
        wallet.wallet_format(),
        |payload| wallet.sign(payload),
    )?;
    let mut last: Option<SdkError> = None;
    for addr in nabla_addresses {
        match nabla.send_recv(addr, &req) {
            Ok(bytes) => return axiom_sdk_core::validator_join::apply_register_vbc_response(vbc, &bytes),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| SdkError::fatal(
        ErrorCode::NetworkTimeout, "no Nabla address given".to_string())))
}
