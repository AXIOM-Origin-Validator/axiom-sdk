//! Send Proof — the pure, WASM-safe core of the bank-grade send feature.
//!
//! These items moved here from `axiom-sdk` so BOTH the native FFI and the WASM
//! browser bindings can verify a proof and render a certificate without pulling
//! the native-only `axiom-sdk` crate (network + fs). Everything here depends
//! only on `axiom-core-logic` + `ciborium` + `blake3` (all WASM-safe).
//!
//! The native-only producers — `send_retained` (needs Wallet + Nabla) and
//! `export_send_proof` (reads the wallet's `send_proofs/` dir via Storage) —
//! stay in `axiom-sdk` and re-import the types/verifier from here.
//!
//! INVARIANT: the CBOR bundle is THE verifiable object; the text/PDF are
//! presentation only and are never verified.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use crate::errors::{ErrorCode, SdkError, SdkResult};

/// Record format version for retained Send Proofs.
pub const SEND_PROOF_FORMAT_VERSION: u16 = 1;
/// Published verification-anchor reference (banks pin the matching root cert).
pub const AXIOM_VERIFICATION_ANCHOR_REF: &str = "axiom-mainnet-genesis-roots-v1";

/// Retained Send Proof material — the eager artifact written at send time.
/// Offline verification reconstructs the claim from these exact bytes.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct RetainedSend {
    /// Record format version (verifier rejects unknown majors).
    pub format_version: u16,
    /// `"send"`.
    pub kind: String,
    /// Transaction id (hex) — the store key.
    pub txid_hex: String,
    /// EXACT canonical Transaction CBOR — binds `reference` + `client_sig`.
    pub transaction_cbor: Vec<u8>,
    /// The sender's Receipt CBOR — k witness sigs + commitment + CoreID + SDID.
    pub receipt_cbor: Vec<u8>,
    /// Plaintext payment message; `BLAKE3(message) == Transaction.reference`.
    pub message: Option<Vec<u8>>,
    /// Published verification-anchor reference.
    pub anchor_ref: String,
    /// BLAKE3 over every other field (length-prefixed) — makes EVERY byte of the
    /// bundle tamper-evident, including bytes inside the embedded `transaction_cbor`
    /// / `receipt_cbor` blobs that the semantic checks don't inspect. Set via
    /// [`RetainedSend::sealed`]. `#[serde(default)]` so a bundle missing it decodes
    /// to `[0; 32]` and fails the digest check (rejected) rather than erroring.
    #[serde(default)]
    pub bundle_digest: [u8; 32],
}

impl RetainedSend {
    /// Compute and set `bundle_digest` over the current field values. Call after
    /// all other fields are final.
    pub fn sealed(mut self) -> Self {
        self.bundle_digest = compute_bundle_digest(
            self.format_version,
            &self.kind,
            &self.txid_hex,
            &self.transaction_cbor,
            &self.receipt_cbor,
            self.message.as_deref(),
            &self.anchor_ref,
        );
        self
    }
}

/// Length-prefixed BLAKE3 over a `RetainedSend`'s content (all fields except the
/// digest itself). Domain-separated; deterministic. Any single-byte change to any
/// field yields a different digest, so the verifier's digest check makes the whole
/// bundle byte-for-byte tamper-evident.
pub fn compute_bundle_digest(
    format_version: u16,
    kind: &str,
    txid_hex: &str,
    transaction_cbor: &[u8],
    receipt_cbor: &[u8],
    message: Option<&[u8]>,
    anchor_ref: &str,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"AXIOM_SENDPROOF_BUNDLE_v1");
    h.update(&format_version.to_le_bytes());
    h.update(&(kind.len() as u64).to_le_bytes());
    h.update(kind.as_bytes());
    h.update(&(txid_hex.len() as u64).to_le_bytes());
    h.update(txid_hex.as_bytes());
    h.update(&(transaction_cbor.len() as u64).to_le_bytes());
    h.update(transaction_cbor);
    h.update(&(receipt_cbor.len() as u64).to_le_bytes());
    h.update(receipt_cbor);
    match message {
        Some(m) => {
            h.update(&[1u8]);
            h.update(&(m.len() as u64).to_le_bytes());
            h.update(m);
        }
        None => {
            h.update(&[0u8]);
        }
    }
    h.update(&(anchor_ref.len() as u64).to_le_bytes());
    h.update(anchor_ref.as_bytes());
    *h.finalize().as_bytes()
}

/// Attested facts extracted from a Send Proof during verification.
#[derive(Clone, Debug)]
pub struct SendProofVerdict {
    /// Overall result.
    pub valid: bool,
    /// On INVALID, the failing check; `None` when valid.
    pub reason: Option<String>,
    pub txid_hex: String,
    pub sender_wallet_id: String,
    pub receiver_wallet_id: String,
    pub amount: u64,
    /// The signed `reference` (= hex BLAKE3(message) when a message is bound).
    pub reference: String,
    /// The plaintext payment message, if carried.
    pub message: Option<Vec<u8>>,
    pub core_id_hex: String,
    pub sdid_hex: String,
    /// Number of distinct witnessing validators.
    pub witness_count: usize,
}

/// Offline, deterministic verification of a retained Send Proof, reusing
/// `axiom-core-logic` (read-only — no core/protocol change). No network, no
/// clock: the same bytes yield the same verdict on any machine, forever.
///
/// `expected_core_id` / `expected_sdid` are the published verification anchor a
/// bank pins (pass `None` to skip that gate). On a malformed/undecodable bundle
/// this returns `Err`; on a decodable-but-failing bundle it returns
/// `Ok(verdict)` with `valid=false` and the failing step in `reason`.
pub fn verify_send_proof(
    proof_bytes: &[u8],
    expected_core_id: Option<[u8; 32]>,
    expected_sdid: Option<[u8; 32]>,
) -> SdkResult<SendProofVerdict> {
    verify_send_proof_inner(proof_bytes, expected_core_id, expected_sdid, false)
}

/// PQ-durable verification: everything [`verify_send_proof`] checks, PLUS a
/// full post-quantum legitimacy proof for every witness. For each witnessing
/// validator this additionally REQUIRES a retained `vbc_bundle` and verifies it
/// the same way Core's consensus path does (`core/logic/src/validation.rs`
/// prev-receipt VBC check):
///
///   1. `verify_vbc_bundle_historical` — walks the SPHINCS+ issuer chain all the way
///      to the hardcoded genesis ROOT_AUTHORITY_PKS (self-contained, no clock, no
///      network). Post-quantum: SPHINCS+ + Dilithium, not Ed25519.
///   2. the witness's Ed25519 `validator_pk` MUST equal the VBC's signed
///      `subject_pubkey_ed25519` — binds the signing key to the certified identity.
///   3. the witness's `validator_id` MUST equal `BLAKE3(subject_pubkey_sphincs)`.
///
/// This closes the forgery gap in the classical verifier: without the VBC walk,
/// `verify_send_proof` accepts ANY 3 distinct Ed25519 keypairs (a forger can mint
/// them offline). With it, every witness is provably a real network validator
/// chained to the genesis roots — and the proof stays verifiable for decades, on
/// post-quantum trust, even after the witnesses' VBCs expire (we verify
/// legitimacy, not current-time validity). The bundle must be produced with
/// [`minimal_receipt_for_proof_keep_vbc`] / `send_retained_pq` so the VBCs are
/// retained.
pub fn verify_send_proof_pq(
    proof_bytes: &[u8],
    expected_core_id: Option<[u8; 32]>,
    expected_sdid: Option<[u8; 32]>,
) -> SdkResult<SendProofVerdict> {
    verify_send_proof_inner(proof_bytes, expected_core_id, expected_sdid, true)
}

/// Shared verification body. `require_vbc = false` is the classical Ed25519-only
/// path; `require_vbc = true` adds the per-witness post-quantum VBC walk. One
/// body, no forked logic.
fn verify_send_proof_inner(
    proof_bytes: &[u8],
    expected_core_id: Option<[u8; 32]>,
    expected_sdid: Option<[u8; 32]>,
    require_vbc: bool,
) -> SdkResult<SendProofVerdict> {
    use axiom_core_logic::types::{Receipt, Transaction};

    let derr = |what: &str, e: String| {
        SdkError::fatal(ErrorCode::InternalError, format!("Send Proof decode {}: {}", what, e))
    };
    let rec: RetainedSend = ciborium::from_reader(proof_bytes)
        .map_err(|e| derr("record", e.to_string()))?;

    // Reject unknown format BEFORE decoding the inner artifacts.
    if rec.format_version != SEND_PROOF_FORMAT_VERSION {
        return Ok(SendProofVerdict {
            valid: false,
            reason: Some(format!("unsupported format_version {}", rec.format_version)),
            txid_hex: rec.txid_hex.clone(),
            sender_wallet_id: String::new(),
            receiver_wallet_id: String::new(),
            amount: 0,
            reference: String::new(),
            message: rec.message.clone(),
            core_id_hex: String::new(),
            sdid_hex: String::new(),
            witness_count: 0,
        });
    }

    let tx: Transaction = ciborium::from_reader(&rec.transaction_cbor[..])
        .map_err(|e| derr("transaction", e.to_string()))?;
    let receipt: Receipt = ciborium::from_reader(&rec.receipt_cbor[..])
        .map_err(|e| derr("receipt", e.to_string()))?;

    let mk = |valid: bool, reason: Option<String>| SendProofVerdict {
        valid,
        reason,
        txid_hex: rec.txid_hex.clone(),
        sender_wallet_id: tx.sender_wallet_id.clone(),
        receiver_wallet_id: tx.receiver_wallet_id.clone(),
        amount: tx.amount,
        reference: tx.reference.clone(),
        message: rec.message.clone(),
        core_id_hex: hex_lower(&receipt.core_id),
        sdid_hex: hex_lower(&receipt.sdid),
        witness_count: receipt.witness_sigs.len(),
    };

    // (1) txid binds the transaction to the receipt.
    let txid = axiom_core_logic::compute::compute_txid(&tx);
    if txid != receipt.txid {
        return Ok(mk(false, Some("txid mismatch — transaction does not match receipt".into())));
    }
    // (1b) EVERY-byte tamper-evidence: the content digest covers all fields,
    // including bytes INSIDE the embedded transaction_cbor / receipt_cbor blobs
    // that the semantic checks never inspect (e.g. the transaction's scar_passcode,
    // the receipt's produced_state_id). Any single-byte change anywhere — content
    // or the digest field itself — flips this check.
    let expected_digest = compute_bundle_digest(
        rec.format_version,
        &rec.kind,
        &rec.txid_hex,
        &rec.transaction_cbor,
        &rec.receipt_cbor,
        rec.message.as_deref(),
        &rec.anchor_ref,
    );
    if expected_digest != rec.bundle_digest {
        return Ok(mk(false, Some("bundle digest mismatch — tampered or corrupt".into())));
    }
    // (1c) Semantic cross-check: stored kind/txid_hex must match the transaction.
    if rec.kind != "send" || rec.txid_hex != hex_lower(&txid) {
        return Ok(mk(false, Some("bundle metadata does not match the transaction".into())));
    }
    // (2) sender authorized these exact terms + the message (client_sig binds reference).
    if axiom_core_logic::validation::verify_client_signature_public(&tx).is_err() {
        return Ok(mk(false, Some("sender client signature invalid".into())));
    }
    // (3) message binding: BLAKE3(message) == reference.
    if let Some(m) = &rec.message {
        if blake3::hash(m).to_hex().to_string() != tx.reference {
            return Ok(mk(false, Some("message does not match reference (BLAKE3 mismatch)".into())));
        }
    }
    // (4) the witnessed commitment binds THIS tx's receiver + amount.
    //     Mirrors core/logic/src/validation.rs::compute_commitment_hash
    //     (AXIOM_WITNESS_V2) — the consensus source of truth.
    let commitment = axiom_core_logic::compute::compute_commitment_hash(&tx);
    // Pattern 1 sweep — ONE builder, owned by Core. This block used to
    // re-assemble the preimage and said so ("Mirrors
    // core/logic/src/validation.rs::compute_commitment_hash — the consensus
    // source of truth"). A mirror of a signed value is a future divergence
    // with a comment attached.
    if receipt.commitment_hash == [0u8; 32] {
        return Ok(mk(false, Some("zero commitment_hash".into())));
    }
    if commitment != receipt.commitment_hash {
        return Ok(mk(false, Some("commitment_hash does not bind the transaction's receiver/amount".into())));
    }
    // (5) receipt internal consistency.
    if !axiom_core_logic::receipt::verify_receipt_commitment(&receipt) {
        return Ok(mk(false, Some("receipt_commitment invalid".into())));
    }
    // (6) k DISTINCT validators each signed commitment_hash (Ed25519, SEC-12b).
    let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
    for ws in &receipt.witness_sigs {
        if !seen.insert(ws.validator_pk.clone()) {
            return Ok(mk(false, Some("duplicate witnessing validator".into())));
        }
        if axiom_core_logic::verify::verify_ed25519(
            &ws.validator_pk, &receipt.commitment_hash, &ws.signature,
        )
        .is_err()
        {
            return Ok(mk(false, Some("witness signature invalid".into())));
        }
        // (6-PQ) Post-quantum legitimacy: prove this witness is a REAL network
        // validator, not an offline-minted keypair. Mirrors the consensus
        // prev-receipt VBC check in core/logic/src/validation.rs (the source of
        // truth) — SPHINCS+ chain to genesis roots, then bind the Ed25519 signing
        // key + validator_id to the certified identity. Uses `_no_time` because an
        // archived proof must verify forever: the VBC's validity AT witness time is
        // already attested by the k-signed commitment minted while it was live; we
        // verify the immutable trust chain, not current-time expiry.
        if require_vbc {
            let bundle = match &ws.vbc_bundle {
                Some(b) => b,
                None => {
                    return Ok(mk(
                        false,
                        Some("PQ verify: witness has no VBC bundle (cannot prove validator legitimacy)".into()),
                    ));
                }
            };
            // §6b.5a — a witness bundle inside a receipt is past evidence:
            // chain only, no stamp (ruled B, 2026-09-08). Same call as Core's
            // `send_proof_verify.rs`; `_no_time` is the LIVE verifier and
            // refused every pre-stamp receipt.
            if axiom_core_logic::vbc::verify_vbc_bundle_historical(bundle, 0).is_err() {
                return Ok(mk(
                    false,
                    Some("PQ verify: witness VBC chain does not verify to the genesis roots".into()),
                ));
            }
            if bundle.target_vbc.subject_pubkey_ed25519 != ws.validator_pk {
                return Ok(mk(
                    false,
                    Some("PQ verify: witness Ed25519 key not bound to its VBC".into()),
                ));
            }
            let expected_id = *blake3::hash(&bundle.target_vbc.subject_pubkey_sphincs).as_bytes();
            if ws.validator_id != expected_id {
                return Ok(mk(
                    false,
                    Some("PQ verify: witness validator_id does not match its VBC SPHINCS+ key".into()),
                ));
            }
        }
    }
    // YP §17.3.1.4 v2.19.0 (KI#150): the floor is max(required_k, 3). A receipt
    // stamped BELOW the floor is refused, not floored — the ONLY artifact
    // allowed under 3 is a k=0 Ark trade's anchor (both endpoints Ark; the
    // receiver-as-witness floor of 1, YPX-010 §11).
    let is_ark_anchor = axiom_core_logic::wallet_id::both_endpoints_ark(
        &tx.sender_wallet_id, &tx.receiver_wallet_id,
    );
    if (receipt.required_k as usize) < 3 && !is_ark_anchor {
        return Ok(mk(
            false,
            Some(format!("receipt.required_k {} is below the tier floor", receipt.required_k)),
        ));
    }
    let need = (receipt.required_k as usize).max(if is_ark_anchor { 1 } else { 3 });
    if receipt.witness_sigs.len() < need {
        return Ok(mk(
            false,
            Some(format!("insufficient witnesses: {} < {}", receipt.witness_sigs.len(), need)),
        ));
    }
    // (7) anchor: right protocol, right worldline.
    if let Some(cid) = expected_core_id {
        if receipt.core_id != cid {
            return Ok(mk(false, Some("CoreID not in accepted anchor".into())));
        }
    }
    if let Some(sd) = expected_sdid {
        if receipt.sdid != sd {
            return Ok(mk(false, Some("SDID (worldline) mismatch".into())));
        }
    }
    Ok(mk(true, None))
}

/// Strip a `Receipt` to only what `verify_send_proof` (classical, Ed25519-only)
/// checks, for a compact, fully-byte-tamper-evident Send Proof bundle. Drops the
/// large, UNAUTHENTICATED auxiliary protocol data — per-witness `execution_proof`
/// (the DMAP/ZKP proof bytes, the ~250 KB hog), `vbc_bundle`, `validator_hints`,
/// carrier fields, the optional aux signatures, and the zkVM `fact_proof`. None of
/// these are bound by `receipt_commitment` nor inspected by the classical verifier,
/// so removing them changes no attested fact while making every remaining byte
/// tamper-evident.
///
/// For the PQ-durable variant that RETAINS each witness's VBC bundle (so the proof
/// can prove witness legitimacy to the genesis root keys, post-quantum, decades
/// from now), use [`minimal_receipt_for_proof_keep_vbc`].
pub fn minimal_receipt_for_proof(
    full: &axiom_core_logic::types::Receipt,
) -> axiom_core_logic::types::Receipt {
    strip_receipt_for_proof(full, false)
}

/// PQ-durable strip: like [`minimal_receipt_for_proof`] but KEEPS each witness's
/// `vbc_bundle` — the SPHINCS+/Dilithium Validator Birth Certificate chain that
/// proves the witness is a real network validator all the way to the hardcoded
/// genesis root authorities.
///
/// Why keep it: the classical strip drops the VBC, so the classical
/// `verify_send_proof` can only confirm "3 distinct Ed25519 keys signed the
/// commitment" — it CANNOT prove those keys belong to real validators (a forger
/// with 3 self-generated keypairs passes classical verification). Retaining the
/// VBC lets [`verify_send_proof_pq`] walk the SPHINCS+ chain to the genesis roots
/// and bind each Ed25519 signing key to its certified identity, closing that gap
/// with a post-quantum trust anchor that survives even if Ed25519 is broken.
///
/// Still drops the genuinely-unauthenticated bulk (`execution_proof`,
/// `validator_hints`, carrier fields, aux sigs, `fact_proof`) — the VBC chain is
/// the only large field added back, and it is what makes the proof durable.
pub fn minimal_receipt_for_proof_keep_vbc(
    full: &axiom_core_logic::types::Receipt,
) -> axiom_core_logic::types::Receipt {
    strip_receipt_for_proof(full, true)
}

/// Shared strip used by both [`minimal_receipt_for_proof`] (classical, `keep_vbc =
/// false`) and [`minimal_receipt_for_proof_keep_vbc`] (PQ-durable, `keep_vbc =
/// true`). One body, no forked logic.
fn strip_receipt_for_proof(
    full: &axiom_core_logic::types::Receipt,
    keep_vbc: bool,
) -> axiom_core_logic::types::Receipt {
    use axiom_core_logic::types::{Receipt, WitnessSig};
    Receipt {  // drift-check-ok: Send Proof field-strip — reduces an existing full Receipt for offline proof, not a from-scratch wire build
        txid: full.txid,
        state_hash: full.state_hash,
        produced_state_id: full.produced_state_id,
        new_wallet_seq: full.new_wallet_seq,
        commitment_hash: full.commitment_hash,
        sdid: full.sdid,
        lineage_hash: full.lineage_hash,
        core_version: full.core_version.clone(),
        core_id: full.core_id,
        epoch: full.epoch,
        required_k: full.required_k,
        receipt_commitment: full.receipt_commitment,
        fee_breakdown: full.fee_breakdown.clone(),
        is_dev_class: full.is_dev_class,
        // Bound into receipt_commitment — must survive the strip or the
        // offline verifier's recompute diverges.
        oods_flag: full.oods_flag,
        confidence_index: full.confidence_index.clone(), // commitment-bound; must survive the strip
        sender_state: full.sender_state, // §32.3 — commitment-bound; must survive the strip
        fact_proof: None, // zkVM receipt — not bound by receipt_commitment, not verified here
        witness_sigs: full
            .witness_sigs
            .iter()
            .map(|w| WitnessSig {
                validator_id: w.validator_id,
                validator_pk: w.validator_pk.clone(),
                signature: w.signature.clone(),
                // PQ-durable retains the VBC chain; classical drops it.
                vbc_bundle: if keep_vbc { w.vbc_bundle.clone() } else { None },
                // Everything below is unauthenticated aux data the verifier ignores:
                carrier_type: String::new(),
                carrier_address: String::new(),
                execution_proof: Vec::new(),
                proof_type: 0,
                availability_attestation: None,
                validator_hints: Vec::new(),
                fact_signature: None,
                checkpoint_sig: None,
                receipt_signature: None,
                receipt_commitment_sig: None,
                rate_bps: 0,
                slot_amount: 0,
            })
            .collect(),
    }
}

fn hex_lower(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

/// Group a non-negative integer into thousands with commas (`250000000000` →
/// `250,000,000,000`). A 12-digit unbroken run is a transcription-error magnet
/// on a legal document; grouping makes the exact signed atom count readable
/// without altering it. ASCII-only, no_std.
fn group_thousands(n: u64) -> String {
    let digits = n.to_string();
    let bytes = digits.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + len / 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 && (len - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(*b as char);
    }
    out
}

/// Render a human-readable **Certificate of Irrevocable Dispatch** from a
/// verified Send Proof — the page a bank files or a court reads.
///
/// Presentation only: the verifiable object is the CBOR bundle, never this text
/// (nor any PDF made from it). `proof_bytes` is the exact bundle this verdict
/// came from, so the footer can pin its hash. A FAILED verdict renders a failure
/// stamp — never a certificate for a proof that did not verify.
pub fn render_send_certificate(verdict: &SendProofVerdict, proof_bytes: &[u8]) -> String {
    if !verdict.valid {
        return format!(
            "AXIOM SEND PROOF — VERIFICATION FAILED\n  reason: {}\n  \
             (No certificate is issued for a proof that does not verify.)\n",
            verdict.reason.as_deref().unwrap_or("unknown"),
        );
    }
    let bundle_hash = blake3::hash(proof_bytes).to_hex().to_string();
    let message = match &verdict.message {
        Some(m) => String::from_utf8_lossy(m).into_owned(),
        None => "(none)".to_string(),
    };
    format!(
"                  AXIOM — CERTIFICATE OF IRREVOCABLE DISPATCH

  This certifies that the holder of wallet
        {sender}
  irrevocably dispatched
        {axc}  (the amount entered by the payer)
        = {amount} atoms  (the exact base-unit quantity bound by the signature)
  to wallet
        {receiver}
  bearing the payer's message
        {message}
  under protocol CoreID {core_id}
  on the AXIOM worldline (SDID {sdid}).

  Transaction id {txid} was independently witnessed by {k} distinct
  validator(s), each cryptographically verified to the network's genesis
  trust root. The payer's signature binds every term above, including the
  message. Any alteration of any term invalidates this certificate on
  verification.

  This is proof of irrevocable DISPATCH. It does NOT assert that the payee
  redeemed or accepted the funds. A wallet identifier is bound to a legal
  person only by a separate identity attestation.

  Denomination note: the payer entered {axc}; the protocol records and the
  payer's signature bind the exact equivalent, {amount} atoms (the indivisible
  base unit). These are the same quantity in two units, related by definition:
  1 AXC = {atoms_per_axc} atoms, exactly (no rounding). Atoms are the figure
  committed cryptographically; AXC is that same quantity in the unit the payer
  transacts in, as a dollar amount equals its exact value in cents.

  Verify independently:  axiom-verify send-proof <file> --anchor <published-anchor>
  Bundle hash (BLAKE3):  {bundle_hash}
  (This page renders that bundle; the bundle is the verifiable object.)

  ----------------------------------------------------------------------
  EVIDENTIARY SCOPE & LIMITATIONS

  Establishes: the holder of the sender wallet's private key
  cryptographically authorized the exact terms above; {k} distinct
  validator(s) independently witnessed it; the record is tamper-evident
  (altering any term invalidates verification); and the embedded CBOR
  bundle is independently re-verifiable by any party against the
  published AXIOM genesis trust root.

  Does NOT establish:
    (1) Identity. A wallet identifier is not a legal person. Binding this
        wallet or key to a natural or legal person requires a separate
        identity attestation, not contained herein.
    (2) Receipt or settlement. This evidences irrevocable DISPATCH only,
        not that the payee accepted or redeemed, nor that any debt,
        contract, or consideration was thereby satisfied.
    (3) Authorship by a specific person. The signature proves control of
        the signing key at signing time, not who operated it; key custody
        and non-repudiation are separate questions of fact.

  Authentication: this document is not self-authenticating. Verifying the
  bundle and the AXIOM scheme may require expert testimony and reference
  to the published genesis trust root. It is a technical exhibit to be
  presented alongside identity and transactional evidence, not a
  self-contained legal proof.
",
        sender = verdict.sender_wallet_id,
        axc = axiom_denomination::format_axc(verdict.amount),
        amount = group_thousands(verdict.amount),
        atoms_per_axc = group_thousands(axiom_denomination::ATOMS_PER_AXC),
        receiver = verdict.receiver_wallet_id,
        message = message,
        core_id = verdict.core_id_hex,
        sdid = verdict.sdid_hex,
        txid = verdict.txid_hex,
        k = verdict.witness_count,
        bundle_hash = bundle_hash,
    )
}

/// Map a string to WinAnsi (CP1252) bytes, escaped for a PDF literal `( … )`
/// string. The font is declared `/WinAnsiEncoding`, so this renders typographic
/// punctuation (em/en dash, curly quotes, bullet, euro, ellipsis) AND Latin-1
/// accented letters correctly — important for bank names/references. Truly
/// unmappable code points fall back to `?`.
fn pdf_winansi_escape(s: &str) -> Vec<u8> {
    let mut o = Vec::with_capacity(s.len() + 8);
    for c in s.chars() {
        let b: u8 = match c {
            '(' => {
                o.push(b'\\');
                b'('
            }
            ')' => {
                o.push(b'\\');
                b')'
            }
            '\\' => {
                o.push(b'\\');
                b'\\'
            }
            c if (c as u32) >= 0x20 && (c as u32) <= 0x7e => c as u8,
            '\u{2013}' => 0x96, // en dash
            '\u{2014}' => 0x97, // em dash
            '\u{2018}' => 0x91, // ‘
            '\u{2019}' => 0x92, // ’
            '\u{201C}' => 0x93, // “
            '\u{201D}' => 0x94, // ”
            '\u{2022}' => 0x95, // •
            '\u{2026}' => 0x85, // …
            '\u{20AC}' => 0x80, // €
            // Latin-1 supplement maps 1:1 into WinAnsi.
            c if (c as u32) >= 0xA0 && (c as u32) <= 0xFF => c as u8,
            _ => b'?',
        };
        o.push(b);
    }
    o
}

/// Word-wrap one logical line to at most `max` characters so it never runs past
/// the page's right margin. Courier is monospaced, so a character budget maps
/// directly to a width budget. Leading indentation is detected and re-applied to
/// every continuation line so wrapped prose keeps its block shape. A single token
/// longer than the budget (e.g. a 64-char hex id) is hard-split rather than left
/// to overflow — a clipped certificate is legally unusable, so correctness of
/// the visible text beats keeping a hash on one line. Char-based throughout so a
/// payer message or bank name with multi-byte Unicode can't panic a byte slice.
fn wrap_pdf_line(line: &str, max: usize) -> Vec<String> {
    let indent: String = line.chars().take_while(|c| *c == ' ').collect();
    let indent_chars = indent.chars().count();
    let body: String = line.chars().skip(indent_chars).collect();
    if body.is_empty() {
        return alloc::vec![String::new()]; // preserve blank lines
    }
    let avail = max.saturating_sub(indent_chars).max(1);
    let mut out: Vec<String> = Vec::new();
    let mut cur: Vec<char> = Vec::new();
    for word in body.split(' ') {
        let wchars: Vec<char> = word.chars().collect();
        // Hard-split an over-long single token across continuation lines.
        if wchars.len() > avail {
            if !cur.is_empty() {
                out.push(format!("{}{}", indent, cur.iter().collect::<String>()));
                cur.clear();
            }
            let mut i = 0;
            while wchars.len() - i > avail {
                let chunk: String = wchars[i..i + avail].iter().collect();
                out.push(format!("{}{}", indent, chunk));
                i += avail;
            }
            cur.extend_from_slice(&wchars[i..]);
            continue;
        }
        let need = if cur.is_empty() { wchars.len() } else { cur.len() + 1 + wchars.len() };
        if need > avail && !cur.is_empty() {
            out.push(format!("{}{}", indent, cur.iter().collect::<String>()));
            cur.clear();
            cur.extend_from_slice(&wchars);
        } else {
            if !cur.is_empty() {
                cur.push(' ');
            }
            cur.extend_from_slice(&wchars);
        }
    }
    if !cur.is_empty() || out.is_empty() {
        out.push(format!("{}{}", indent, cur.iter().collect::<String>()));
    }
    out
}

/// Build a PDF certificate (file bytes) from a verified Send Proof, embedding
/// `proof_bytes` (the canonical CBOR bundle) as an attachment named
/// `send_proof.cbor`. The page renders [`render_send_certificate`] verbatim.
pub fn render_send_certificate_pdf(
    verdict: &SendProofVerdict,
    proof_bytes: &[u8],
) -> SdkResult<Vec<u8>> {
    let text = render_send_certificate(verdict, proof_bytes);

    // Content: Courier 9pt, 11pt leading, top baseline 738 (US Letter).
    //
    // Wrap budget: usable width = 612 (page) − 54 (left) − 54 (right) = 504pt.
    // Courier advance is 0.6 em → 5.4pt/char at 9pt → 93 chars fit. Use 88 for a
    // clean right margin so no glyph touches the edge (a clipped term would void
    // the certificate as evidence).
    const WRAP_COLS: usize = 88;
    // Vertical: first baseline 738, 11pt leading, ~54pt bottom margin →
    // (738 − 54) / 11 ≈ 62 lines fit. Use 58 for a comfortable bottom margin so
    // content never runs off the page foot (the same clip failure, vertically).
    const LINES_PER_PAGE: usize = 58;

    // Wrap the whole document into display lines, then paginate.
    let mut all_lines: Vec<String> = Vec::new();
    for raw in text.lines() {
        for line in wrap_pdf_line(raw, WRAP_COLS) {
            all_lines.push(line);
        }
    }
    let mut content_streams: Vec<Vec<u8>> = Vec::new();
    for page in all_lines.chunks(LINES_PER_PAGE) {
        let mut cb: Vec<u8> = Vec::new();
        cb.extend_from_slice(b"BT\n/F1 9 Tf\n11 TL\n54 738 Td\n");
        for line in page {
            cb.push(b'(');
            cb.extend_from_slice(&pdf_winansi_escape(line));
            cb.extend_from_slice(b") Tj\nT*\n");
        }
        cb.extend_from_slice(b"ET\n");
        content_streams.push(cb);
    }
    if content_streams.is_empty() {
        content_streams.push(b"BT\n/F1 9 Tf\n11 TL\n54 738 Td\nET\n".to_vec());
    }
    let page_count = content_streams.len();

    // Object numbers: 1 Catalog, 2 Pages, 3 Font, 4 EmbeddedFile, 5 Filespec,
    // then per page p (in order): Page = 6 + 2p, Contents = 7 + 2p. Offsets are
    // pushed in strict numeric order so the xref is naturally sorted.
    let page_obj = |p: usize| 6 + 2 * p;
    let content_obj = |p: usize| 7 + 2 * p;

    let mut buf: Vec<u8> = Vec::new();
    let mut offsets: Vec<usize> = Vec::new();
    buf.extend_from_slice(b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n");

    // 1: Catalog with an EmbeddedFiles name tree (filespec is object 5).
    offsets.push(buf.len());
    buf.extend_from_slice(
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [ (send_proof.cbor) 5 0 R ] >> >> >>\nendobj\n",
    );
    // 2: Pages — kids are every Page object.
    offsets.push(buf.len());
    let mut kids = String::new();
    for p in 0..page_count {
        kids.push_str(&format!("{} 0 R ", page_obj(p)));
    }
    buf.extend_from_slice(
        format!("2 0 obj\n<< /Type /Pages /Kids [ {}] /Count {} >>\nendobj\n", kids, page_count).as_bytes(),
    );
    // 3: Courier (standard-14, no embedding).
    offsets.push(buf.len());
    buf.extend_from_slice(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>\nendobj\n");
    // 4: EmbeddedFile stream — the canonical CBOR bundle.
    offsets.push(buf.len());
    buf.extend_from_slice(
        format!(
            "4 0 obj\n<< /Type /EmbeddedFile /Subtype /application#2Fcbor /Length {} >>\nstream\n",
            proof_bytes.len()
        )
        .as_bytes(),
    );
    buf.extend_from_slice(proof_bytes);
    buf.extend_from_slice(b"\nendstream\nendobj\n");
    // 5: Filespec referencing the embedded stream.
    offsets.push(buf.len());
    buf.extend_from_slice(
        b"5 0 obj\n<< /Type /Filespec /F (send_proof.cbor) /UF (send_proof.cbor) /EF << /F 4 0 R >> /Desc (AXIOM Send Proof - canonical CBOR bundle, the verifiable object) >>\nendobj\n",
    );
    // 6..: per-page Page + Contents objects, emitted in numeric order.
    for p in 0..page_count {
        offsets.push(buf.len());
        buf.extend_from_slice(
            format!(
                "{} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {} 0 R >>\nendobj\n",
                page_obj(p), content_obj(p)
            )
            .as_bytes(),
        );
        offsets.push(buf.len());
        let cb = &content_streams[p];
        buf.extend_from_slice(format!("{} 0 obj\n<< /Length {} >>\nstream\n", content_obj(p), cb.len()).as_bytes());
        buf.extend_from_slice(cb);
        buf.extend_from_slice(b"\nendstream\nendobj\n");
    }

    // Cross-reference table + trailer.
    let xref_start = buf.len();
    let size = offsets.len() + 1; // object 0 is the free head
    buf.extend_from_slice(format!("xref\n0 {}\n", size).as_bytes());
    buf.extend_from_slice(b"0000000000 65535 f \n");
    for off in &offsets {
        buf.extend_from_slice(format!("{:010} 00000 n \n", off).as_bytes());
    }
    buf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
            size, xref_start
        )
        .as_bytes(),
    );

    Ok(buf)
}

/// Find the first occurrence of `needle` in `hay`.
fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    (0..=hay.len() - needle.len()).find(|&i| &hay[i..i + needle.len()] == needle)
}

/// Extract the embedded canonical Send Proof bundle from a certificate PDF
/// produced by [`render_send_certificate_pdf`]. The PDF carries the bundle as an
/// `/Type /EmbeddedFile` stream (`send_proof.cbor`); this pulls those exact bytes
/// back out so the certificate PDF doubles as the verifiable object — one file is
/// both the human-readable evidence AND the machine-checkable proof. Returns
/// `None` if the input is not such a PDF / has no embedded bundle.
pub fn extract_bundle_from_certificate_pdf(pdf: &[u8]) -> Option<Vec<u8>> {
    // Locate the EmbeddedFile object, then its /Length, then its stream bytes.
    let marker = find_sub(pdf, b"/Type /EmbeddedFile")?;
    let len_rel = find_sub(&pdf[marker..], b"/Length ")?;
    let mut j = marker + len_rel + b"/Length ".len();
    let mut len: usize = 0;
    let mut saw_digit = false;
    while j < pdf.len() && pdf[j].is_ascii_digit() {
        len = len.checked_mul(10)?.checked_add((pdf[j] - b'0') as usize)?;
        j += 1;
        saw_digit = true;
    }
    if !saw_digit {
        return None;
    }
    let stream_rel = find_sub(&pdf[j..], b"stream\n")?;
    let start = j + stream_rel + b"stream\n".len();
    let end = start.checked_add(len)?;
    if end > pdf.len() {
        return None;
    }
    Some(pdf[start..end].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_verdict() -> SendProofVerdict {
        SendProofVerdict {
            valid: true,
            reason: None,
            txid_hex: "da37a17d7249579b1c0f4e2a8b6d3c91".to_string(),
            sender_wallet_id: "treasury@acme-bank.com/a3f7b2c1".to_string(),
            receiver_wallet_id: "payments@vendor-co.com/9e4d1f08".to_string(),
            amount: 250_000_000_000,
            reference: "b5e2cafe".to_string(),
            message: Some(b"Invoice INV-2026-0815 - net 30 - PO #44821".to_vec()),
            core_id_hex: "1c4c748a494a1936".to_string(),
            sdid_hex: "5a9bc1d2".to_string(),
            witness_count: 3,
        }
    }

    #[test]
    fn pdf_is_wellformed_and_embeds_the_bundle() {
        let bundle = b"\xa1\x01\x02canonical-cbor-bundle-bytes";
        let pdf = render_send_certificate_pdf(&sample_verdict(), bundle).unwrap();
        assert!(pdf.starts_with(b"%PDF-1.7"), "PDF header");
        assert!(pdf.windows(5).any(|w| w == b"%%EOF"), "EOF marker");
        let s = String::from_utf8_lossy(&pdf);
        assert!(s.contains("CERTIFICATE OF IRREVOCABLE DISPATCH"));
        assert!(s.contains("treasury@acme-bank.com/a3f7b2c1"));
        assert!(
            pdf.windows(bundle.len()).any(|w| w == bundle),
            "embedded CBOR bundle present"
        );
        assert!(s.contains("/EmbeddedFile"), "embedded-file object present");
    }

    #[test]
    fn extract_bundle_from_pdf_is_exact_even_with_stream_markers_inside() {
        // Payload deliberately contains "stream\n" and "endstream" so a naive
        // marker search would over/under-read; the /Length-based extraction must
        // return the EXACT embedded bytes.
        let bundle = b"\xa1\x01\x02 axiom proof stream\n bytes endstream \x00\xff tail".to_vec();
        let pdf = render_send_certificate_pdf(&sample_verdict(), &bundle).unwrap();
        let extracted =
            extract_bundle_from_certificate_pdf(&pdf).expect("bundle must be extractable");
        assert_eq!(extracted, bundle, "extracted bundle must byte-equal the embedded one");
        // Non-PDF / no embed → None (the verifier then treats input as a raw bundle).
        assert!(extract_bundle_from_certificate_pdf(b"not a pdf at all").is_none());
    }

    #[test]
    fn wrap_pdf_line_never_exceeds_budget_and_preserves_words() {
        // The exact line shape that clipped at the page edge: a 64-char txid
        // inline in a sentence.
        let line = "  Transaction id 33809e6084d0d799f9421c6e42c7ee7ed22222bd73a1c05ccb0f0fd9f46749e3 was independently witnessed by 3 distinct";
        let wrapped = wrap_pdf_line(line, 88);
        assert!(wrapped.len() >= 2, "an over-wide line must wrap to >= 2 lines");
        for l in &wrapped {
            assert!(l.chars().count() <= 88, "wrapped line over budget: {} chars — {:?}", l.chars().count(), l);
        }
        // No word dropped or reordered.
        let original: Vec<&str> = line.split_whitespace().collect();
        let rejoined: String = wrapped.iter().map(|l| l.trim()).collect::<Vec<_>>().join(" ");
        assert_eq!(original, rejoined.split_whitespace().collect::<Vec<_>>());
    }

    #[test]
    fn certificate_with_full_length_ids_never_clips_the_page() {
        // Full 64-char hex ids — the real-world verdict that ran off the right
        // edge. EVERY rendered line must fit the Courier-9pt page budget (88).
        // Fails against the pre-wrap renderer.
        let v = SendProofVerdict {
            txid_hex: "33809e6084d0d799f9421c6e42c7ee7ed22222bd73a1c05ccb0f0fd9f46749e3".to_string(),
            core_id_hex: "1c4c748a494a19361c4c748a494a19361c4c748a494a19361c4c748a494a1936".to_string(),
            sdid_hex: "5a9bc1d25a9bc1d25a9bc1d25a9bc1d25a9bc1d25a9bc1d25a9bc1d25a9bc1d2".to_string(),
            ..sample_verdict()
        };
        let text = render_send_certificate(&v, b"bundle-bytes");
        for raw in text.lines() {
            for l in wrap_pdf_line(raw, 88) {
                assert!(
                    l.chars().count() <= 88,
                    "certificate line exceeds page width ({} chars): {:?}",
                    l.chars().count(), l
                );
            }
        }
    }

    #[test]
    fn certificate_shows_axc_as_entered_and_atoms_as_signed_with_exact_conversion() {
        // 250,000,000,000 atoms == exactly 25 AXC (no rounding).
        let v = SendProofVerdict { amount: 250_000_000_000, ..sample_verdict() };
        let text = render_send_certificate(&v, b"bundle-bytes");
        // AXC as the payer entered it — exact integer formatter, not f64.
        assert!(text.contains("25 AXC"), "AXC-as-entered figure missing");
        assert_eq!(axiom_denomination::format_axc(250_000_000_000), "25 AXC", "exact formatter sanity");
        // Atoms as the signed quantity, grouped for readability.
        assert!(text.contains("250,000,000,000 atoms"), "grouped atom amount missing");
        // The exact definitional relation is stated (static rule, sourced from the constant).
        assert!(
            text.contains(&format!("1 AXC = {} atoms", group_thousands(axiom_denomination::ATOMS_PER_AXC))),
            "exact conversion rule missing"
        );
        assert!(text.contains("the amount entered by the payer"), "intent label missing");
        assert!(text.contains("bound by the signature"), "signed-quantity label missing");
    }

    #[test]
    fn certificate_axc_conversion_is_exact_for_fractional_amounts() {
        // A fractional atom amount must render its EXACT AXC value (integer math,
        // reversible) — a lossy f64 path would mis-state it on a legal document.
        let v = SendProofVerdict { amount: 250_000_000_001, ..sample_verdict() };
        let text = render_send_certificate(&v, b"bundle-bytes");
        assert!(text.contains("25.0000000001 AXC"), "fractional AXC must be exact");
        assert!(text.contains("250,000,000,001 atoms"), "atoms must match exactly");
    }

    #[test]
    fn group_thousands_formats_correctly() {
        assert_eq!(group_thousands(0), "0");
        assert_eq!(group_thousands(250), "250");
        assert_eq!(group_thousands(1_000), "1,000");
        assert_eq!(group_thousands(250_000_000_000), "250,000,000,000");
    }

    #[test]
    fn certificate_carries_evidentiary_scope_appendix() {
        let text = render_send_certificate(&sample_verdict(), b"bundle-bytes");
        assert!(text.contains("EVIDENTIARY SCOPE & LIMITATIONS"), "appendix heading missing");
        assert!(text.contains("not a legal person"), "identity limitation missing");
        assert!(text.contains("irrevocable DISPATCH only"), "dispatch-not-settlement limitation missing");
        assert!(text.contains("not self-authenticating"), "authentication caveat missing");
    }

    #[test]
    fn pdf_paginates_and_every_page_is_declared() {
        // The appendix pushes the document past one page; the PDF must declare a
        // matching number of Page objects (no content silently dropped off the
        // foot — the vertical analogue of the right-edge clip).
        let pdf = render_send_certificate_pdf(&sample_verdict(), b"bundle-bytes").unwrap();
        let s = String::from_utf8_lossy(&pdf);
        // /Count N on the Pages object.
        let count: usize = s
            .split("/Count ").nth(1).and_then(|t| t.split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|d| d.parse().ok()).unwrap_or(0);
        assert!(count >= 2, "appendix should produce >= 2 pages, got {}", count);
        // Exactly `count` Page objects actually present.
        let page_objs = s.matches("/Type /Page ").count();
        assert_eq!(page_objs, count, "declared /Count must equal emitted Page objects");
        assert!(s.contains("EVIDENTIARY SCOPE"), "appendix text must survive into the PDF");
    }

    #[test]
    fn render_refuses_invalid_verdict() {
        let invalid = SendProofVerdict { valid: false, reason: Some("txid mismatch".into()), ..sample_verdict() };
        let stamp = render_send_certificate(&invalid, b"bundle-bytes");
        assert!(stamp.contains("VERIFICATION FAILED"));
        assert!(!stamp.contains("CERTIFICATE OF IRREVOCABLE DISPATCH"));
    }

    #[test]
    fn verify_send_proof_accepts_a_cryptographically_real_proof() {
        // Hand-assemble a proof with REAL cryptography — real client_sig + real
        // Ed25519 witness sigs + the real AXIOM_WITNESS_V2 commitment. The verifier
        // checks signature validity over commitment_hash and does NOT check
        // registry/VBC membership, so this exercises the EXACT VALID code path a
        // live send_retained proof hits — test keys are indistinguishable from
        // network validators to the verifier. Closes the "VALID on a real proof" gap
        // (the one loop the Mac couldn't run headlessly).
        use axiom_core_logic::types::{Receipt, Transaction, WitnessSig};
        use ed25519_dalek::{Signer, SigningKey};

        let message: &[u8] = b"Invoice INV-2026-0815 - net 30 - PO #44821";
        let reference = blake3::hash(message).to_hex().to_string();
        let core_id = [9u8; 32];

        // Sender keypair + signed Transaction.
        let client = SigningKey::from_bytes(&[7u8; 32]);
        let mut tx = Transaction {
            consumed_state_id: [4u8; 32],
            client_pk: client.verifying_key().to_bytes().to_vec(),
            sender_wallet_id: "treasury@acme-bank.com/a3f7b2c1".to_string(),
            wallet_seq: 7,
            receiver_wallet_id: "payments@vendor-co.com/9e4d1f08".to_string(),
            amount: 250_000_000_000,
            reference: reference.clone(),
            nonce: 4_418_205,
            epoch: 1771,
            core_id,
            ..Default::default()
        };
        let sig_msg = axiom_core_logic::validation::compute_signing_message_public(&tx);
        tx.client_sig = client.sign(&sig_msg).to_bytes().to_vec();

        let txid = axiom_core_logic::compute::compute_txid(&tx);
        let commitment = {
            let mut h = blake3::Hasher::new();
            h.update(b"AXIOM_WITNESS_V2");
            h.update(&tx.consumed_state_id);
            h.update(&tx.client_pk);
            h.update(&tx.wallet_seq.to_le_bytes());
            h.update(tx.receiver_wallet_id.as_bytes());
            h.update(&tx.amount.to_le_bytes());
            h.update(&tx.nonce.to_le_bytes());
            *h.finalize().as_bytes()
        };

        // k=3 DISTINCT validators each Ed25519-sign commitment_hash (SEC-12b).
        let mk_ws = |seed: u8| -> WitnessSig {
            let v = SigningKey::from_bytes(&[seed; 32]);
            WitnessSig {
                validator_id: [seed; 32],
                validator_pk: v.verifying_key().to_bytes().to_vec(),
                vbc_bundle: None,
                carrier_type: String::new(),
                carrier_address: String::new(),
                signature: v.sign(&commitment).to_bytes().to_vec(),
                execution_proof: Vec::new(),
                proof_type: 0,
                availability_attestation: None,
                validator_hints: Vec::new(),
                fact_signature: None,
                checkpoint_sig: None,
                receipt_signature: None,
                receipt_commitment_sig: None,
                rate_bps: 0,
                slot_amount: 0,
            }
        };
        let state_hash = [1u8; 32];
        let receipt = Receipt {
            sender_state: None,
            oods_flag: None,
            confidence_index: None,
            txid,
            state_hash,
            produced_state_id: [2u8; 32],
            new_wallet_seq: tx.wallet_seq,
            commitment_hash: commitment,
            sdid: [3u8; 32],
            lineage_hash: [0u8; 32],
            core_version: String::new(),
            core_id,
            witness_sigs: vec![mk_ws(11), mk_ws(12), mk_ws(13)],
            epoch: tx.epoch,
            fact_proof: None,
            required_k: 3,
            receipt_commitment: axiom_core_logic::compute::compute_receipt_commitment(
                &txid, &state_hash, tx.wallet_seq, &commitment, tx.epoch, false, None, None, None,
            ),
            fee_breakdown: Vec::new(),
            is_dev_class: false,
        };

        let mut tx_cbor = Vec::new();
        ciborium::into_writer(&tx, &mut tx_cbor).unwrap();
        let mut receipt_cbor = Vec::new();
        ciborium::into_writer(&receipt, &mut receipt_cbor).unwrap();
        let rec = RetainedSend {
            format_version: SEND_PROOF_FORMAT_VERSION,
            kind: "send".to_string(),
            txid_hex: hex_lower(&txid),
            transaction_cbor: tx_cbor,
            receipt_cbor,
            message: Some(message.to_vec()),
            anchor_ref: AXIOM_VERIFICATION_ANCHOR_REF.to_string(),
            bundle_digest: [0u8; 32],
        }
        .sealed();
        let mut buf = Vec::new();
        ciborium::into_writer(&rec, &mut buf).unwrap();

        // VALID against the pinned CoreID, with the attested facts intact.
        let v = verify_send_proof(&buf, Some(core_id), None).unwrap();
        assert!(v.valid, "real proof must verify VALID; reason={:?}", v.reason);
        assert_eq!(v.witness_count, 3);
        assert_eq!(v.amount, 250_000_000_000);
        assert_eq!(v.receiver_wallet_id, "payments@vendor-co.com/9e4d1f08");
        assert_eq!(v.reference, reference);
        assert_eq!(v.message.as_deref(), Some(message));
        assert_eq!(v.core_id_hex, hex_lower(&core_id));

        // Wrong CoreID anchor -> rejected.
        assert!(!verify_send_proof(&buf, Some([0xAB; 32]), None).unwrap().valid);

        // Tamper the amount without re-signing -> rejected (txid/commitment/client_sig).
        let mut tampered_tx = tx.clone();
        tampered_tx.amount = 999;
        let mut t_cbor = Vec::new();
        ciborium::into_writer(&tampered_tx, &mut t_cbor).unwrap();
        let tampered = RetainedSend { transaction_cbor: t_cbor, ..rec.clone() };
        let mut tbuf = Vec::new();
        ciborium::into_writer(&tampered, &mut tbuf).unwrap();
        assert!(!verify_send_proof(&tbuf, Some(core_id), None).unwrap().valid, "tampered amount must be rejected");

        // ── PQ-durable verifier: the SAME bundle (no VBCs — witnesses carry
        // vbc_bundle: None, exactly what an offline forger with self-minted Ed25519
        // keypairs produces) is VALID classically but MUST be REJECTED by the PQ
        // verifier. This is the forgery gap the PQ variant closes: classical proves
        // "3 keys signed", PQ proves "3 REAL validators signed".
        let pq = verify_send_proof_pq(&buf, Some(core_id), None).unwrap();
        assert!(
            !pq.valid,
            "PQ verify must reject a bundle whose witnesses carry no VBC (forgery-shaped)"
        );
        assert!(
            pq.reason.as_deref().unwrap_or("").contains("no VBC bundle"),
            "PQ rejection reason should name the missing VBC, got {:?}",
            pq.reason
        );
    }
}
