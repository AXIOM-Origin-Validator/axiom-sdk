//! FACT-confirmation fetch + attach — shared across the WASM machines.
//!
//! ## Why this exists
//!
//! A Nabla `Register` ack proves the txid landed in the SMT, but its
//! signature is a *generic registration* sig. The FACT-link-specific
//! attestation — the `nabla_confirmation` that turns a freshly-built
//! link from **scarred** (no confirmation, no burn proof) into
//! **confirmed** — comes from a SEPARATE `FactConfirmRequest` round.
//!
//! The desktop SDK does this at `sdk/client/src/nabla.rs` Steps 4/5
//! (`get_fact_confirmation` → `update_fact_chain_confirmation`):
//! register, then fetch the FACT confirmation, then splice it onto the
//! chain's tip link. The WASM machines historically skipped it, so
//! EVERY link a browser wallet produced stayed scarred — a genesis
//! claim left its two links (fund + redeem) permanently unconfirmed,
//! `count_fact_scars` flagged them, `diagnose()` surfaced a bogus
//! heal/burn action, and the next CL1 send eventually wedged
//! (the FACT link carries a zero-length `nabla_node_id`, the exact
//! "invalid length 0, expected an array of length 32" failure the
//! desktop hit on 2026-05-14).
//!
//! This module ports the three desktop primitives to no_std so every
//! machine (genesis, send, redeem, heal) can run the same post-register
//! step:
//!
//!   1. [`build_fact_confirm_request`] — the typed
//!      `WireMessage::FactConfirmRequest(RegisterRequest { .. })` CBOR,
//!      byte-identical to the desktop's (compiler-enforced field shapes).
//!   2. [`confirmation_from_response`] — parse the Nabla
//!      `FactConfirmResponse` envelope into the `nabla_confirmation`
//!      `Value` (returns `None` on a reader-redirect or a response with
//!      no usable `nabla_signature` / `nabla_node_pk`, so the caller
//!      can fan out to the next Nabla).
//!   3. [`attach_confirmation_to_tip`] — splice that `Value` onto the
//!      FACT chain's **tip** link (REPLACE the `null` Lambda emits, or
//!      append if absent — same forgiving semantics as the desktop's
//!      `update_fact_chain_confirmation`).
//!
//! ## Boundary that MUST be validated against the live env
//!
//! The `FactConfirmResponse` field shape (Bytes-vs-Array tolerance, the
//! `nabla_node_pk → nabla_node_id` rename, the `tick → committed_at_tick`
//! mapping, NBC fields) is not byte-checkable offline — it is validated
//! by an env-running gate (claim, assert `diagnose()` is empty / no
//! scars), per `[[feedback_machine_drift_risk]]`.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use ciborium::Value;

use axiom_core_logic::types::WitnessSig;

use crate::errors::{ErrorCode, SdkError};

/// Build the typed `WireMessage::FactConfirmRequest(RegisterRequest)` CBOR.
///
/// Mirrors `axiom_sdk::nabla::get_fact_confirmation`'s request: a
/// `supplemental` register carrying a `RegisterReceipt` whose per-witness
/// `signature` is each `WitnessSig.receipt_signature` (the Ed25519 sig
/// over Nabla's `receipt_sign_payload`, NOT the Core commitment sig).
/// Witnesses with no `receipt_signature` are skipped — if every witness
/// lacks one the receipt has zero sigs and Nabla will reject; the caller
/// treats that as "could not confirm" (non-fatal).
pub(crate) fn build_fact_confirm_request(
    public_key: &[u8],
    old_state: &[u8; 32],
    new_state: &[u8; 32],
    witness_sigs: &[WitnessSig],
    is_genesis_claim: bool,
    // §5.2.3 — the SUBSIDY TIER this claim is for (0 = ordinary genesis
    // airdrop). See the block at `stake_claim_tier` below: this leg is where the
    // pool grant fires, so a hardcoded 0 makes a tier-2/3 claim a SILENT NO-OP
    // at the pool while the transaction succeeds.
    stake_claim_tier: u8,
) -> Result<Vec<u8>, SdkError> {
    use axiom_core_logic::nabla_wire::WireMessage;
    use axiom_core_logic::wire_client::{RegisterReceipt, RegisterReceiptSig, RegisterRequest};

    let wallet_pk: [u8; 32] = public_key.try_into().map_err(|_| {
        SdkError::fatal(ErrorCode::InternalError, "fact_confirm: public_key not 32 bytes")
    })?;

    let signatures: Vec<RegisterReceiptSig> = witness_sigs
        .iter()
        .filter_map(|ws| {
            let sig = ws.receipt_signature.clone()?;
            if sig.is_empty() {
                return None;
            }
            let mut validator_pk = [0u8; 32];
            let n = ws.validator_pk.len().min(32);
            validator_pk[..n].copy_from_slice(&ws.validator_pk[..n]);
            Some(RegisterReceiptSig { validator_pk, signature: sig })
        })
        .collect();

    let receipt = RegisterReceipt {
        tick: 0,
        consumed_state_id: *old_state,
        produced_state_id: *new_state,
        signatures,
    };

    let req = WireMessage::FactConfirmRequest(RegisterRequest {
        wallet_pk,
        new_state: *new_state,
        old_state: *old_state,
        supplemental: true,
        is_genesis_claim,
        // §5.2.3 — THE POOL GRANT FIRES ON THIS LEG (Nabla's
        // `fact_confirm_core`), so the tier must be REAL here.
        //
        // ⚠ This was hardcoded `0`, and the comment that stood here ended: "If a
        // browser claim path is ever built, this must carry the tier or the
        // claim silently no-ops at the pool while the transaction succeeds."
        // That browser claim path is now being built (2026-09-07, the owner: the
        // wallet client offers a stake claim in its special-features section,
        // Foundation or Bootstrap, and the user copies the wallet to the
        // validator). So the prediction is honoured rather than rediscovered:
        // the tier is threaded in.
        //
        // The same hardcoded-0 mistake was made once on the NATIVE fact-confirm
        // leg and is recorded in the 2026-09-02 handoff — it "would have made
        // every claim a silent no-op at the pool while the transaction
        // succeeded". Two occurrences, one shape.
        stake_claim_tier,
        receipt: Some(receipt),
    });

    let mut buf = Vec::new();
    ciborium::into_writer(&req, &mut buf).map_err(|e| {
        SdkError::fatal(ErrorCode::InternalError, format!("fact_confirm: encode: {e}"))
    })?;
    Ok(buf)
}

/// Coerce a CBOR `Value` to `Vec<u8>`. Nabla's wire types use bare
/// `Vec<u8>` / `[u8; N]` (no `serde(with = "serde_bytes")`), so
/// serde+ciborium may emit them as a CBOR Array of ints rather than
/// Bytes — accept both, plus a hex Text fallback. Mirrors the desktop
/// `update_fact_chain_confirmation::get_bytes`.
fn cbor_to_bytes(v: Option<&Value>) -> Vec<u8> {
    match v {
        Some(Value::Bytes(b)) => b.clone(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|i| i.as_integer().and_then(|n| u8::try_from(i128::from(n)).ok()))
            .collect(),
        Some(Value::Text(t)) => hex::decode(t).unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// Parse a Nabla `FactConfirmResponse` envelope into the
/// `nabla_confirmation` `Value` ready to splice onto a FACT link.
///
/// Returns `None` when the response is not a usable confirmation:
///   - not a `{ "FactConfirmResponse": { .. } }` map,
///   - `status == "REDIRECT"` (a reader node — try the next Nabla),
///   - missing/empty `nabla_signature` or `nabla_node_pk`.
///
/// Builds a typed `axiom_core_logic::types::NablaConfirmation` from the
/// parsed fields — `nabla_node_id` (= response's `nabla_node_pk`),
/// `nabla_signature`, `root_hash` (zero-filled if absent), `synced_to_tick`
/// (0), `committed_at_tick` (response `tick`), plus the optional NBC
/// trust-anchor triple when present — and serializes it through the ONE
/// canonical ciborium path (mirroring
/// `sdk/client/src/nabla.rs::nabla_confirmation_to_value`). This is the
/// single `nabla_confirmation` builder (CLAUDE.md §12); the old hand-rolled
/// `Value::Map(conf_pairs)` is gone.
pub(crate) fn confirmation_from_response(resp: &[u8]) -> Option<Value> {
    let env: Value = ciborium::from_reader(resp).ok()?;
    let outer = env.as_map()?;
    let (variant, body) = outer.first()?;
    if variant.as_text()? != "FactConfirmResponse" {
        return None;
    }
    let map = body.as_map()?;
    let get = |k: &str| map.iter().find(|(kk, _)| kk.as_text() == Some(k)).map(|(_, v)| v);

    if get("status").and_then(|v| v.as_text()) == Some("REDIRECT") {
        return None;
    }

    let nabla_sig = cbor_to_bytes(get("nabla_signature"));
    let nabla_pk = cbor_to_bytes(get("nabla_node_pk"));
    if nabla_sig.is_empty() || nabla_pk.is_empty() {
        return None;
    }

    let mut root_hash = cbor_to_bytes(get("root_hash"));
    if root_hash.is_empty() {
        root_hash = vec![0u8; 32];
    }
    let committed_at_tick: u64 = get("tick")
        .and_then(|v| v.as_integer())
        .and_then(|i| u64::try_from(i128::from(i)).ok())
        .unwrap_or(0);

    // NBC trust-anchor fields (KI#8) — forwarded only when present. The typed
    // struct's `skip_serializing_if = "Vec::is_empty"` reproduces the old
    // conditional pushes: an empty Vec emits no key at all.
    let nbc_issuer_pk = cbor_to_bytes(get("nbc_issuer_pk"));
    let nbc_signature = cbor_to_bytes(get("nbc_signature"));
    let nbc_commitment = cbor_to_bytes(get("nbc_commitment"));

    // Single canonical builder (CLAUDE.md §12): build the typed
    // `NablaConfirmation` and serialize it through ONE ciborium path, mirroring
    // `sdk/client/src/nabla.rs::nabla_confirmation_to_value`. The `conf_bytes` /
    // `conf_bytes32` serde shims emit canonical CBOR Bytes (major type 2) — the
    // same shape the old hand-rolled `Value::Bytes` map produced — and
    // `skip_serializing_if` omits empty NBC fields exactly as the old
    // `if !x.is_empty() { push }` did. `nabla_pk` is the Nabla node's Ed25519
    // pubkey (the `nabla_node_id` field, despite the "id" name).
    let conf = axiom_core_logic::types::NablaConfirmation {
        nabla_node_id: {
            let mut id = [0u8; 32];
            let n = nabla_pk.len().min(32);
            id[..n].copy_from_slice(&nabla_pk[..n]);
            id
        },
        nabla_signature: nabla_sig,
        root_hash: {
            let mut rh = [0u8; 32];
            let n = root_hash.len().min(32);
            rh[..n].copy_from_slice(&root_hash[..n]);
            rh
        },
        synced_to_tick: 0,
        committed_at_tick,
        nbc_issuer_pk,
        nbc_signature,
        nbc_commitment,
    };

    let mut buf = Vec::new();
    ciborium::into_writer(&conf, &mut buf).ok()?;
    ciborium::from_reader(buf.as_slice()).ok()
}

/// Read a named `[u8; 32]` field out of a FACT-chain link's CBOR map, reusing
/// the file's single `cbor_to_bytes` coercion (Bytes / Array-of-int / hex Text,
/// matching the desktop `sdk/client/src/nabla.rs::conf_value_to_arr32`).
/// Returns zeros if absent/short — the verify gate treats a zeroed state-id as
/// a hard non-binding case and refuses to splice.
fn link_arr32_field(link_pairs: &[(Value, Value)], key: &str) -> [u8; 32] {
    let bytes = cbor_to_bytes(
        link_pairs
            .iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .map(|(_, v)| v),
    );
    let mut out = [0u8; 32];
    if bytes.len() == 32 {
        out.copy_from_slice(&bytes);
    }
    out
}

/// Splice a `nabla_confirmation` onto the FACT chain's **tip** link.
///
/// ## Binding gate (KI#33 — the load-bearing fix)
///
/// A confirmation that does NOT cryptographically bind to the tip link's
/// `(previous_state_id, new_state_id)` transition must NEVER be stored
/// present-but-invalid: a later heal→burn re-verify would then run
/// `verify_nabla_confirmation` against the SAME (prev,new) and return
/// `FactInvalidSignature`, permanently wedging the wallet. A scarred link
/// (`nabla_confirmation: null`/None) is valid-but-burnable; a present invalid
/// conf is not. So before splicing, this decodes `conf` into the typed
/// `axiom_core_logic::types::NablaConfirmation` and runs Core's single
/// authority `verify_nabla_confirmation(tip_prev, tip_new, &conf)`. On `Err`
/// the tip is LEFT untouched (stays null/None = scarred) and `None` is
/// returned to the caller, which falls through to "not confirmed" (try the
/// next Nabla / finish unconfirmed). Mirrors `sdk/client/src/nabla.rs::
/// verify_and_splice_conf`.
///
/// On `Ok`: REPLACE the existing value in-place when the key is present
/// (Lambda emits each link with `nabla_confirmation: null`), append if absent.
/// Returns the re-encoded chain, or `None` if the input isn't a well-formed
/// `{ "links": [ .. ] }` FACT chain. Mirrors the desktop
/// `update_fact_chain_confirmation` tip-link mutation.
pub(crate) fn attach_confirmation_to_tip(fact_chain_cbor: &[u8], conf: &Value) -> Option<Vec<u8>> {
    let mut pairs = match ciborium::from_reader::<Value, _>(fact_chain_cbor) {
        Ok(Value::Map(p)) => p,
        _ => return None,
    };

    let mut updated = false;
    for (k, v) in pairs.iter_mut() {
        if k.as_text() != Some("links") {
            continue;
        }
        let Value::Array(ref mut links) = v else { continue };
        let Some(Value::Map(ref mut link_pairs)) = links.last_mut() else { continue };

        // ── Binding gate (KI#33) ──────────────────────────────────────────
        // Decode the conf into the typed struct and verify it binds to the
        // tip link's transition BEFORE splicing. On non-binding, refuse:
        // leave the tip scarred (null/None) and bail with None.
        let tip_prev = link_arr32_field(link_pairs, "previous_state_id");
        let tip_new = link_arr32_field(link_pairs, "new_state_id");
        let typed: axiom_core_logic::types::NablaConfirmation = {
            // The conf Value was built by `confirmation_from_response` with the
            // exact NablaConfirmation field shapes (Bytes), which the struct's
            // forgiving `conf_bytes`/`conf_bytes32` serde shims decode cleanly.
            let mut buf = Vec::new();
            if ciborium::into_writer(conf, &mut buf).is_err() {
                return None;
            }
            match ciborium::from_reader(buf.as_slice()) {
                Ok(c) => c,
                Err(_) => return None,
            }
        };
        if let Err(_e) =
            axiom_core_logic::fact::verify_nabla_confirmation(&tip_prev, &tip_new, &typed)
        {
            #[cfg(feature = "std")]
            {
                extern crate std;
                let p = hex::encode(&tip_prev[..8]);
                let n = hex::encode(&tip_new[..8]);
                std::eprintln!(
                    "[conf-ingest] refusing non-binding nabla_confirmation prev={} new={} — left scarred",
                    p,
                    n,
                );
            }
            return None;
        }

        let mut replaced = false;
        for (lk, lv) in link_pairs.iter_mut() {
            if lk.as_text() == Some("nabla_confirmation") {
                *lv = conf.clone();
                replaced = true;
                break;
            }
        }
        if !replaced {
            link_pairs.push((Value::Text("nabla_confirmation".into()), conf.clone()));
        }
        updated = true;
        break;
    }

    if !updated {
        return None;
    }
    let mut buf = Vec::new();
    ciborium::into_writer(&Value::Map(pairs), &mut buf).ok()?;
    Some(buf)
}

/// Convenience: parse a `FactConfirmResponse` and, if usable, splice it
/// onto the chain's tip link in one step. `None` means "not confirmed"
/// (redirect / no sig / not a FACT chain) — the caller should try the
/// next Nabla or finish unconfirmed.
pub(crate) fn attach_confirmation_from_response(
    fact_chain_cbor: &[u8],
    resp: &[u8],
) -> Option<Vec<u8>> {
    let conf = confirmation_from_response(resp)?;
    attach_confirmation_to_tip(fact_chain_cbor, &conf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axiom_core_logic::nabla_wire::WireMessage;

    fn ws_with_receipt_sig(id: u8, receipt_sig: Option<Vec<u8>>) -> WitnessSig {
        WitnessSig {
            validator_id: [id; 32],
            validator_pk: vec![id; 32],
            vbc_bundle: None,
            carrier_type: "tot".into(),
            carrier_address: "v".into(),
            signature: vec![id; 64],
            execution_proof: Vec::new(),
            proof_type: 1,
            availability_attestation: None,
            validator_hints: Vec::new(),
            fact_signature: None,
            checkpoint_sig: None,
            receipt_signature: receipt_sig,
            receipt_commitment_sig: None,
            rate_bps: 0,
            slot_amount: 0,
        }
    }

    fn make_confirm_response(with_sig: bool, status: &str) -> Vec<u8> {
        let mut body = vec![(Value::Text("status".into()), Value::Text(status.into()))];
        if with_sig {
            body.push((Value::Text("nabla_signature".into()), Value::Bytes(vec![0xAA; 64])));
            body.push((Value::Text("nabla_node_pk".into()), Value::Bytes(vec![0xBB; 32])));
            body.push((Value::Text("root_hash".into()), Value::Bytes(vec![0xCC; 32])));
            body.push((Value::Text("tick".into()), Value::Integer(42.into())));
        }
        let env = Value::Map(vec![(
            Value::Text("FactConfirmResponse".into()),
            Value::Map(body),
        )]);
        let mut buf = Vec::new();
        ciborium::into_writer(&env, &mut buf).unwrap();
        buf
    }

    /// A FACT chain with one tip link carrying explicit
    /// `previous_state_id`/`new_state_id` (so the binding gate has real
    /// transition bytes to verify against) plus `nabla_confirmation: null`,
    /// exactly as Lambda emits it.
    fn chain_with_transition(prev: [u8; 32], new: [u8; 32]) -> Vec<u8> {
        let link = Value::Map(vec![
            (Value::Text("tx_id".into()), Value::Bytes(vec![0x11; 32])),
            (Value::Text("previous_state_id".into()), Value::Bytes(prev.to_vec())),
            (Value::Text("new_state_id".into()), Value::Bytes(new.to_vec())),
            (Value::Text("nabla_confirmation".into()), Value::Null),
        ]);
        let chain = Value::Map(vec![(Value::Text("links".into()), Value::Array(vec![link]))]);
        let mut buf = Vec::new();
        ciborium::into_writer(&chain, &mut buf).unwrap();
        buf
    }

    /// Read the tip link's `nabla_confirmation` Value out of an encoded chain.
    fn tip_conf(chain_cbor: &[u8]) -> Value {
        let v: Value = ciborium::from_reader(chain_cbor).unwrap();
        let links = v
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("links"))
            .and_then(|(_, v)| v.as_array())
            .unwrap()
            .clone();
        let tip = links.last().unwrap().as_map().unwrap().to_vec();
        tip.iter()
            .find(|(k, _)| k.as_text() == Some("nabla_confirmation"))
            .map(|(_, v)| v.clone())
            .unwrap()
    }

    /// Build a REAL Ed25519-signed `NablaConfirmation` Value that binds to
    /// `(prev, new)` — V2 payload, mirrors the desktop SDK's
    /// `binding_conf_value` fixture and Core's
    /// `fact::tests::sign_nabla_confirmation`.
    fn binding_conf_value(prev: &[u8; 32], new: &[u8; 32]) -> Value {
        use ed25519_dalek::{Signer, SigningKey};
        let sk = SigningKey::from_bytes(&[42u8; 32]);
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
        let payload = h.finalize();
        let sig = sk.sign(payload.as_bytes());
        let conf = axiom_core_logic::types::NablaConfirmation {
            nabla_node_id: pk.to_bytes(),
            nabla_signature: sig.to_bytes().to_vec(),
            root_hash: [0u8; 32],
            synced_to_tick: 0,
            committed_at_tick,
            ..Default::default()
        };
        // Round-trip through the typed struct's canonical CBOR so the stored
        // Value matches exactly what the gate decodes (Bytes shims).
        let mut buf = Vec::new();
        ciborium::into_writer(&conf, &mut buf).unwrap();
        ciborium::from_reader(buf.as_slice()).unwrap()
    }

    #[test]
    fn request_is_typed_fact_confirm_with_receipt_sigs() {
        let pk = [9u8; 32];
        let sigs = vec![
            ws_with_receipt_sig(1, Some(vec![1u8; 64])),
            ws_with_receipt_sig(2, Some(vec![2u8; 64])),
            ws_with_receipt_sig(3, None), // no receipt_signature → skipped
        ];
        // tier 0 — an ordinary genesis airdrop, not a subsidy claim.
        let bytes = build_fact_confirm_request(&pk, &[7u8; 32], &[8u8; 32], &sigs, true, 0).unwrap();
        let msg: WireMessage = ciborium::from_reader(bytes.as_slice()).unwrap();
        match msg {
            WireMessage::FactConfirmRequest(req) => {
                assert_eq!(req.wallet_pk, [9u8; 32]);
                assert_eq!(req.old_state, [7u8; 32]);
                assert_eq!(req.new_state, [8u8; 32]);
                assert!(req.supplemental);
                assert!(req.is_genesis_claim);
                let receipt = req.receipt.expect("receipt present");
                assert_eq!(receipt.consumed_state_id, [7u8; 32]);
                assert_eq!(receipt.produced_state_id, [8u8; 32]);
                // The witness with no receipt_signature was dropped.
                assert_eq!(receipt.signatures.len(), 2);
                assert_eq!(receipt.signatures[0].validator_pk, [1u8; 32]);
            }
            _ => panic!("expected FactConfirmRequest"),
        }
    }

    #[test]
    fn confirmation_from_response_extracts_conf() {
        let conf = confirmation_from_response(&make_confirm_response(true, "CONFIRMED"))
            .expect("usable confirmation");
        let map = conf.as_map().unwrap();
        let get = |k: &str| map.iter().find(|(kk, _)| kk.as_text() == Some(k)).map(|(_, v)| v);
        // nabla_node_pk lands as nabla_node_id.
        assert_eq!(cbor_to_bytes(get("nabla_node_id")), vec![0xBB; 32]);
        assert_eq!(cbor_to_bytes(get("nabla_signature")), vec![0xAA; 64]);
        assert_eq!(
            get("committed_at_tick").and_then(|v| v.as_integer()),
            Some(42.into())
        );
    }

    #[test]
    fn redirect_and_missing_sig_are_not_usable() {
        assert!(confirmation_from_response(&make_confirm_response(true, "REDIRECT")).is_none());
        assert!(confirmation_from_response(&make_confirm_response(false, "CONFIRMED")).is_none());
    }

    /// KI#33 positive case: a conf that cryptographically binds to the tip
    /// link's (prev,new) transition IS spliced onto the tip.
    #[test]
    fn attach_splices_binding_conf_on_tip() {
        let prev = [0x10u8; 32];
        let new = [0x11u8; 32];
        let chain = chain_with_transition(prev, new);
        let conf = binding_conf_value(&prev, &new);

        let confirmed = attach_confirmation_to_tip(&chain, &conf).expect("binding conf attached");
        // The tip link's nabla_confirmation is now a non-null map (spliced).
        let stored = tip_conf(&confirmed);
        assert!(stored.is_map(), "binding nabla_confirmation must be spliced as a map");
        // And it re-decodes to a typed conf that still verifies against (prev,new).
        let typed: axiom_core_logic::types::NablaConfirmation = {
            let mut buf = Vec::new();
            ciborium::into_writer(&stored, &mut buf).unwrap();
            ciborium::from_reader(buf.as_slice()).unwrap()
        };
        assert!(
            axiom_core_logic::fact::verify_nabla_confirmation(&prev, &new, &typed).is_ok(),
            "spliced conf must re-verify against the tip transition",
        );
    }

    /// KI#33 negative case (the load-bearing fix): a conf that does NOT bind
    /// to the tip transition is REFUSED — `attach_confirmation_to_tip` returns
    /// None and the tip link stays null/scarred (a present-but-invalid conf
    /// would permanently wedge the wallet at heal→burn re-verify).
    #[test]
    fn attach_refuses_non_binding_conf_tip_stays_scarred() {
        let prev = [0x10u8; 32];
        let new = [0x11u8; 32];
        let chain = chain_with_transition(prev, new);

        // (a) A real conf bound to a DIFFERENT transition → must not splice.
        let other_conf = binding_conf_value(&[0x20u8; 32], &[0x21u8; 32]);
        assert!(
            attach_confirmation_to_tip(&chain, &other_conf).is_none(),
            "a conf bound to a different transition must be refused",
        );

        // (b) The stub conf from the Nabla response (random sig/pk, no real
        // signature over the transition) → must not splice either.
        let stub_conf = confirmation_from_response(&make_confirm_response(true, "CONFIRMED"))
            .expect("usable shape");
        let result = attach_confirmation_to_tip(&chain, &stub_conf);
        assert!(result.is_none(), "a non-binding stub conf must be refused");

        // The original chain's tip stays scarred (null) — gate refused in place.
        assert_eq!(tip_conf(&chain), Value::Null, "tip must remain null/scarred");
    }

    #[test]
    fn attach_on_non_chain_is_none() {
        let conf = binding_conf_value(&[0x10u8; 32], &[0x11u8; 32]);
        assert!(attach_confirmation_to_tip(b"\x00not-a-chain", &conf).is_none());
    }
}
