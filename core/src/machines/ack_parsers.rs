//! Canonical Nabla **ack-parsing** helpers — one definition of "what is a
//! successful register ack", shared by every caller.
//!
//! ## Why this module exists
//!
//! A Nabla register success is the externally-tagged
//! `WireMessage::RegisterAck(RegistrationAck { .. })` variant. Detecting it
//! is one line — `find` the `"RegisterAck"` key — but that one line was
//! independently re-coded in the WASM machines and in native
//! `axiom_sdk::nabla::register_with_nabla`. The two drifted: the WASM copy
//! checked for a `status == "CONFIRMED"` field that does NOT exist on
//! `RegistrationAck`, so it read EVERY successful ack as a failure →
//! `registered=false` → permanent false FACT scars on every browser claim
//! (fixed 2b2c648d). Native was always correct (variant-presence).
//!
//! This module pins the detection to ONE no_std site so the WASM machines
//! AND native both call in — drift becomes a compile-time matter, and
//! `scripts/check_typed_wire_drift.sh` Rule 8 enforces that no `fn
//! parse_*_ack` lives anywhere else.
//!
//! The companion FactConfirmResponse parser lives in
//! [`crate::machines::fact_confirm`] (the other Rule-8 canonical site).

use alloc::vec::Vec;

use ciborium::Value;

/// The body pairs of a successful `RegisterAck`, or `None` if the response
/// is not a success (e.g. `RegisterRejected`, a reader redirect, or
/// non-ack bytes).
///
/// This is the single source of truth for "is this a successful register
/// ack". Native reads version fields (`server_protocol_version`,
/// `min_client_protocol_version`) out of the returned body; the WASM
/// machines only care whether it is `Some` (see [`parse_register_ack`]).
pub fn register_ack_body(v: &Value) -> Option<&Vec<(Value, Value)>> {
    let outer = v.as_map()?;
    let (_, body) = outer
        .iter()
        .find(|(k, _)| k.as_text() == Some("RegisterAck"))?;
    body.as_map()
}

/// `true` iff `bytes` decode to a successful `RegisterAck`. The WASM
/// machines' entry point — they hold raw `NablaTcp` response bytes and need
/// only the success/failure bit. Routes through [`register_ack_body`] so the
/// success definition is shared with native.
///
/// `RegistrationAck` carries NO `status` field — presence of the
/// `RegisterAck` variant IS success (`RegisterRejected` = failure). Do not
/// reintroduce a `status == "CONFIRMED"` check (that was the 2b2c648d bug).
pub fn parse_register_ack(bytes: &[u8]) -> bool {
    match ciborium::from_reader::<Value, _>(bytes) {
        Ok(v) => register_ack_body(&v).is_some(),
        Err(_) => false,
    }
}

/// YPX-021 §8.2: extract the writer's OODS reading folded into a successful
/// `RegisterAck` (`RegistrationAck.oods_attestation`), ciborium re-encoded —
/// the SAME bytes native caches via `wallet.set_last_oods_attestation`
/// (`sdk/client/src/nabla.rs`). `None` when absent/null/not-an-ack. Without
/// this capture a browser wallet never holds an OODS reading, and Core's
/// §8.5 recovery gate (heal / HAL / recall REQUIRE a verified-healthy
/// reading) rejects every recovery with OodsUnhealthyRetry — the 2026-07-07
/// live-gate bug #2.
pub fn register_ack_oods_cbor(bytes: &[u8]) -> Option<Vec<u8>> {
    let v: Value = ciborium::from_reader(bytes).ok()?;
    let body = register_ack_body(&v)?;
    let (_, att) = body.iter().find(|(k, _)| k.as_text() == Some("oods_attestation"))?;
    if att.is_null() {
        return None;
    }
    let mut buf = Vec::new();
    ciborium::into_writer(att, &mut buf).ok()?;
    Some(buf)
}

/// Fork Settlement W7e — the `provenance` of a successful `RegisterAck`
/// body (`RegistrationAck.provenance`, serde external tagging in CBOR:
/// `"Ok"` | `"Wait"` | `{"Held": [txid…]}`, a txid being a 32-byte array of
/// integers or a byte string). `None` when the field is absent or malformed
/// (a node that does not report it) — never guessed as `Ok`. Native reads it
/// from the body it already holds; the machines via
/// [`register_ack_provenance`].
pub fn provenance_of_ack_body(body: &[(Value, Value)]) -> Option<crate::types::NablaProvenance> {
    use crate::types::NablaProvenance as P;
    let (_, v) = body.iter().find(|(k, _)| k.as_text() == Some("provenance"))?;
    match v {
        Value::Text(t) if t == "Ok" => Some(P::Ok),
        Value::Text(t) if t == "Wait" => Some(P::Wait),
        Value::Map(m) => {
            let (_, list) = m.iter().find(|(k, _)| k.as_text() == Some("Held"))?;
            let mut out = Vec::new();
            for item in list.as_array()? {
                let bytes: Vec<u8> = match item {
                    Value::Bytes(b) => b.clone(),
                    Value::Array(a) => a
                        .iter()
                        .map(|x| x.as_integer().and_then(|i| u8::try_from(i).ok()))
                        .collect::<Option<Vec<u8>>>()?,
                    _ => return None,
                };
                out.push(<[u8; 32]>::try_from(bytes.as_slice()).ok()?);
            }
            Some(P::Held(out))
        }
        _ => None,
    }
}

/// [`provenance_of_ack_body`] over raw response bytes — `None` when the bytes
/// are not a successful `RegisterAck`.
pub fn register_ack_provenance(bytes: &[u8]) -> Option<crate::types::NablaProvenance> {
    let v: Value = ciborium::from_reader(bytes).ok()?;
    provenance_of_ack_body(register_ack_body(&v)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn register_ack() -> Vec<u8> {
        // Real success shape — RegistrationAck fields, NO `status` field.
        let body = Value::Map(vec![
            (Value::Text("wallet_id".into()), Value::Bytes(vec![0u8; 32])),
            (Value::Text("new_state".into()), Value::Bytes(vec![0xAB; 32])),
            (Value::Text("server_protocol_version".into()), Value::Integer(7.into())),
        ]);
        let top = Value::Map(vec![(Value::Text("RegisterAck".into()), body)]);
        let mut buf = Vec::new();
        ciborium::into_writer(&top, &mut buf).unwrap();
        buf
    }

    fn register_ack_with(provenance: Value) -> Vec<u8> {
        let body = Value::Map(vec![
            (Value::Text("wallet_id".into()), Value::Bytes(vec![0u8; 32])),
            (Value::Text("provenance".into()), provenance),
        ]);
        let top = Value::Map(vec![(Value::Text("RegisterAck".into()), body)]);
        let mut buf = Vec::new();
        ciborium::into_writer(&top, &mut buf).unwrap();
        buf
    }

    /// Fork Settlement W7e — the ack's `provenance` in Nabla's serde shape
    /// (`[u8; 32]` = an array of 32 integers). Mutations: drop the Held arm /
    /// read Held as Ok → red.
    #[test]
    fn register_ack_provenance_ok_wait_held() {
        use crate::types::NablaProvenance as P;
        let txid = |b: u8| Value::Array((0..32).map(|_| Value::Integer(b.into())).collect());
        let held = Value::Map(vec![(Value::Text("Held".into()), Value::Array(vec![txid(7), txid(9)]))]);
        assert_eq!(register_ack_provenance(&register_ack_with(held)),
            Some(P::Held(vec![[7u8; 32], [9u8; 32]])));
        let bytes_form = Value::Map(vec![(Value::Text("Held".into()),
            Value::Array(vec![Value::Bytes(vec![3u8; 32])]))]);
        assert_eq!(register_ack_provenance(&register_ack_with(bytes_form)), Some(P::Held(vec![[3u8; 32]])));
        assert_eq!(register_ack_provenance(&register_ack_with(Value::Text("Wait".into()))), Some(P::Wait));
        assert_eq!(register_ack_provenance(&register_ack_with(Value::Text("Ok".into()))), Some(P::Ok));
        assert_eq!(register_ack_provenance(&register_ack()), None, "absent = not reported, never Ok");
        assert_eq!(register_ack_provenance(&register_rejected()), None);
    }

    fn register_rejected() -> Vec<u8> {
        let body = Value::Map(vec![(Value::Text("reason".into()), Value::Text("InvalidReceipt".into()))]);
        let top = Value::Map(vec![(Value::Text("RegisterRejected".into()), body)]);
        let mut buf = Vec::new();
        ciborium::into_writer(&top, &mut buf).unwrap();
        buf
    }

    #[test]
    fn ack_recognized_by_variant_not_status() {
        assert!(parse_register_ack(&register_ack()));
        assert!(!parse_register_ack(&register_rejected()));
        assert!(!parse_register_ack(b"\x00not-cbor"));
    }

    #[test]
    fn body_exposes_register_ack_fields_for_native() {
        let v: Value = ciborium::from_reader(register_ack().as_slice()).unwrap();
        let body = register_ack_body(&v).expect("ack body");
        let spv = body
            .iter()
            .find(|(k, _)| k.as_text() == Some("server_protocol_version"))
            .and_then(|(_, v)| v.as_integer());
        assert_eq!(spv, Some(7.into()));
        // A rejection has no body.
        let r: Value = ciborium::from_reader(register_rejected().as_slice()).unwrap();
        assert!(register_ack_body(&r).is_none());
    }

    /// YPX-021 §8.2 (live-gate bug #2): the OODS reading folded into a
    /// RegisterAck must be extractable — without the capture a browser wallet
    /// never holds a reading and Core rejects every recovery.
    #[test]
    fn register_ack_oods_extracts_and_null_is_none() {
        use axiom_core_logic::types::NablaOodsAttestation;
        let att = NablaOodsAttestation {
            oods_size: 9, tick: 42, baseline_size: 10, baseline_tick: 40,
            nabla_node_pk: [7u8; 32],
            nabla_signature: alloc::vec![1u8; 64],
            nbc_issuer_pk: alloc::vec![2u8; 8],
            nbc_signature: alloc::vec![3u8; 8],
            nbc_commitment: alloc::vec![4u8; 8],
        };
        let mut att_buf = Vec::new();
        ciborium::into_writer(&att, &mut att_buf).unwrap();
        let att_val: Value = ciborium::from_reader(att_buf.as_slice()).unwrap();
        let ack = Value::Map(alloc::vec![(
            Value::Text("RegisterAck".into()),
            Value::Map(alloc::vec![
                (Value::Text("tick".into()), Value::Integer(42.into())),
                (Value::Text("oods_attestation".into()), att_val),
            ]),
        )]);
        let mut bytes = Vec::new();
        ciborium::into_writer(&ack, &mut bytes).unwrap();
        let got = super::register_ack_oods_cbor(&bytes).expect("must extract");
        let round: axiom_core_logic::types::NablaOodsAttestation =
            ciborium::from_reader(got.as_slice()).unwrap();
        assert_eq!(round.oods_size, 9);
        assert_eq!(round.tick, 42);

        // null / absent → None; non-ack → None
        let ack_null = Value::Map(alloc::vec![(
            Value::Text("RegisterAck".into()),
            Value::Map(alloc::vec![
                (Value::Text("oods_attestation".into()), Value::Null),
            ]),
        )]);
        let mut b2 = Vec::new();
        ciborium::into_writer(&ack_null, &mut b2).unwrap();
        assert!(super::register_ack_oods_cbor(&b2).is_none());
        assert!(super::register_ack_oods_cbor(&[0u8; 3]).is_none());
    }
}
