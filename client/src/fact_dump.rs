//! FACT chain inspector — pretty-print a wallet's fact_chain for debugging.
//!
//! Used by `axiom-cli wallet dump-fact-chain` to surface the chain's
//! structure at a glance during soak / production debugging:
//!
//! - link tx_id, state pair, amount, witness count
//! - confirmation / burn / scar status
//! - A2 sender_anchor presence (REDEEM marker)
//! - chain continuity check (`link[i].prev == link[i-1].new`)
//! - resolved/scarred/burned counts
//! - checkpoint summary if present
//!
//! Pure formatter — takes a decoded chain (`serde_json::Value`) and
//! returns a `String`. Decoupled from `Wallet` so tests don't need a
//! filesystem fixture.

use serde_json::Value;

const HEX_TRUNCATE: usize = 8;

/// Decode raw fact_chain bytes (CBOR-only) to a `serde_json::Value`
/// for display. Returns `None` if the bytes are missing or aren't
/// valid CBOR. fact_chain is always CBOR-encoded by the SDK
/// (commit bf33b07); a JSON-encoded chain on disk is a bug to
/// surface, not a fallback to silently support.
pub fn decode_fact_chain_bytes(bytes: Option<&[u8]>) -> Option<Value> {
    let b = bytes?;
    let cv = ciborium::from_reader::<ciborium::Value, _>(b).ok()?;
    cbor_value_to_json(&cv)
}

/// Format a decoded FACT chain into a human-readable dump.
///
/// Layout:
/// ```text
/// FACT chain (5 links, checkpoint=none):
/// [0] tx=aabbccdd amount=1000 prev=00000000→01010101 wit=3 conf=YES burn=-  anchor=-
/// [1] tx=eeff0011 amount=2000 prev=01010101→02020202 wit=3 conf=YES burn=-  anchor=ffeeddcc [REDEEM]
/// [2] tx=22334455 amount=500  prev=02020202→03030303 wit=3 conf=NO  burn=-  anchor=-        [SCAR]
///
/// continuity: OK
/// resolved: 2/3 confirmed, 1 scar, 0 burned
/// ```
pub fn format_fact_chain(chain: Option<&Value>) -> String {
    let mut out = String::new();
    let chain = match chain {
        Some(c) => c,
        None => {
            out.push_str("FACT chain: <empty / unparseable>\n");
            return out;
        }
    };

    let links_slice: &[Value] = chain
        .get("links")
        .and_then(|l| l.as_array())
        .map(|v| v.as_slice())
        .unwrap_or(&[]);

    let cp = chain.get("checkpoint").filter(|v| !v.is_null());
    let cp_label = if cp.is_some() { "present" } else { "none" };
    out.push_str(&format!(
        "FACT chain ({} links, checkpoint={}):\n",
        links_slice.len(),
        cp_label,
    ));

    let mut confirmed = 0usize;
    let mut scarred = 0usize;
    let mut burned = 0usize;
    let mut continuity_ok = true;
    let mut prev_new_sid: Option<Vec<u8>> = None;

    for (i, link) in links_slice.iter().enumerate() {
        let tx_id = extract_bytes_short(link, "tx_id");
        let prev = extract_bytes_short(link, "previous_state_id");
        let new = extract_bytes_short(link, "new_state_id");
        let amount = link.get("amount").and_then(|v| v.as_u64()).unwrap_or(0);
        let wit = link
            .get("witnesses")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        let has_conf = link
            .get("nabla_confirmation")
            .map(|v| !v.is_null())
            .unwrap_or(false);
        let has_burn = link
            .get("burn_proof")
            .map(|v| !v.is_null())
            .unwrap_or(false);
        let anchor = extract_bytes_short(link, "sender_anchor");

        let mut tags = Vec::new();
        if anchor != "-" {
            tags.push("REDEEM");
        }
        if has_burn {
            tags.push("BURNED");
        }
        if !has_conf && !has_burn {
            tags.push("SCAR");
        }
        let tag_str = if tags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", tags.join(","))
        };

        out.push_str(&format!(
            "[{}] tx={} amount={} prev={}→{} wit={} conf={} burn={} anchor={}{}\n",
            i,
            tx_id,
            amount,
            prev,
            new,
            wit,
            if has_conf { "YES" } else { "NO " },
            if has_burn { "YES" } else { "-  " },
            anchor,
            tag_str,
        ));

        if has_burn {
            burned += 1;
        } else if has_conf {
            confirmed += 1;
        } else {
            scarred += 1;
        }

        // Continuity check: link[i].prev should equal link[i-1].new.
        let cur_prev = extract_bytes_raw(link, "previous_state_id");
        if let (Some(prev_bytes), Some(cur)) = (&prev_new_sid, &cur_prev) {
            if prev_bytes != cur {
                continuity_ok = false;
            }
        }
        prev_new_sid = extract_bytes_raw(link, "new_state_id");
    }

    if !links_slice.is_empty() {
        out.push('\n');
        out.push_str(&format!(
            "continuity: {}\n",
            if continuity_ok { "OK" } else { "BROKEN" },
        ));
        out.push_str(&format!(
            "resolved: {}/{} confirmed, {} scar, {} burned\n",
            confirmed,
            links_slice.len(),
            scarred,
            burned,
        ));
    }

    if let Some(cp) = cp {
        out.push('\n');
        out.push_str("checkpoint:\n");
        let cc = cp
            .get("compressed_count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let total = cp
            .get("total_amount")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let final_sid = extract_bytes_short(cp, "final_state_id");
        let genesis_sid = extract_bytes_short(cp, "genesis_state_id");
        let sigs = cp
            .get("validator_sigs")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        out.push_str(&format!("  compressed_count: {}\n", cc));
        out.push_str(&format!("  total_amount:     {}\n", total));
        out.push_str(&format!("  genesis_state_id: {}\n", genesis_sid));
        out.push_str(&format!("  final_state_id:   {}\n", final_sid));
        out.push_str(&format!("  validator_sigs:   {}\n", sigs));
    }

    out
}

fn extract_bytes_raw(link: &Value, field: &str) -> Option<Vec<u8>> {
    let v = link.get(field)?;
    if v.is_null() {
        return None;
    }
    if let Some(s) = v.as_str() {
        return hex::decode(s).ok();
    }
    if let Some(arr) = v.as_array() {
        let bytes: Vec<u8> = arr
            .iter()
            .filter_map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
            .collect();
        if !bytes.is_empty() {
            return Some(bytes);
        }
    }
    None
}

fn extract_bytes_short(link: &Value, field: &str) -> String {
    match extract_bytes_raw(link, field) {
        Some(b) if !b.is_empty() => {
            let h = hex::encode(&b);
            if h.len() > HEX_TRUNCATE {
                h[..HEX_TRUNCATE].to_string()
            } else {
                h
            }
        }
        _ => "-".to_string(),
    }
}

/// Convert ciborium::Value to serde_json::Value. Same logic as the
/// wallet's internal converter — duplicated here to keep the formatter
/// self-contained.
fn cbor_value_to_json(v: &ciborium::Value) -> Option<Value> {
    use serde_json::{Map, Number};
    match v {
        ciborium::Value::Null => Some(Value::Null),
        ciborium::Value::Bool(b) => Some(Value::Bool(*b)),
        ciborium::Value::Integer(i) => {
            let n: i128 = (*i).into();
            if let Ok(u) = u64::try_from(n) {
                Some(Value::Number(u.into()))
            } else if let Ok(s) = i64::try_from(n) {
                Some(Value::Number(s.into()))
            } else {
                Number::from_f64(n as f64).map(Value::Number)
            }
        }
        ciborium::Value::Float(f) => Number::from_f64(*f).map(Value::Number),
        ciborium::Value::Bytes(b) => Some(Value::String(hex::encode(b))),
        ciborium::Value::Text(s) => Some(Value::String(s.clone())),
        ciborium::Value::Array(arr) => {
            let items: Vec<Value> =
                arr.iter().filter_map(cbor_value_to_json).collect();
            Some(Value::Array(items))
        }
        ciborium::Value::Map(pairs) => {
            let mut map = Map::new();
            for (k, val) in pairs {
                let key = match k {
                    ciborium::Value::Text(s) => s.clone(),
                    other => format!("{:?}", other),
                };
                if let Some(v) = cbor_value_to_json(val) {
                    map.insert(key, v);
                }
            }
            Some(Value::Object(map))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn empty_chain_dumps_zero_links() {
        let chain = json!({"links": [], "checkpoint": null});
        let out = format_fact_chain(Some(&chain));
        assert!(out.contains("0 links"));
        assert!(out.contains("checkpoint=none"));
        // No continuity / resolved lines for empty chain.
        assert!(!out.contains("continuity:"));
    }

    #[test]
    fn single_confirmed_link() {
        let chain = json!({
            "links": [{
                "tx_id": "aabbccdd",
                "previous_state_id": "00",
                "new_state_id": "01",
                "amount": 1000u64,
                "witnesses": [{}, {}, {}],
                "nabla_confirmation": {"nabla_node_id": "ff"},
                "burn_proof": null,
                "sender_anchor": null,
            }],
            "checkpoint": null,
        });
        let out = format_fact_chain(Some(&chain));
        assert!(out.contains("[0]"));
        assert!(out.contains("amount=1000"));
        assert!(out.contains("conf=YES"));
        assert!(out.contains("anchor=-"));
        assert!(out.contains("1/1 confirmed"));
        assert!(!out.contains("[SCAR]"));
        assert!(!out.contains("[REDEEM]"));
    }

    #[test]
    fn redeem_link_marks_with_anchor_and_redeem_tag() {
        let chain = json!({
            "links": [{
                "tx_id": "aabbccdd",
                "previous_state_id": "00",
                "new_state_id": "01",
                "amount": 5000u64,
                "witnesses": [{}, {}, {}],
                "nabla_confirmation": {"nabla_node_id": "ff"},
                "burn_proof": null,
                "sender_anchor": "ffeeddcc11223344",
            }],
            "checkpoint": null,
        });
        let out = format_fact_chain(Some(&chain));
        assert!(out.contains("anchor=ffeeddcc"));
        assert!(out.contains("[REDEEM]"));
    }

    #[test]
    fn scarred_link_tagged_and_counted() {
        let chain = json!({
            "links": [{
                "tx_id": "aabbccdd",
                "previous_state_id": "00",
                "new_state_id": "01",
                "amount": 1000u64,
                "witnesses": [{}, {}, {}],
                "nabla_confirmation": null,
                "burn_proof": null,
                "sender_anchor": null,
            }],
            "checkpoint": null,
        });
        let out = format_fact_chain(Some(&chain));
        assert!(out.contains("conf=NO"));
        assert!(out.contains("[SCAR]"));
        assert!(out.contains("0/1 confirmed, 1 scar"));
    }

    #[test]
    fn continuity_break_detected() {
        let chain = json!({
            "links": [
                {
                    "tx_id": "01",
                    "previous_state_id": "00",
                    "new_state_id": "aa",
                    "amount": 100u64,
                    "witnesses": [{}, {}, {}],
                    "nabla_confirmation": {"x": "y"},
                    "burn_proof": null,
                    "sender_anchor": null,
                },
                {
                    "tx_id": "02",
                    "previous_state_id": "bb",  // SHOULD be "aa" for continuity
                    "new_state_id": "cc",
                    "amount": 200u64,
                    "witnesses": [{}, {}, {}],
                    "nabla_confirmation": {"x": "y"},
                    "burn_proof": null,
                    "sender_anchor": null,
                }
            ],
            "checkpoint": null,
        });
        let out = format_fact_chain(Some(&chain));
        assert!(out.contains("continuity: BROKEN"));
    }

    #[test]
    fn checkpoint_summary_rendered() {
        let chain = json!({
            "links": [],
            "checkpoint": {
                "compressed_count": 5u64,
                "total_amount": 12345u64,
                "genesis_state_id": "1111",
                "final_state_id": "2222",
                "validator_sigs": [{}, {}, {}],
            }
        });
        let out = format_fact_chain(Some(&chain));
        assert!(out.contains("checkpoint=present"));
        assert!(out.contains("compressed_count: 5"));
        assert!(out.contains("total_amount:     12345"));
        assert!(out.contains("validator_sigs:   3"));
    }

    #[test]
    fn none_input_handled() {
        let out = format_fact_chain(None);
        assert!(out.contains("empty"));
    }

    #[test]
    fn decode_round_trip_through_cbor() {
        let chain = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("links".into()),
                ciborium::Value::Array(vec![]),
            ),
            (
                ciborium::Value::Text("checkpoint".into()),
                ciborium::Value::Null,
            ),
        ]);
        let mut buf = Vec::new();
        ciborium::into_writer(&chain, &mut buf).unwrap();
        let decoded = decode_fact_chain_bytes(Some(&buf)).unwrap();
        assert!(decoded.get("links").unwrap().as_array().unwrap().is_empty());
    }
}
