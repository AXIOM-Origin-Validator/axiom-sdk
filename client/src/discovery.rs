//! Validator discovery — find validators and their capabilities.
//!
//! Two discovery methods:
//! - `discover_from_env(path)`: Read from axiom-env.json (dev/test)
//! - `discover_from_nabla(seed)`: Query Nabla network (production)

use axiom_sdk_core::errors::{ErrorCode, SdkError, SdkResult};

/// Validator info returned by discovery.
#[derive(Debug, Clone)]
pub struct ValidatorInfo {
    /// Validator name (e.g. "alpha").
    pub name: String,
    /// Email address for SMTP delivery (e.g. "alpha@axiom").
    pub email: String,
    /// Validator ID tuple for SDK functions: (name, email).
    pub id_tuple: (String, String),
}

/// Discover validators from axiom-env.json (dev/test mode).
///
/// ```python
/// validators = discover_from_env("/home/user/axiom/.axiom-env.json")
/// # Returns list of (name, email) tuples ready for wallet.send()
/// ```
pub fn discover_from_env(env_path: &str) -> SdkResult<Vec<ValidatorInfo>> {
    let data = std::fs::read_to_string(env_path).map_err(|e|
        SdkError::fatal(ErrorCode::InternalError, format!("Cannot read {}: {}", env_path, e))
    )?;
    let json: serde_json::Value = serde_json::from_str(&data).map_err(|e|
        SdkError::fatal(ErrorCode::InternalError, format!("Invalid JSON in {}: {}", env_path, e))
    )?;

    let validators = json.get("validators")
        .and_then(|v| v.as_array())
        .ok_or_else(|| SdkError::fatal(ErrorCode::InternalError, "No 'validators' array in env file"))?;

    let mut result = Vec::new();
    for v in validators {
        let name = v.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let email = v.get("email").and_then(|v| v.as_str())
            .unwrap_or(&format!("{}@axiom", name)).to_string();
        if !name.is_empty() {
            result.push(ValidatorInfo {
                id_tuple: (name.clone(), email.clone()),
                name,
                email,
            });
        }
    }

    if result.is_empty() {
        return Err(SdkError::fatal(ErrorCode::InternalError, "No validators found in env file"));
    }

    Ok(result)
}

/// Discover Nabla node HTTP addresses from axiom-env.json.
pub fn discover_nabla_from_env(env_path: &str) -> SdkResult<Vec<String>> {
    let data = std::fs::read_to_string(env_path).map_err(|e|
        SdkError::fatal(ErrorCode::InternalError, format!("Cannot read {}: {}", env_path, e))
    )?;
    let json: serde_json::Value = serde_json::from_str(&data).map_err(|e|
        SdkError::fatal(ErrorCode::InternalError, format!("Invalid JSON: {}", e))
    )?;

    let nabla = json.get("nabla_nodes")
        .and_then(|v| v.as_array())
        .ok_or_else(|| SdkError::fatal(ErrorCode::InternalError, "No 'nabla_nodes' in env file"))?;

    let mut addrs = Vec::new();
    for n in nabla {
        let http_port = n.get("http_port").and_then(|v| v.as_u64()).unwrap_or(0);
        if http_port > 0 {
            addrs.push(format!("127.0.0.1:{}", http_port));
        }
    }

    Ok(addrs)
}

/// Discover validators via VSP (Validator Status Protocol, YP §27.11 — formerly YPX-008).
///
/// Queries a seed validator for its status + known peers. Each
/// validator's VSP response includes `known_validators` — a list
/// of other validators it knows about. One seed → full network.
///
/// Requires a working SMTP relay (KIDDO) and maildir for responses.
/// The VSP request goes through the same email path as witness requests.
pub fn discover_from_validator<S: axiom_sdk_core::traits::Storage>(
    storage: &S,
    outbox_wallet_dir: &str,
    seed_email: &str,
    from_email: &str,
    maildir_inbox: &str,
) -> SdkResult<Vec<ValidatorInfo>> {
    // Per the SDK ↔ transport contract: write to outbox; the carrier
    // (KIDDO or whatever the deployment runs) ships the email. The
    // signature change from `(smtp_host, smtp_port)` to
    // `(storage, outbox_wallet_dir)` reflects the layering: discovery
    // doesn't open SMTP directly anymore.
    let request_id = uuid::Uuid::new_v4().to_string();
    let payload = ciborium::Value::Map(vec![
        (ciborium::Value::Text("request_id".into()), ciborium::Value::Text(request_id.clone())),
    ]);
    let mut payload_buf = Vec::new();
    ciborium::into_writer(&payload, &mut payload_buf).expect("CBOR");

    let email = crate::redeem::build_email(
        from_email, seed_email, "validator_status", &request_id, &payload_buf,
    );
    crate::outbox::write_outbox_eml(storage, outbox_wallet_dir, &email)?;

    // Poll for response
    let inbox_new = format!("{}/new", maildir_inbox);
    let inbox_cur = format!("{}/cur", maildir_inbox);
    let deadline = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 15;

    loop {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        if now > deadline {
            return Err(SdkError::retryable(ErrorCode::NetworkTimeout, "VSP query timeout"));
        }

        if let Ok(entries) = std::fs::read_dir(&inbox_new) {
            for entry in entries.flatten() {
                let path = entry.path();
                let content = match std::fs::read_to_string(&path) {
                    Ok(c) => c, Err(_) => continue,
                };
                if !content.contains(&request_id) { continue; }
                if content.contains("AXIOM/cheque/") { continue; }

                // Parse response. This mail carries OUR request id: from here a
                // body that does not decode is an ERROR (§13), never a skip.
                let normalized = content.replace("\r\n", "\n");
                let parts: Vec<&str> = normalized.splitn(2, "\n\n").collect();
                if parts.len() < 2 {
                    return Err(SdkError::fatal(ErrorCode::InternalError, "VSP reply has no body"));
                }
                let body = parts[1].trim();

                use base64::Engine;
                let raw = base64::engine::general_purpose::STANDARD.decode(body).map_err(|e|
                    SdkError::fatal(ErrorCode::InternalError, format!("VSP reply body is not base64: {e}"))
                )?;

                // Consume
                let dest = format!("{}/{}:2,S", inbox_cur, entry.file_name().to_string_lossy());
                let _ = std::fs::rename(&path, &dest);

                // Extract validator info
                return parse_vsp_response(&raw, &request_id);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// Decode a VSP reply — YP §27.11.2.2 AS BUILT (KI#179, 2026-10-01).
///
/// The reply is the standard ANTIE envelope, Core `ResponsePayload`, decoded
/// TYPED (no mirror struct, no key-walking). `query_data` is Core
/// `ValidatorStatusResponse` (the validator itself, `validator_name`, plus
/// `known_validators`); the envelope's `validator_hints` repeats the peers on the
/// §27.5 channel and is read too. A validator's mail address is its `email:`
/// carrier — an entry without one cannot be reached by this (email) path and is
/// left out; there is NO `<name>@axiom` default (no-fallback rule).
///
/// ⚠ RULE 0 §4 — the reading this replaces: the previous parser walked the reply
/// as an untyped map for TOP-LEVEL `validator_name` / `carriers` /
/// `known_validators` keys, which the envelope never has (they live inside
/// `query_data`), and read a peer `email` key no `ValidatorHint` carries. Every
/// real reply therefore produced "no validator info" (RULE 3 shape 4) — and
/// ANTIE had been renaming `validator_name` to `name` besides.
fn parse_vsp_response(raw: &[u8], request_id: &str) -> SdkResult<Vec<ValidatorInfo>> {
    use axiom_core_logic::types::{ResponsePayload, ValidatorStatusResponse};
    let fatal = |m: String| SdkError::fatal(ErrorCode::InternalError, m);

    let resp: ResponsePayload = ciborium::from_reader(raw)
        .map_err(|e| fatal(format!("VSP reply is not a ResponsePayload: {e}")))?;
    if resp.request_id != request_id {
        return Err(fatal(format!("VSP reply answers request {}, not {request_id}", resp.request_id)));
    }
    if !resp.success {
        return Err(fatal(format!("VSP query refused: {:?} {:?}", resp.error, resp.error_response)));
    }
    let status: ValidatorStatusResponse = resp.query_data
        .ok_or_else(|| fatal("VSP reply carries no query_data".into()))?
        .deserialized()
        .map_err(|e| fatal(format!("VSP query_data is not a ValidatorStatusResponse: {e}")))?;

    // YPX-007 §9.5 — the responder's ZKP preference comes from its verified record only.
    if let Some(id) = verified_zkp_qualification(&status) {
        crate::runtime::note_zkp_qualified(id);
    }

    let mut validators: Vec<ValidatorInfo> = Vec::new();
    let mut add = |name: &str, carriers: &[String]| {
        let email = carriers.iter().find_map(|c| c.strip_prefix("email:"));
        if let Some(email) = email {
            if !name.is_empty() && !validators.iter().any(|v| v.name == name || v.email == email) {
                validators.push(ValidatorInfo {
                    id_tuple: (name.to_string(), email.to_string()),
                    name: name.to_string(),
                    email: email.to_string(),
                });
            }
        }
    };
    add(&status.validator_name, &status.carriers);
    for h in status.known_validators.iter().chain(resp.validator_hints.iter()) {
        add(&h.name, &h.carriers);
    }

    if validators.is_empty() {
        return Err(fatal("VSP reply named no validator reachable by an email: carrier".into()));
    }
    Ok(validators)
}

/// YPX-007 §9.5 (KI#125) — `Some(validator_id)` iff the VSP reply carries a
/// qualification record that verifies (`validation::verify_zkp_qualification_record`,
/// the one core-logic verifier) AND names the responding validator. The bool
/// `zkp_qualified` is never read. Anything else — no record, a tampered one,
/// someone else's — is simply "not qualified", never an error. The SDK loads no
/// zkVM IMAGE_ID, so `program_digest` is not compared (§9.5). "Verifies" =
/// under the record's OWN embedded `dilithium_pk` (bound to no VBC) with
/// `validator_id` matched to the self-reported VSP id — any responder can mint
/// one for any id, so it steers the fresh-slot PREFERENCE only (§9.4).
pub fn verified_zkp_qualification(
    status: &axiom_core_logic::types::ValidatorStatusResponse,
) -> Option<[u8; 32]> {
    let record = status.zkp_qualification.as_ref()?;
    axiom_core_logic::validation::verify_zkp_qualification_record(record).ok()?;
    (hex::encode(record.validator_id) == status.validator_id).then_some(record.validator_id)
}

#[cfg(test)]
mod vsp_tests {
    use super::*;
    use axiom_core_logic::types::{ResponsePayload, ValidatorHint, ValidatorStatusResponse};

    fn hint(n: u8) -> ValidatorHint {
        ValidatorHint {
            validator_id: [n; 32],
            name: format!("peer-{n}"),
            carriers: vec![format!("tot:peer{n}.vsp.test:443"), format!("email:peer{n}@vsp.test")],
            proof_cap: Some("dmap".into()),
            last_seen: Some(1),
            ed25519_pk: None,
            encryption_public_key: String::new(),
            supported_encryption: String::new(),
        }
    }

    fn status(peers: Vec<ValidatorHint>) -> ValidatorStatusResponse {
        ValidatorStatusResponse {
            zkp_qualification: None,
            request_id: "r1".into(), validator_name: "alpha".into(), validator_id: "00".repeat(32),
            proof_cap: "dmap".into(), carriers: vec!["email:alpha@vsp.test".into()],
            core_version: "x".into(), uptime_secs: 1, witness_count: 2, redeem_count: 3,
            zkp_qualified: false, known_validators: peers, fee_rate_bps: 50, fee_valid_until: 0,
            fee_min_amount: 0, jurisdiction: "SG".into(), operator_name: String::new(),
            operator_contact: String::new(), supported_encryption: String::new(),
            encryption_public_key: String::new(), stake: 0, notes: String::new(), digit_version: 0,
        }
    }

    /// The reply exactly as ANTIE builds it (`antie/src/gateway.rs::vsp_reply`):
    /// the Core envelope, `query_data` = the whole Core type, peers repeated on
    /// `validator_hints`.
    fn antie_reply(request_id: &str, st: &ValidatorStatusResponse, hints: Vec<ValidatorHint>) -> Vec<u8> {
        let reply = ResponsePayload {
            success: true, request_id: request_id.into(), witness_signature: None,
            cheque_for_receiver: None, scar_consent_voucher: None, produced_state_id: None,
            receipt: None, commitment_hash: None, state_hash: None, receipt_commitment: None,
            txid: None, state_id: None, error: None, rejection_code: None, error_response: None,
            validator_hints: hints, sender_fact_chain: None, receiver_fact_chain: None,
            fact_signature: None,
            query_data: Some(ciborium::Value::serialized(st).unwrap()),
            sender_state: None, vbc_signature: None,
        };
        let mut b = Vec::new();
        ciborium::into_writer(&reply, &mut b).unwrap();
        b
    }

    /// KI#179 — discovery returns the validators in a real reply (before
    /// 2026-10-01 it returned "no validator info" for every one). Mutation
    /// (2026-10-01): reading the top-level `validator_name` / `known_validators`
    /// keys again turns this red.
    #[test]
    fn parse_vsp_response_reads_antie_reply() {
        let st = status(vec![hint(1), hint(2)]);
        let raw = antie_reply("req-9", &st, vec![hint(2), hint(3)]);
        let got = parse_vsp_response(&raw, "req-9").expect("a real ANTIE reply decodes");
        let pairs: Vec<(String, String)> = got.iter().map(|v| v.id_tuple.clone()).collect();
        assert_eq!(pairs, vec![
            ("alpha".to_string(), "alpha@vsp.test".to_string()),
            ("peer-1".to_string(), "peer1@vsp.test".to_string()),
            ("peer-2".to_string(), "peer2@vsp.test".to_string()),
            ("peer-3".to_string(), "peer3@vsp.test".to_string()),
        ], "self + known_validators + envelope hints, deduplicated, emails from the email: carrier");
    }

    /// KI#125 / YP-SDK §5.1 — the ZKP preference comes ONLY from a verified
    /// record: `zkp_qualified = true` alone, or a record that does not verify, is
    /// "not qualified" — and never an error (the reply still decodes). The positive
    /// verifier path is `core/logic` `modes::tests::ki125_zkp_qualify` (a valid
    /// Nabla root cannot be minted outside core-logic's cfg(test)).
    /// Mutation (2026-10-03): returning the id when `status.zkp_qualified` is set ⇒ red.
    #[test]
    fn ki125_zkvm_preference_only_from_a_verified_record() {
        use axiom_core_logic::types::{NablaOodsAttestation, ZkpQualificationRecord};
        let mut st = status(vec![]);
        st.zkp_qualified = true;
        assert_eq!(verified_zkp_qualification(&st), None, "the bool is never read");
        let att = NablaOodsAttestation {
            oods_size: 1, tick: 100, baseline_size: 0, baseline_tick: 0, nabla_node_pk: [1; 32],
            nabla_signature: vec![2; 64], nbc_issuer_pk: vec![], nbc_signature: vec![], nbc_commitment: vec![],
        };
        st.zkp_qualification = Some(ZkpQualificationRecord {
            validator_id: [0; 32], dilithium_pk: vec![3; 8], core_id: [4; 32], program_digest: [5; 32],
            att_before: att.clone(), att_after: att, zkp_nonce_hash: [6; 32], signature: vec![7; 8],
        });
        assert_eq!(verified_zkp_qualification(&st), None, "an unverifiable record is not qualified");
        let raw = antie_reply("req-z", &st, vec![]);
        assert!(parse_vsp_response(&raw, "req-z").is_ok(), "a bad record is never an error");
    }

    /// No `<name>@axiom` fallback: a peer with no `email:` carrier is not
    /// invented an address; a reply with nothing reachable is an error.
    #[test]
    fn parse_vsp_response_never_invents_an_email() {
        let mut no_mail = hint(4);
        no_mail.carriers = vec!["tot:peer4.vsp.test:443".into()];
        let mut st = status(vec![no_mail]);
        st.carriers = vec![];
        let raw = antie_reply("req-9", &st, vec![]);
        assert!(parse_vsp_response(&raw, "req-9").is_err());
    }

    /// Decode failure, a wrong request id, or a refusal is an ERROR (§13).
    #[test]
    fn parse_vsp_response_fails_closed() {
        assert!(parse_vsp_response(b"\xa0", "req-9").is_err(), "an empty map is not a ResponsePayload");
        let raw = antie_reply("other", &status(vec![]), vec![]);
        assert!(parse_vsp_response(&raw, "req-9").is_err(), "a reply to another request");
    }
}
