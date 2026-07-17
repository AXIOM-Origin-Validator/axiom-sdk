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

/// Discover validators via VSP (Validator Status Protocol, YPX-008).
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

                // Parse response
                let normalized = content.replace("\r\n", "\n");
                let parts: Vec<&str> = normalized.splitn(2, "\n\n").collect();
                if parts.len() < 2 { continue; }
                let body = parts[1].trim();

                use base64::Engine;
                let raw = match base64::engine::general_purpose::STANDARD.decode(body) {
                    Ok(b) => b, Err(_) => continue,
                };
                let val: ciborium::Value = match ciborium::from_reader(raw.as_slice()) {
                    Ok(v) => v, Err(_) => continue,
                };

                // Consume
                let dest = format!("{}/{}:2,S", inbox_cur, entry.file_name().to_string_lossy());
                let _ = std::fs::rename(&path, &dest);

                // Extract validator info
                return parse_vsp_response(&val);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

fn parse_vsp_response(val: &ciborium::Value) -> SdkResult<Vec<ValidatorInfo>> {
    let map = val.as_map().ok_or_else(||
        SdkError::fatal(ErrorCode::InternalError, "VSP response is not a map")
    )?;

    let mut validators = Vec::new();

    // This validator
    let name = map.iter()
        .find(|(k, _)| k.as_text() == Some("validator_name"))
        .and_then(|(_, v)| v.as_text())
        .unwrap_or("").to_string();
    let carriers = map.iter()
        .find(|(k, _)| k.as_text() == Some("carriers"))
        .and_then(|(_, v)| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_text().map(|s| s.to_string())).collect::<Vec<_>>())
        .unwrap_or_default();
    let email = carriers.first()
        .and_then(|c| c.strip_prefix("email:"))
        .unwrap_or(&format!("{}@axiom", name))
        .to_string();

    if !name.is_empty() {
        validators.push(ValidatorInfo {
            id_tuple: (name.clone(), email.clone()),
            name,
            email,
        });
    }

    // Known peers from VSP
    if let Some((_, peers_val)) = map.iter().find(|(k, _)| k.as_text() == Some("known_validators")) {
        if let Some(peers) = peers_val.as_array() {
            for p in peers {
                if let Some(pmap) = p.as_map() {
                    let pname = pmap.iter()
                        .find(|(k, _)| k.as_text() == Some("name"))
                        .and_then(|(_, v)| v.as_text())
                        .unwrap_or("").to_string();
                    let pemail = pmap.iter()
                        .find(|(k, _)| k.as_text() == Some("email"))
                        .and_then(|(_, v)| v.as_text())
                        .unwrap_or(&format!("{}@axiom", pname))
                        .to_string();
                    if !pname.is_empty() && !validators.iter().any(|v| v.name == pname) {
                        validators.push(ValidatorInfo {
                            id_tuple: (pname.clone(), pemail.clone()),
                            name: pname,
                            email: pemail,
                        });
                    }
                }
            }
        }
    }

    if validators.is_empty() {
        return Err(SdkError::fatal(ErrorCode::InternalError, "VSP response had no validator info"));
    }

    Ok(validators)
}
