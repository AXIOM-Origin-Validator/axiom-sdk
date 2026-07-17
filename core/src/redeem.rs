//! Redeem protocol primitives — pure functions, zero IO.
//!
//! These are the building blocks for `wallet.redeem()`. Each function
//! implements one step of the redeem protocol (YP §4.6, CL5).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::errors::SdkResult;

/// Compute the redeem hash that the receiver signs to prove authorization.
///
/// Algorithm: `BLAKE3("AXIOM_REDEEM" || txid_bytes || receiver_pk)`.
/// Must match soak_test_v2.py line 1603-1612.
pub fn compute_redeem_hash(txid_hex: &str, receiver_pk: &[u8]) -> SdkResult<Vec<u8>> {
    let txid_bytes = hex::decode(txid_hex).map_err(|_| {
        crate::errors::SdkError::fatal(
            crate::errors::ErrorCode::ChequeNotFound,
            "Invalid txid hex in cheque",
        )
    })?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"AXIOM_REDEEM");
    hasher.update(&txid_bytes);
    hasher.update(receiver_pk);
    let hash = hasher.finalize();
    Ok(hash.as_bytes().to_vec())
}

/// Extract the txid hex from a cheque_id ("txid_hex:sender_wallet_id").
pub fn txid_from_cheque_id(cheque_id: &str) -> Option<String> {
    cheque_id.split(':').next().map(|s| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_redeem_hash_deterministic() {
        let txid = "aa".repeat(32); // 64 hex chars = 32 bytes
        let pk = [0x42u8; 32];
        let h1 = compute_redeem_hash(&txid, &pk).unwrap();
        let h2 = compute_redeem_hash(&txid, &pk).unwrap();
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 32);
    }

    #[test]
    fn test_compute_redeem_hash_different_inputs() {
        let pk = [0x42u8; 32];
        let h1 = compute_redeem_hash(&"aa".repeat(32), &pk).unwrap();
        let h2 = compute_redeem_hash(&"bb".repeat(32), &pk).unwrap();
        assert_ne!(h1, h2);
    }

    #[test]
    fn test_txid_from_cheque_id() {
        let cid = "abcdef1234:alice@axiom/abc";
        assert_eq!(txid_from_cheque_id(cid), Some("abcdef1234".to_string()));
    }

    #[test]
    fn test_compute_redeem_hash_bad_hex() {
        let result = compute_redeem_hash("not_hex!", &[0u8; 32]);
        assert!(result.is_err());
    }
}
