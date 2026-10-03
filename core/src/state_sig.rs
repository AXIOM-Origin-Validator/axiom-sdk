//! KI#46 — YPX-009 client state-signature (the wallet's authorship sig on
//! every Nabla register, verified by the mesh on the gossip flood and AE
//! adoption paths).
//!
//! ONE home for the SDK side: both the imperative register builder
//! (`axiom-sdk::nabla`) and the machine-path builder
//! (`machines::genesis_claim::build_register_message`, used by SendMachine)
//! sign through here. The nabla side MIRRORS these functions byte-for-byte
//! (`axiom_nabla::gossip::client_state_sign_payload`,
//! `axiom_nabla::registration::smt_bucket`) — layering forbids a shared
//! crate (nabla must not depend on SDK crates; core/logic is the guest
//! ELF), so both sides pin the SAME test vectors. Change one, change both.
//!
//! NO TICK in the payload: the commit tick is node-stamped and unknowable
//! at client signing time — binding it is why YPX-009 sat unwired while
//! gossip dropped every signed-pk register (KI#46). Replaying the sig can
//! only re-assert the same idempotent transition; staleness/ordering are
//! governed by the WI3 seq gate and the consumed-state gates.

// `Vec` is prelude-provided only under std. This crate is
// `#![cfg_attr(not(feature = "std"), no_std)]`, so the wasm/browser build
// (sdk/wasm, default-features off) needs the explicit alloc import — without
// it `sign_client_state` fails to compile there while the native build stays
// green. Same import every sibling module carries.
use alloc::vec::Vec;

/// BLAKE3("AXIOM_WALLET_STATE" || bucket || new_state || tx_hash).
// KI#53: defined ONCE in Core. This file previously carried an independent
// copy of the same hash — signer side here, verifier side in nabla/gossip.rs,
// no Core-owned definition. They agreed by review, not by construction.
pub use axiom_core_logic::compute::client_state_sign_payload;


/// MIRRORS `axiom_nabla::registration::smt_bucket`. The mesh verifies the
/// state sig against the SMT BUCKET (`entry.wallet_id`) — tier-derived for
/// non-Standard tiers, the raw pk for k=3.
// Pattern 1 sweep — ONE derivation, owned by Core (was duplicated here and in
// `nabla/src/registration.rs`). Never re-implement: this feeds
// `client_state_sign_payload`, and a drift breaks every register signature.
pub use axiom_core_logic::compute::smt_bucket;

/// The payload the wallet key signs for a register of `new_state` via
/// `tx_hash`. Derives (bucket, tier) exactly like the register builders do,
/// so the sig always matches the entry the mesh will verify.
pub fn compute_client_state_payload(
    wallet_pk: &[u8],
    wallet_address: &str,
    new_state: &[u8],
    tx_hash: &[u8],
) -> [u8; 32] {
    let wallet_id: [u8; 32] = wallet_pk.try_into().unwrap_or([0u8; 32]);
    // Fail-closed to Standard (3): a mangled address never invents a bucket.
    let k_tier: u8 = axiom_core_logic::wallet_id::extract_security_level(wallet_address)
        .map(|(k, _)| k)
        .unwrap_or(3);
    let bucket = smt_bucket(&wallet_id, k_tier);
    let new_state_arr: [u8; 32] = new_state.try_into().unwrap_or([0u8; 32]);
    let tx_hash_arr: [u8; 32] = tx_hash.try_into().unwrap_or([0u8; 32]);
    client_state_sign_payload(&bucket, &new_state_arr, &tx_hash_arr)
}

/// Sign the client state payload with the wallet's Ed25519 seed. Returns
/// the 64-byte signature, or an empty vec if the seed is malformed — the
/// CALLER must surface that (an empty sig with a non-zero pk is dropped
/// mesh-wide; never send it).
pub fn sign_client_state(
    private_key: &[u8],
    wallet_pk: &[u8],
    wallet_address: &str,
    new_state: &[u8],
    tx_hash: &[u8],
) -> Vec<u8> {
    use ed25519_dalek::Signer;
    let Ok(seed) = <[u8; 32]>::try_from(private_key) else {
        return Vec::new();
    };
    let payload = compute_client_state_payload(wallet_pk, wallet_address, new_state, tx_hash);
    ed25519_dalek::SigningKey::from_bytes(&seed)
        .sign(&payload)
        .to_bytes()
        .to_vec()
}

#[cfg(test)]
mod tests {
    // Pinned identically in axiom-nabla (gossip.rs) — change one, change both.
    #[test]
    fn client_state_payload_pinned_vector() {
        let payload =
            super::client_state_sign_payload(&[0x11; 32], &[0x22; 32], &[0x33; 32]);
        assert_eq!(
            hex::encode(payload),
            "671ddff46c3f61b16a08bb378fc22546066759306747f5cae69fde9afa5dc55e",
        );
    }

    #[test]
    fn smt_bucket_pinned_vector() {
        // YP §16.14.12 v2.19.0 (KI#149): the bucket is the STATE CLASS — every
        // online tier (3/4/5) shares the identity bucket; only the Ark (k=0)
        // ledger hashes into its own.
        assert_eq!(super::smt_bucket(&[0x11; 32], 3), [0x11; 32]);
        assert_eq!(super::smt_bucket(&[0x11; 32], 4), [0x11; 32]);
        assert_eq!(super::smt_bucket(&[0x11; 32], 5), [0x11; 32]);
        assert_eq!(
            hex::encode(super::smt_bucket(&[0x11; 32], 0)),
            "37c4690ccea9b1912673ea13581b05d86890d3859aa81f54ca9f452a97bf6ddf",
        );
    }

    /// The signature sign_client_state produces must verify against the
    /// payload the mesh recomputes — end-to-end within the SDK side.
    #[test]
    fn sign_verifies_against_recomputed_payload() {
        use ed25519_dalek::Verifier;
        let sk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let sig = super::sign_client_state(&[7u8; 32], &pk, "x", &[0xAA; 32], &[0xBB; 32]);
        assert_eq!(sig.len(), 64);
        let payload = super::compute_client_state_payload(&pk, "x", &[0xAA; 32], &[0xBB; 32]);
        let sig64: [u8; 64] = sig.as_slice().try_into().unwrap();
        assert!(sk.verifying_key()
            .verify(&payload, &ed25519_dalek::Signature::from_bytes(&sig64))
            .is_ok());
    }

    /// Malformed seed → EMPTY sig (caller must refuse to send).
    #[test]
    fn malformed_seed_yields_empty_sig() {
        assert!(super::sign_client_state(&[1u8; 16], &[2u8; 32], "x", &[3u8; 32], &[4u8; 32]).is_empty());
    }
}
