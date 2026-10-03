//! AXIOM SDK Core — pure protocol logic, zero IO.
//!
//! This crate contains the entire client-side protocol state machine for the
//! AXIOM network. It performs **no IO** — all filesystem, network, and platform
//! operations flow through three traits: [`Storage`], [`Transport`], and
//! [`Platform`].
//!
//! See `docs/AXIOM_YellowPaper_SDK.md` for the full specification.

#![cfg_attr(not(feature = "std"), no_std)]
// Wire-boundary functions (send/redeem builders, Wallet::restore +
// open_or_restore) take >7 args by design. CBOR-mutation paths produce
// nested `Vec<Option<(Vec<u8>, Option<ciborium::Value>, ...)>>` shapes
// that mirror the wire — a type alias hides the shape without
// simplifying it. Allow at crate scope.
#![allow(clippy::too_many_arguments, clippy::type_complexity)]

extern crate alloc;

pub mod app;
pub mod ark_session;
pub mod constants;
pub mod errors;
pub mod hints;
pub mod inherited_sweep;
pub mod machine;
pub mod machines;
pub mod network;
pub mod recv;
pub mod redeem;
pub mod send;
pub mod send_proof;
pub mod state_sig;
pub mod traits;
pub mod types;
pub mod ump;
pub mod wallet;
pub mod validator_join;
pub mod wallet_pairs;

// Re-export the public API at crate root for ergonomics.
pub use app::{App, ProofCap, ValidatorHint as SeedValidatorHint};
// Wire-defined proof type bytes (`hex(blake3(sphincs_pk))`-tier
// receivers carry these; see YPX-007 §2.3). Re-exported so SDK +
// FFI callers don't need an `axiom_core_logic::wallet_id::` path
// just to compare a tier byte.
pub use axiom_core_logic::wallet_id::{PROOF_TYPE_ZKP, PROOF_TYPE_DMAP, PROOF_TYPE_ARK};
pub use errors::{ErrorCode, Recovery, SdkError, SdkResult};
pub use machine::{Cl5Run, IoRequest, IoResult, Machine, StepResult};
pub use traits::{NablaTransport, Platform, Storage};
pub use types::*;
pub use wallet::{extract_oods_flag, extract_witness_validator_ids, MachineGuard, RedeemRequestRow, Wallet};

// Re-export denomination utilities — developers should never do atom math by hand.
pub use axiom_denomination as denomination;

/// Extract k (required witnesses) from a wallet address.
/// Returns None for special addresses (BURN, DEED, etc.) or invalid addresses.
pub fn wallet_id_extract_k(wallet_id: &str) -> Option<usize> {
    axiom_core_logic::wallet_id::extract_security_level(wallet_id)
        .ok()
        .map(|(k, _proof_type)| k as usize)
}

/// YP §17.3.1.4 v2.19.0 (KI#150) — the k a REDEEM round is judged and sized
/// by: the cheque's RECEIVER tier. CHARGE exception (§10.3 / §11.4): a k=0 Ark
/// receiver is loaded ONLINE at the SENDER's tier, floor 3 — deriving 0 sliced
/// an empty bundle and broke every charge redeem. An unreadable receiver id
/// fails CLOSED to the floor. ONE builder (Pattern 1): native `redeem()`, the
/// wasm `redeemFund` and every `RedeemConfig.k` come through here.
pub fn effective_redeem_k(receiver_k: Option<usize>, sender_k: Option<usize>) -> usize {
    match receiver_k {
        Some(0) => sender_k.unwrap_or(3).max(3),
        Some(k) => k,
        None => 3,
    }
}

/// YP §17.3.1.4 v2.19.0 (KI#150) — the k a SEND round is judged and sized by:
/// the RECEIVER address's tier. CHARGE exception (§10.3): a k=0 Ark receiver is
/// witnessed at the SENDER's tier (floor 3) — deriving 0 asked for zero
/// witnesses and hung the round. `None` = a receiver that carries no tier
/// (BURN, DEED); the caller chooses that fallback. ONE builder (Pattern 1).
pub fn send_round_k(receiver_wallet_id: &str, sender_wallet_id: &str) -> Option<usize> {
    match wallet_id_extract_k(receiver_wallet_id) {
        Some(0) => Some(wallet_id_extract_k(sender_wallet_id).unwrap_or(3).max(3)),
        Some(k) => Some(k),
        None => None,
    }
}

/// YP §17.3.1.4 v2.19.0 (KI#150) — the k a wallet's OWN witness round (heal,
/// HAL, burn, claim) is judged by: its own address's tier, floored at 3. An
/// own address that decodes no tier fails CLOSED to the floor, never below.
pub fn own_round_k(wallet_id: &str) -> usize {
    wallet_id_extract_k(wallet_id).unwrap_or(3).max(3)
}

/// YP §16.14.12 v2.19.0 (KI#149) — the STATE-CLASS k an address claims and
/// registers under at Nabla: 3 for every online tier, 0 for the Ark. `None`
/// when the address decodes no tier — a class is derived, never guessed.
pub fn wallet_id_state_class_k(wallet_id: &str) -> Option<u8> {
    let (k, pt) = axiom_core_logic::wallet_id::extract_security_level(wallet_id).ok()?;
    Some(axiom_core_logic::wallet_id::state_class(k, pt).0)
}

/// Decode a wallet address into its full tier identity:
/// `(k, proof_type, display_name)` matching `WALLET_ID_PARAMS`.
///
/// Returns `None` for malformed addresses or addresses that don't
/// match any of the 7 standard tier checksums (e.g. BURN_ADDRESS,
/// DEED_ADDRESS, or a typo).
///
/// Used by the macOS app's Send view to render the recipient tier
/// badge live as the user types. Sender cannot override the tier —
/// the address itself enforces it (YP §6.3).
pub fn wallet_id_decode_tier(wallet_id: &str) -> Option<(u8, u8, &'static str)> {
    let (k, pt) = axiom_core_logic::wallet_id::extract_security_level(wallet_id).ok()?;
    axiom_core_logic::wallet_id::WALLET_ID_PARAMS
        .iter()
        .find(|(kb, pb, _)| *kb == k && *pb == pt)
        .map(|(k_byte, pt_byte, name)| (*k_byte, *pt_byte, *name))
}

#[cfg(test)]
mod tier_floor_tests {
    use super::*;

    // YP §17.3.1.4 v2.19.0 (KI#150) — the ONE redeem-k builder. Charge branch
    // (§10.3 / §11.4): a k=0 receiver + k≥3 sender redeems at the SENDER's k —
    // NEVER 0, which sliced an empty bundle and broke every charge redeem.
    #[test]
    fn effective_redeem_k_charge_split() {
        assert_eq!(effective_redeem_k(Some(0), Some(3)), 3, "charge redeems at sender k");
        assert_eq!(effective_redeem_k(Some(0), Some(5)), 5, "k=5 charge keeps sender tier");
        assert_eq!(effective_redeem_k(Some(0), Some(0)), 3,
            "k=0→k=0 through the ONLINE path floors at 3 (offline trades use the ark driver)");
        assert_eq!(effective_redeem_k(Some(0), None), 3, "unknown sender fails closed to 3");
        assert_eq!(effective_redeem_k(Some(3), Some(0)), 3, "normal receiver unaffected");
        assert_eq!(effective_redeem_k(Some(5), None), 5, "receiver tier governs when ≥3");
        assert_eq!(effective_redeem_k(None, None), 3, "no tiers → Standard default");
    }

    #[test]
    fn send_round_k_special_receiver_has_no_tier() {
        // BURN / DEED carry no tier: the builder says so; the caller decides.
        assert_eq!(send_round_k("BURN", "not-an-address"), None);
        // An unreadable sender behind a k=0 receiver fails closed to the floor.
        assert_eq!(own_round_k("not-an-address"), 3);
        assert_eq!(wallet_id_state_class_k("not-an-address"), None);
    }
}
