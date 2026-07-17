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
pub mod constants;
pub mod errors;
pub mod hints;
pub mod machine;
pub mod machines;
pub mod network;
pub mod recv;
pub mod redeem;
pub mod send;
pub mod send_proof;
pub mod traits;
pub mod types;
pub mod ump;
pub mod wallet;
pub mod wallet_pairs;

// Re-export the public API at crate root for ergonomics.
pub use app::{App, ProofCap, ValidatorHint as SeedValidatorHint};
// Wire-defined proof type bytes (`hex(blake3(sphincs_pk))`-tier
// receivers carry these; see YPX-007 §2.3). Re-exported so SDK +
// FFI callers don't need an `axiom_core_logic::wallet_id::` path
// just to compare a tier byte.
pub use axiom_core_logic::wallet_id::{PROOF_TYPE_ZKP, PROOF_TYPE_DMAP, PROOF_TYPE_ARK};
pub use errors::{ErrorCode, Recovery, SdkError, SdkResult};
pub use machine::{HttpMethod, IoRequest, IoResult, Machine, StepResult};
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
