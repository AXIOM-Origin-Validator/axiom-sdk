//! Network-identity primitives surfaced to clients.
//!
//! Wallets verify they are connecting to the genuine AXIOM network by
//! matching the local fingerprint against an out-of-band published value
//! (Yellow Paper header, signed press release, etc.). The fingerprint
//! combines `WALLET_IDENTITY_KEY` (the wallet-checksum anchor) and
//! `ROOT_AUTHORITY_PKS` (the validator-trust anchor) under a versioned
//! domain tag — both anchors must match for a wallet to interoperate
//! safely with the network.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use axiom_core_logic::genesis::ROOT_AUTHORITY_PKS;
use axiom_core_logic::genesis_integrity::{
    build_genesis_fact, GENESIS_DATE, GENESIS_NEWS_ANCHOR, GENESIS_POOL_TOTAL, SubPoolId,
};
use axiom_core_logic::wallet_id::WALLET_IDENTITY_KEY;

/// Length of the network fingerprint in bytes (truncated BLAKE3).
pub const NETWORK_FINGERPRINT_BYTES: usize = 20;

/// Compute the 20-byte network fingerprint.
///
/// Definition: BLAKE3("AXIOM_NETWORK_FINGERPRINT_v1" ||
///                    WALLET_IDENTITY_KEY ||
///                    ROOT_AUTHORITY_PKS[0] ||
///                    ROOT_AUTHORITY_PKS[1] ||
///                    ROOT_AUTHORITY_PKS[2])[..20]
///
/// Truncated to 20 bytes (160 bits) — sufficient collision resistance for
/// a UI verification step where a human compares hex against an out-of-
/// band reference. 32 bytes would be too long to read aloud or copy
/// reliably.
pub fn network_fingerprint() -> [u8; NETWORK_FINGERPRINT_BYTES] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"AXIOM_NETWORK_FINGERPRINT_v1");
    hasher.update(&WALLET_IDENTITY_KEY);
    for pk in &ROOT_AUTHORITY_PKS {
        hasher.update(pk);
    }
    let h = hasher.finalize();
    let bytes = h.as_bytes();
    let mut out = [0u8; NETWORK_FINGERPRINT_BYTES];
    out.copy_from_slice(&bytes[..NETWORK_FINGERPRINT_BYTES]);
    out
}

/// Format the network fingerprint as 10 groups of 4 uppercase hex chars
/// separated by spaces, e.g. "029E 9BE8 569B 748A 1E75 8B38 86EF 3679
/// E216 16D8". This is the canonical display format for the onboarding
/// trust-verification screen and any "About / Verify network" surface.
pub fn network_fingerprint_display() -> String {
    let bytes = network_fingerprint();
    let mut groups: Vec<String> = Vec::with_capacity(10);
    for i in (0..NETWORK_FINGERPRINT_BYTES).step_by(2) {
        groups.push(format!("{:02X}{:02X}", bytes[i], bytes[i + 1]));
    }
    groups.join(" ")
}

/// 64-character uppercase hex of the underlying `WALLET_IDENTITY_KEY`
/// (the wallet-checksum anchor). One of the two inputs to the network
/// fingerprint — surfaced to the About / verify-network surface so an
/// auditor can compare the raw anchor against the published value, not
/// just the hashed fingerprint.
pub fn wallet_identity_anchor_hex() -> String {
    bytes_to_hex_groups(&WALLET_IDENTITY_KEY)
}

/// One uppercase-hex string per Root Authority public key. Each is
/// 64 chars (32 bytes), formatted in 4-char groups separated by
/// spaces for readability. The validator-trust anchor of the network
/// — chain verification stops when it hits one of these (YP §G1).
pub fn root_authority_anchors_hex() -> Vec<String> {
    ROOT_AUTHORITY_PKS
        .iter()
        .map(|pk| bytes_to_hex_groups(pk))
        .collect()
}

// =================================================================
// Genesis anchor — YPX-011
//
// FACT #0 — the unforgeable root of all AXC supply. Anchored to
// 7 real-world news headlines from 7 countries on 2026-03-19 and
// signed by Core with the wallet identity private key.
//
// Surfacing this to the wallet's About surface lets any operator
// independently verify: the headlines must be findable in the
// public news archives of those 7 organisations on the named date.
// If they aren't, the binary they're running was built against a
// fabricated FACT #0 and the entire supply provenance is voided.
// =================================================================

/// Public-readable form of `HeadlineAnchor` — exported for FFI use.
/// All fields are owned `String` (no &str borrows) so the value is
/// trivially shippable through uniffi's Record macro.
#[derive(Clone, Debug)]
pub struct GenesisHeadline {
    pub country: String,
    pub organisation: String,
    pub timestamp: String,
    pub headline: String,
}

/// Public-readable form of `SubPoolDeclaration`.
#[derive(Clone, Debug)]
pub struct GenesisSubPool {
    pub pool_id: String,
    pub initial_balance: u64,
}

/// Aggregated genesis-anchor view for clients (About surface).
#[derive(Clone, Debug)]
pub struct GenesisAnchor {
    /// ISO-8601 calendar date of the launch ("2026-03-19").
    pub date: String,
    /// Unix timestamp of the launch midnight UTC.
    pub unix_timestamp: u64,
    /// Total AXC supply (atoms unit; `100_000_000` for AXC count).
    pub pool_total_axc: u64,
    /// Sub-pool allocations (sums to `pool_total_axc`).
    pub sub_pools: Vec<GenesisSubPool>,
    /// 7 headline anchors (one per country).
    pub headlines: Vec<GenesisHeadline>,
}

pub fn genesis_anchor() -> GenesisAnchor {
    // tick=0 placeholder — we only need the headlines + sub-pools,
    // which are independent of the genesis tick.
    let fact = build_genesis_fact(0);

    let sub_pools = fact.sub_pools.into_iter().map(|p| GenesisSubPool {
        pool_id: subpool_label(&p.pool_id).to_string(),
        initial_balance: p.initial_balance,
    }).collect();

    let headlines = fact.headlines.into_iter().map(|h| GenesisHeadline {
        country: h.country,
        organisation: h.organisation,
        timestamp: h.timestamp,
        headline: h.headline,
    }).collect();

    GenesisAnchor {
        date: GENESIS_DATE.to_string(),
        unix_timestamp: GENESIS_NEWS_ANCHOR,
        pool_total_axc: GENESIS_POOL_TOTAL,
        sub_pools,
        headlines,
    }
}

fn subpool_label(id: &SubPoolId) -> &'static str {
    match id {
        SubPoolId::Genesis      => "Genesis Validators (locked 3 years)",
        SubPoolId::Bootstrap    => "Validator Bootstrap Reserve (Community tier)",
        // Carved from the Market Allocation category, not added to it — the
        // two together restore the White Paper's 88,000,000
        // (AXIOM_DESIGN_ValidatorJoin.md §2).
        SubPoolId::FoundationBootstrap => "Foundation Bootstrap Reserve (Foundation seats)",
        SubPoolId::ValidatorEmission => "Contribution Emission pool (validators + Nabla nodes)",
        SubPoolId::Market       => "Market Allocation (open share, F2H distribution)",
        SubPoolId::Airdrop      => "Wallet-Based Distribution",
        SubPoolId::Developer    => "Developer Distribution",
        SubPoolId::Architecture => "Architecture Contributor Bonus",
        SubPoolId::SRP          => "System Reserve Pool",
        SubPoolId::DevTreasury  => "Dev-AXC Treasury (1M, outside 100M cap)",
    }
}

fn bytes_to_hex_groups(bytes: &[u8]) -> String {
    let mut groups: Vec<String> = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = bytes[i];
        let lo = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
        groups.push(format!("{:02X}{:02X}", hi, lo));
    }
    groups.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_deterministic() {
        let a = network_fingerprint();
        let b = network_fingerprint();
        assert_eq!(a, b);
    }

    #[test]
    fn fingerprint_display_format() {
        let s = network_fingerprint_display();
        // 10 groups of 4 hex chars + 9 spaces = 49 chars
        assert_eq!(s.len(), 49);
        assert_eq!(s.matches(' ').count(), 9);
        // Every char is uppercase hex or space
        for c in s.chars() {
            assert!(c == ' ' || c.is_ascii_hexdigit());
            if c.is_ascii_alphabetic() {
                assert!(c.is_ascii_uppercase());
            }
        }
    }

    #[test]
    fn fingerprint_not_all_zeros() {
        assert_ne!(network_fingerprint(), [0u8; NETWORK_FINGERPRINT_BYTES]);
    }
}
