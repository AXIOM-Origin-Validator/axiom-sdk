//! Protocol constants used by the SDK.
//!
//! These match the values in the Yellow Paper. If a constant changes in the
//! protocol, it changes here. The SDK never hardcodes protocol values elsewhere.

/// 1 AXC = 10^10 atoms. Re-exported from axiom-denomination (single source of truth).
pub const ATOMS_PER_AXC: u64 = axiom_denomination::ATOMS_PER_AXC;

/// Minimum transaction amount (dust threshold) in atoms.
/// Core's protocol policy — single source: axiom_core_logic::validation::MINIMUM_TX_ATOMS
/// (protocol_core.toml). NOT a denomination unit.
pub const DUST_THRESHOLD: u64 = axiom_core_logic::validation::MINIMUM_TX_ATOMS;

/// DEED write fee in atoms.
pub const DEED_WRITE_FEE: u64 = 1_000;

/// DEED read fee in atoms.
pub const DEED_READ_FEE: u64 = 100;

/// Default validator count for standard tier.
pub const K_DEFAULT: u8 = 3;

/// Minimum k (Standard, A+ tiers).
pub const K_MIN: u8 = 3;

/// Maximum k (AAA, AAA+ tiers).
pub const K_MAX: u8 = 5;

/// FACT chain compression trigger depth.
pub const FACT_COMPRESS_TRIGGER: usize = 5;

/// FACT chain maximum depth (hard reject).
pub const FACT_MAX_DEPTH: usize = 8;

/// SDK version string.
pub const SDK_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Contract version — the YP revision this SDK targets.
pub const CONTRACT_VERSION: &str = "YP 2.12.00";

/// S-ABR overlap requirement: floor(prev_k / 2) + 1.
/// Based on PREVIOUS TX's k, not current TX's k.
pub fn sabr_overlap(prev_k: usize) -> usize {
    if prev_k >= 3 {
        (prev_k / 2) + 1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sabr_overlap() {
        assert_eq!(sabr_overlap(0), 0);
        assert_eq!(sabr_overlap(1), 0);
        assert_eq!(sabr_overlap(2), 0);
        assert_eq!(sabr_overlap(3), 2); // k=3 -> need 2 overlap
        assert_eq!(sabr_overlap(4), 3); // k=4 -> need 3 overlap
        assert_eq!(sabr_overlap(5), 3); // k=5 -> need 3 overlap
    }

    #[test]
    fn test_denomination() {
        assert_eq!(ATOMS_PER_AXC, 10_000_000_000);
        assert!(DUST_THRESHOLD < ATOMS_PER_AXC);
    }
}
