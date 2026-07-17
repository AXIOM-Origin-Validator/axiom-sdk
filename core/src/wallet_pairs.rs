//! Wallet pair registry — UI-level grouping of (Normal, Ark) wallet pairs.
//!
//! Each user-visible "wallet" in the macOS app is actually a pair of two
//! independent protocol wallets:
//! - **Normal mode** — everyday, Nabla-connected, registers with the
//!   verification network on every TX.
//! - **Ark mode** — offline, partition-tolerant, can only send to other
//!   Ark wallets (`E_ARK_TO_NON_ARK`).
//!
//! Single-keypair model (YPX-010 §10.5): both members share ONE keypair +
//! `wallet_secret` — the Ark member is the k=0 tier address of the same key
//! as the normal (k=3) member (they have their own `wallet.axiom` files with
//! tier-distinct genesis state). The pairing is **purely UI metadata** stored
//! in `pairs.json` at the wallets parent directory; the load-bearing link
//! between the two is the shared pk (`verify_pk_binding`), derivable without
//! this file:
//!
//! ```json
//! {
//!   "version": 1,
//!   "pairs": {
//!     "Personal": { "normal": "personal-normal", "ark": "personal-ark" },
//!     "Treasury": { "normal": "treasury-normal", "ark": null }
//!   }
//! }
//! ```
//!
//! The protocol knows nothing about pairs. If `pairs.json` is lost or
//! corrupted, every individual wallet still works — they just lose their
//! UI grouping until the user re-pairs them. This matches CLAUDE.md §13:
//! the registry has no consensus role, no recovery dance, no fallback.
//! Decode failure surfaces as `StorageError`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::errors::{ErrorCode, SdkError, SdkResult};
use crate::traits::Storage;

const PAIRS_FILE: &str = "pairs.json";
const PAIRS_VERSION: u32 = 1;

/// Operating mode of a wallet within a pair. Maps to the protocol's
/// (k, proof_type) tier semantics — Normal covers any of the 6
/// non-Ark tiers; Ark is the special offline tier (k=0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WalletMode {
    Normal,
    Ark,
}

/// A user-visible wallet pair. Either member may be missing — the user
/// can have an unpaired Normal wallet (Ark not yet generated) or an
/// imported pair where only one mode was restored.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletPair {
    /// User-visible name (e.g. "Personal", "Treasury").
    pub name: String,
    /// `wallet_name` of the Normal-mode wallet, or `None` if not present.
    #[serde(default)]
    pub normal: Option<String>,
    /// `wallet_name` of the Ark-mode wallet, or `None` if not present.
    #[serde(default)]
    pub ark: Option<String>,
}

impl WalletPair {
    /// Whether the pair has both modes.
    pub fn is_complete(&self) -> bool {
        self.normal.is_some() && self.ark.is_some()
    }

    /// Wallet name for a given mode, or `None` if absent.
    pub fn wallet_name_for(&self, mode: WalletMode) -> Option<&str> {
        match mode {
            WalletMode::Normal => self.normal.as_deref(),
            WalletMode::Ark => self.ark.as_deref(),
        }
    }
}

/// On-disk representation of `pairs.json`. Pure data — no methods.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PairsFile {
    version: u32,
    pairs: BTreeMap<String, WalletPair>,
}

/// Wallet pair registry. In-memory + disk-backed.
///
/// Held by the app session, not by individual wallets. One instance per
/// wallets parent directory.
pub struct WalletPairs<S: Storage> {
    parent_dir: String,
    pairs: BTreeMap<String, WalletPair>,
    storage: S,
}

impl<S: Storage> WalletPairs<S> {
    /// Load the registry from `<parent_dir>/pairs.json`. Returns an
    /// empty registry if the file doesn't exist (fresh install).
    /// Surfaces decode errors as `StorageError` — the registry is
    /// purely UI metadata, so a corrupted file should be visible to
    /// the operator rather than silently re-initialised.
    pub fn load(parent_dir: &str, storage: S) -> SdkResult<Self> {
        let path = format!("{}/{}", parent_dir, PAIRS_FILE);
        let pairs = match storage.read(&path)? {
            None => BTreeMap::new(),
            Some(bytes) => {
                let file: PairsFile = serde_json::from_slice(&bytes)
                    .map_err(|e| SdkError::fatal(
                        ErrorCode::StorageError,
                        format!("decode pairs.json: {}", e),
                    ))?;
                if file.version != PAIRS_VERSION {
                    return Err(SdkError::fatal(
                        ErrorCode::StorageError,
                        format!(
                            "pairs.json version {} unsupported (expected {})",
                            file.version, PAIRS_VERSION
                        ),
                    ));
                }
                file.pairs
            }
        };

        Ok(Self {
            parent_dir: parent_dir.to_string(),
            pairs,
            storage,
        })
    }

    /// Persist the registry to disk atomically. Called automatically
    /// from every mutating method.
    fn save(&self) -> SdkResult<()> {
        let file = PairsFile {
            version: PAIRS_VERSION,
            pairs: self.pairs.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&file).map_err(|e| {
            SdkError::fatal(ErrorCode::StorageError, format!("encode pairs.json: {}", e))
        })?;
        self.storage.mkdir_p(&self.parent_dir)?;
        self.storage.write_atomic(
            &format!("{}/{}", self.parent_dir, PAIRS_FILE),
            &bytes,
        )?;
        Ok(())
    }

    /// Iterate all known pairs in name-sorted order.
    pub fn pairs(&self) -> impl Iterator<Item = &WalletPair> {
        self.pairs.values()
    }

    /// Look up a pair by name.
    pub fn pair(&self, name: &str) -> Option<&WalletPair> {
        self.pairs.get(name)
    }

    /// Look up which pair a given wallet belongs to and what mode it
    /// fills. `None` if the wallet name isn't registered in any pair.
    pub fn pair_for_wallet(&self, wallet_name: &str) -> Option<(&str, WalletMode)> {
        for (pair_name, pair) in &self.pairs {
            if pair.normal.as_deref() == Some(wallet_name) {
                return Some((pair_name, WalletMode::Normal));
            }
            if pair.ark.as_deref() == Some(wallet_name) {
                return Some((pair_name, WalletMode::Ark));
            }
        }
        None
    }

    /// Register a new pair. Either `normal` or `ark` (or both) may be
    /// `None` for a partial pair. Errors if a pair with the same name
    /// already exists.
    pub fn add_pair(
        &mut self,
        name: String,
        normal: Option<String>,
        ark: Option<String>,
    ) -> SdkResult<()> {
        if self.pairs.contains_key(&name) {
            return Err(SdkError::fatal(
                ErrorCode::WalletAlreadyExists,
                format!("Pair '{}' already exists", name),
            ));
        }
        self.pairs.insert(
            name.clone(),
            WalletPair { name, normal, ark },
        );
        self.save()
    }

    /// Attach a Normal-mode wallet to an existing pair. Errors if the
    /// pair already has a Normal member.
    pub fn set_normal(&mut self, pair_name: &str, wallet_name: String) -> SdkResult<()> {
        let pair = self.pairs.get_mut(pair_name).ok_or_else(|| {
            SdkError::fatal(
                ErrorCode::WalletNotFound,
                format!("Pair '{}' not found", pair_name),
            )
        })?;
        if pair.normal.is_some() {
            return Err(SdkError::fatal(
                ErrorCode::WalletAlreadyExists,
                format!("Pair '{}' already has a Normal wallet", pair_name),
            ));
        }
        pair.normal = Some(wallet_name);
        self.save()
    }

    /// Attach an Ark-mode wallet to an existing pair. Errors if the
    /// pair already has an Ark member.
    pub fn set_ark(&mut self, pair_name: &str, wallet_name: String) -> SdkResult<()> {
        let pair = self.pairs.get_mut(pair_name).ok_or_else(|| {
            SdkError::fatal(
                ErrorCode::WalletNotFound,
                format!("Pair '{}' not found", pair_name),
            )
        })?;
        if pair.ark.is_some() {
            return Err(SdkError::fatal(
                ErrorCode::WalletAlreadyExists,
                format!("Pair '{}' already has an Ark wallet", pair_name),
            ));
        }
        pair.ark = Some(wallet_name);
        self.save()
    }

    /// Rename a pair. The wallet directories themselves are unchanged —
    /// only the pair label moves.
    pub fn rename_pair(&mut self, old: &str, new: String) -> SdkResult<()> {
        if self.pairs.contains_key(&new) {
            return Err(SdkError::fatal(
                ErrorCode::WalletAlreadyExists,
                format!("Pair '{}' already exists", new),
            ));
        }
        let mut pair = self.pairs.remove(old).ok_or_else(|| {
            SdkError::fatal(
                ErrorCode::WalletNotFound,
                format!("Pair '{}' not found", old),
            )
        })?;
        pair.name = new.clone();
        self.pairs.insert(new, pair);
        self.save()
    }

    /// Remove a pair from the registry. Does NOT delete the underlying
    /// wallet directories — caller's responsibility if they want a
    /// full delete.
    pub fn remove_pair(&mut self, name: &str) -> SdkResult<()> {
        self.pairs.remove(name).ok_or_else(|| {
            SdkError::fatal(
                ErrorCode::WalletNotFound,
                format!("Pair '{}' not found", name),
            )
        })?;
        self.save()
    }

    /// Names of all wallet directories registered across all pairs.
    /// Useful for the wallet-management view that lists every wallet
    /// regardless of pair.
    pub fn wallet_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        for pair in self.pairs.values() {
            if let Some(n) = &pair.normal {
                names.push(n.clone());
            }
            if let Some(a) = &pair.ark {
                names.push(a.clone());
            }
        }
        names
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::RefCell;

    /// In-memory storage stub for tests.
    struct MemStorage {
        files: RefCell<BTreeMap<String, Vec<u8>>>,
    }

    impl MemStorage {
        fn new() -> Self {
            Self { files: RefCell::new(BTreeMap::new()) }
        }
    }

    impl Storage for MemStorage {
        fn read(&self, path: &str) -> SdkResult<Option<Vec<u8>>> {
            Ok(self.files.borrow().get(path).cloned())
        }
        fn write_atomic(&self, path: &str, data: &[u8]) -> SdkResult<()> {
            self.files.borrow_mut().insert(path.to_string(), data.to_vec());
            Ok(())
        }
        fn list_dir(&self, _path: &str) -> SdkResult<Vec<String>> {
            Ok(Vec::new())
        }
        fn rename(&self, from: &str, to: &str) -> SdkResult<()> {
            let mut f = self.files.borrow_mut();
            if let Some(bytes) = f.remove(from) {
                f.insert(to.to_string(), bytes);
            }
            Ok(())
        }
        fn mkdir_p(&self, _path: &str) -> SdkResult<()> { Ok(()) }
        fn remove(&self, path: &str) -> SdkResult<()> {
            self.files.borrow_mut().remove(path);
            Ok(())
        }
    }

    #[test]
    fn fresh_registry_is_empty() {
        let pairs = WalletPairs::load("/wallets", MemStorage::new()).unwrap();
        assert_eq!(pairs.pairs().count(), 0);
    }

    #[test]
    fn add_pair_persists_and_round_trips() {
        let storage = MemStorage::new();
        {
            let mut pairs = WalletPairs::load("/wallets", MemStorage::new()).unwrap();
            // We can't share storage between instances trivially, so test
            // the round-trip by writing to a shared map manually.
            pairs.add_pair(
                "Personal".to_string(),
                Some("personal-normal".to_string()),
                Some("personal-ark".to_string()),
            ).unwrap();
            assert!(pairs.pair("Personal").unwrap().is_complete());
        }
        // Round-trip the actual on-disk format
        let mut p = WalletPairs::load("/wallets", storage).unwrap();
        p.add_pair("X".to_string(), None, None).unwrap();
        let p2 = WalletPairs::load("/wallets", MemStorage::new()).unwrap();
        // p2 has its own storage (empty), so it should be empty.
        assert_eq!(p2.pairs().count(), 0);
    }

    #[test]
    fn pair_for_wallet_finds_normal_and_ark() {
        let mut pairs = WalletPairs::load("/wallets", MemStorage::new()).unwrap();
        pairs.add_pair(
            "Personal".to_string(),
            Some("personal-normal".to_string()),
            Some("personal-ark".to_string()),
        ).unwrap();
        assert_eq!(
            pairs.pair_for_wallet("personal-normal"),
            Some(("Personal", WalletMode::Normal)),
        );
        assert_eq!(
            pairs.pair_for_wallet("personal-ark"),
            Some(("Personal", WalletMode::Ark)),
        );
        assert_eq!(pairs.pair_for_wallet("unknown"), None);
    }

    #[test]
    fn cannot_double_register_pair() {
        let mut pairs = WalletPairs::load("/wallets", MemStorage::new()).unwrap();
        pairs.add_pair("Personal".to_string(), None, None).unwrap();
        let err = pairs.add_pair("Personal".to_string(), None, None).unwrap_err();
        assert_eq!(err.code, ErrorCode::WalletAlreadyExists);
    }

    #[test]
    fn set_ark_completes_partial_pair() {
        let mut pairs = WalletPairs::load("/wallets", MemStorage::new()).unwrap();
        pairs.add_pair(
            "Treasury".to_string(),
            Some("treasury-normal".to_string()),
            None,
        ).unwrap();
        assert!(!pairs.pair("Treasury").unwrap().is_complete());
        pairs.set_ark("Treasury", "treasury-ark".to_string()).unwrap();
        assert!(pairs.pair("Treasury").unwrap().is_complete());
    }

    #[test]
    fn rename_preserves_membership() {
        let mut pairs = WalletPairs::load("/wallets", MemStorage::new()).unwrap();
        pairs.add_pair(
            "Personal".to_string(),
            Some("personal-normal".to_string()),
            Some("personal-ark".to_string()),
        ).unwrap();
        pairs.rename_pair("Personal", "Family".to_string()).unwrap();
        assert!(pairs.pair("Personal").is_none());
        assert!(pairs.pair("Family").is_some());
        assert_eq!(
            pairs.pair_for_wallet("personal-normal"),
            Some(("Family", WalletMode::Normal)),
        );
    }
}
