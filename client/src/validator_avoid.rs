//! Validator REACHABILITY penalty — per wallet, transient, decaying.
//!
//! The validator twin of `nabla_picker.rs`'s §6.3.7 avoid: the same four
//! constants, the same lazy decay, the same rule that a penalty ORDERS the
//! candidate set and never removes from it.
//!
//! ⚠ THIS IS NOT THE REACTIVE BLACKLIST, AND MUST NEVER FEED IT. YP-SDK §5.1:
//! "REACHABILITY IS A LOCAL STATE. IT IS NOT A POISONED STATE … these are
//! different KINDS of fact and must never share a list." The reactive
//! blacklist (`Wallet::reactive_blacklist`) is durable ledger-divergence
//! evidence that CLARA TX_HEAL consumes; an unreachable validator on it would
//! fire a heal against a healthy ledger. This list says only "did not answer,
//! recently". `AXIOM_DESIGN_CarrierBoundary.md` §4.6.
//!
//! Who writes it: the SDK, on a hop timeout (it is the only party that sees
//! one — §4.5), and the APPLICATION, on a transport failure it observed
//! (bounce, refused connection) via the FFI `sdk_mark_validator_failed`.
//! Who reads it: `send.rs` hands `deprioritized()` to
//! `select_validators` as its ORDERING input. A previous witness on this list
//! is still seated — see `select_validators`; the S-ABR overlap quota is
//! filled from previous witnesses regardless of order, which is exactly why
//! this is an ordering and not a filter.
//!
//! Persistence: `<wallet_dir>/validators.avoid`, one line per validator,
//! `<vid_hex> <penalty> <last_fail_secs>`, atomic tmp+rename. The fast
//! penalty IS persisted here (Nabla's picker keeps its penalty in-memory
//! after a persisted penalty shrank the register quorum across forks —
//! `nabla_picker.rs::save_avoid_state`). A wallet dir is single-flight
//! (flock, YP §32), so no two processes decay the same file, and the value
//! is decayed from `last_fail` on every read, so a stale line is worth
//! almost nothing by the next launch.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// Penalty added per failure (Nabla `LATENCY_PENALTY_ON_PRUNE`).
pub const PENALTY_ON_FAIL: f32 = 1.0;
/// Per-tick multiplicative decay (Nabla `LATENCY_PENALTY_DECAY`).
pub const PENALTY_DECAY_PER_TICK: f32 = 0.994;
/// Seconds per tick the decay is denominated in (`TICK_INTERVAL_SECS`).
pub const PENALTY_TICK_SECS: u64 = 5;
/// Above this decayed value the validator is DEPRIORITISED (ordered last).
/// One failure decays below it in ~32 min; three consecutive in ~50 min.
pub const PENALTY_BLOCK: f32 = 0.1;
/// Cap — a chronic offender is still re-evaluated within bounded time.
pub const PENALTY_MAX: f32 = 4.0;

const FILE_NAME: &str = "validators.avoid";

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn decayed(value: f32, last: u64, now: u64) -> f32 {
    if value <= 0.0 {
        return 0.0;
    }
    let ticks = now.saturating_sub(last) / PENALTY_TICK_SECS;
    value * PENALTY_DECAY_PER_TICK.powi(ticks.min(i32::MAX as u64) as i32)
}

/// The per-wallet table. `(penalty_at_last_fail, last_fail_secs)` per id;
/// the live value is `decayed(...)` at read time.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ValidatorAvoid {
    entries: BTreeMap<[u8; 32], (f32, u64)>,
}

impl ValidatorAvoid {
    pub fn mark_failed(&mut self, vid: &[u8; 32], now: u64) {
        let e = self.entries.entry(*vid).or_insert((0.0, now));
        let d = decayed(e.0, e.1, now);
        *e = ((d + PENALTY_ON_FAIL).min(PENALTY_MAX), now);
    }

    /// A successful round clears the penalty outright — the validator
    /// answered, so "did not answer recently" is no longer true.
    pub fn mark_ok(&mut self, vid: &[u8; 32]) {
        self.entries.remove(vid);
    }

    pub fn penalty_of(&self, vid: &[u8; 32], now: u64) -> f32 {
        self.entries.get(vid).map(|&(p, t)| decayed(p, t, now)).unwrap_or(0.0)
    }

    /// Validators whose decayed penalty exceeds `PENALTY_BLOCK` — the
    /// ORDERING input to `select_validators`. Never a filter.
    pub fn deprioritized(&self, now: u64) -> Vec<[u8; 32]> {
        self.entries
            .iter()
            .filter(|(_, &(p, t))| decayed(p, t, now) > PENALTY_BLOCK)
            .map(|(vid, _)| *vid)
            .collect()
    }

    /// `(vid, decayed penalty, last_fail)` for every entry — the UI view.
    pub fn snapshot(&self, now: u64) -> Vec<([u8; 32], f32, u64)> {
        self.entries.iter().map(|(v, &(p, t))| (*v, decayed(p, t, now), t)).collect()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn to_text(&self) -> String {
        let mut s = String::with_capacity(self.entries.len() * 96);
        for (vid, (p, t)) in &self.entries {
            s.push_str(&hex::encode(vid));
            s.push(' ');
            s.push_str(&format!("{p:.6}"));
            s.push(' ');
            s.push_str(&t.to_string());
            s.push('\n');
        }
        s
    }

    /// Lenient: a malformed line is skipped, never fatal — losing one
    /// penalty entry costs at most one wasted retry.
    pub fn from_text(text: &str) -> Self {
        let mut out = Self::default();
        for line in text.lines() {
            let mut it = line.split_whitespace();
            let (Some(h), Some(p), Some(t)) = (it.next(), it.next(), it.next()) else { continue };
            let Ok(bytes) = hex::decode(h) else { continue };
            let Ok(vid): Result<[u8; 32], _> = bytes.try_into() else { continue };
            let (Ok(p), Ok(t)) = (p.parse::<f32>(), t.parse::<u64>()) else { continue };
            if p.is_finite() && p > 0.0 {
                out.entries.insert(vid, (p.min(PENALTY_MAX), t));
            }
        }
        out
    }

    fn path(wallet_dir: &str) -> String {
        format!("{wallet_dir}/{FILE_NAME}")
    }

    pub fn load(wallet_dir: &str) -> Self {
        std::fs::read_to_string(Self::path(wallet_dir))
            .map(|t| Self::from_text(&t))
            .unwrap_or_default()
    }

    /// Best effort, atomic (pid-suffixed tmp + rename). A failed write means
    /// the next process re-learns the bad validator the first time it tries
    /// it — the same contract as the Nabla avoid sidecar.
    pub fn save(&self, wallet_dir: &str) {
        let path = Self::path(wallet_dir);
        if self.entries.is_empty() {
            let _ = std::fs::remove_file(&path);
            return;
        }
        let tmp = format!("{path}.{}.tmp", std::process::id());
        if std::fs::write(&tmp, self.to_text()).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        } else {
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

/// Load → mark failed → save. Called by the SDK on a hop timeout and by the
/// app (through the FFI) on a transport failure it observed.
pub fn record_failure(wallet_dir: &str, vid: &[u8; 32], now: u64) {
    let mut a = ValidatorAvoid::load(wallet_dir);
    a.mark_failed(vid, now);
    a.save(wallet_dir);
}

pub fn record_success(wallet_dir: &str, vid: &[u8; 32]) {
    let mut a = ValidatorAvoid::load(wallet_dir);
    if a.entries.contains_key(vid) {
        a.mark_ok(vid);
        a.save(wallet_dir);
    }
}

pub fn deprioritized(wallet_dir: &str, now: u64) -> Vec<[u8; 32]> {
    ValidatorAvoid::load(wallet_dir).deprioritized(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(b: u8) -> [u8; 32] { [b; 32] }

    #[test]
    fn one_failure_deprioritises_then_decays_below_block_in_about_32_minutes() {
        let mut a = ValidatorAvoid::default();
        a.mark_failed(&v(1), 1_000);
        assert!(a.deprioritized(1_000).contains(&v(1)));
        // 1.0 * 0.994^n < 0.1  =>  n > ln(0.1)/ln(0.994) ≈ 383 ticks ≈ 1915 s
        assert!(a.deprioritized(1_000 + 1_800).contains(&v(1)), "still avoided at 30 min");
        assert!(!a.deprioritized(1_000 + 2_000).contains(&v(1)), "recovered by ~33 min");
    }

    #[test]
    fn three_consecutive_failures_hold_longer_and_are_capped() {
        let mut a = ValidatorAvoid::default();
        for t in [0u64, 60, 120] { a.mark_failed(&v(2), t); }
        assert!(a.penalty_of(&v(2), 120) > 2.0 && a.penalty_of(&v(2), 120) <= PENALTY_MAX);
        assert!(a.deprioritized(120 + 2_400).contains(&v(2)), "3 strikes: still avoided at 40 min");
        for _ in 0..20 { a.mark_failed(&v(2), 130); }
        assert!(a.penalty_of(&v(2), 130) <= PENALTY_MAX, "capped");
    }

    #[test]
    fn success_clears_and_the_list_is_never_a_filter() {
        let mut a = ValidatorAvoid::default();
        a.mark_failed(&v(3), 10);
        a.mark_ok(&v(3));
        assert!(a.deprioritized(10).is_empty());
        // The type has no "exclude" — only an ordering view. If someone adds
        // one, this file's header explains why that is the wrong list.
    }

    #[test]
    fn text_round_trips_and_skips_garbage_lines() {
        let mut a = ValidatorAvoid::default();
        a.mark_failed(&v(4), 500);
        a.mark_failed(&v(5), 600);
        let mut text = a.to_text();
        text.push_str("not-hex 1.0 5\nzz\n");
        text.push_str(&format!("{} nan 7\n", hex::encode(v(6))));
        let b = ValidatorAvoid::from_text(&text);
        assert_eq!(b.deprioritized(600).len(), 2);
        assert!((b.penalty_of(&v(4), 500) - a.penalty_of(&v(4), 500)).abs() < 1e-5);
    }

    #[test]
    fn persists_beside_the_wallet_and_removes_the_file_when_empty() {
        let dir = std::env::temp_dir().join(format!("axiom_avoid_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap();
        record_failure(d, &v(7), 1_000);
        assert!(deprioritized(d, 1_000).contains(&v(7)));
        assert!(std::path::Path::new(&ValidatorAvoid::path(d)).exists());
        record_success(d, &v(7));
        assert!(deprioritized(d, 1_000).is_empty());
        assert!(!std::path::Path::new(&ValidatorAvoid::path(d)).exists(), "empty list => no file");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
