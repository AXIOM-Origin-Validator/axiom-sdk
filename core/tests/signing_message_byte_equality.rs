//! The client signing message — pinned to KNOWN-ANSWER vectors, for EVERY `TxKind`.
//!
//! **History.** Signature-bound bytes were assembled in independent
//! implementations — Core built the message it verifies, the SDK built the
//! message it signs (`build_burn_signing_message` + `build_signing_message_full`
//! + `append_hal_signing_bind`, plus an inline copy in `sdk/client/src/heal.rs`).
//! Nothing in the type system coupled them; this file compared them byte for byte.
//! A one-byte disagreement rejects every transaction of that kind on the client
//! signature, surfacing as `InvalidClientSignature` — which reads like a key
//! problem, not a layout problem. CLAUDE.md **Pattern 1**, recurrence count FIVE.
//!
//! **KI#55 (2026-10-02): one builder.** Every SDK signer now calls Core's own
//! `validation::compute_signing_message_public` (`axiom_sdk_core::send::signing_message`,
//! or the typed tx directly). Comparing the SDK with Core would now compare Core
//! with itself — a check that cannot fail — so the pin is a KAT computed in
//! Python from the YP §26.17 layout (independent of both). Before the old SDK
//! builders were deleted, they were measured equal to the SAME KATs (the step-0
//! anchor), so the change is byte-identical, measured not inferred.
//!
//! **RULE 6 — it must be able to fail, and adding a kind must break it.**
//! `kind_index` is an exhaustive `match` with no wildcard arm: a new `TxKind`
//! variant breaks THIS COMPILE, and the `ALL_KINDS.len()` / KAT-length assertions
//! then fail until the variant gets KAT rows decided deliberately.
//! Mutation (run 2026-10-02): sender/receiver swapped in
//! `axiom_sdk_core::send::signing_message` ⇒ `ki55_sdk_signing_message_matches_python_kat`
//! red. (Core's builder was NOT mutated: `core/logic/src` is another worker's file
//! tonight; its KAT test is the same assertion over `compute_signing_message_public`.)

use axiom_core_logic::types::{Transaction, TxKind};
use axiom_core_logic::validation::compute_signing_message_public;
use axiom_sdk_core::send::signing_message;

/// Every `TxKind` the protocol can carry. Kept honest by `kind_index` below.
const ALL_KINDS: &[TxKind] = &[
    TxKind::Normal,
    TxKind::Heal,
    TxKind::GenesisClaim,
    TxKind::ValidatorWithdrawalMint,
    TxKind::HalReanchor,
    TxKind::Recall,
    TxKind::ValidatorFoundationStakeClaim,
    TxKind::ValidatorCommunityStakeClaim,
    TxKind::VbcRequest,
    TxKind::EmissionClaim,
];

/// Position of each kind in `ALL_KINDS`. **Exhaustive by construction — do not
/// add a wildcard arm.** A new `TxKind` fails to compile here; give it the next
/// index and append it to `ALL_KINDS`, which the length assertion enforces.
fn kind_index(kind: &TxKind) -> usize {
    match kind {
        TxKind::Normal => 0,
        TxKind::Heal => 1,
        TxKind::GenesisClaim => 2,
        TxKind::ValidatorWithdrawalMint => 3,
        TxKind::HalReanchor => 4,
        TxKind::Recall => 5,
        TxKind::ValidatorFoundationStakeClaim => 6,
        TxKind::ValidatorCommunityStakeClaim => 7,
        TxKind::VbcRequest => 8,
        TxKind::EmissionClaim => 9,
    }
}

/// Deliberately asymmetric field values: distinct sender/receiver, and no two
/// integer fields sharing a value, so a transposed or omitted field cannot
/// coincidentally produce the same bytes.
struct Fixture {
    consumed_state_id: [u8; 32],
    wallet_seq: u64,
    sender: &'static str,
    receiver: &'static str,
    amount: u64,
    reference: &'static str,
    nonce: u64,
    epoch: u64,
}

const FIXTURE: Fixture = Fixture {
    consumed_state_id: [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10,
    ],
    wallet_seq: 7,
    sender: "alice@example.com/a3f7b232",
    receiver: "bob@example.net/9c1e4d55",
    amount: 1_234_567_890,
    reference: "byte-equality fixture",
    nonce: 987_654_321,
    epoch: 42,
};

fn tx_for(kind: TxKind, burn_target: Option<[u8; 32]>) -> Transaction {
    Transaction {
        consumed_state_id: FIXTURE.consumed_state_id,
        sender_wallet_id: FIXTURE.sender.to_string(),
        wallet_seq: FIXTURE.wallet_seq,
        receiver_wallet_id: FIXTURE.receiver.to_string(),
        amount: FIXTURE.amount,
        reference: FIXTURE.reference.to_string(),
        nonce: FIXTURE.nonce,
        epoch: FIXTURE.epoch,
        burn_target_tx_id: burn_target,
        kind,
        ..Default::default()
    }
}

fn diff_report(core: &[u8], sdk: &[u8], label: &str) -> String {
    let first_diff = core
        .iter()
        .zip(sdk.iter())
        .position(|(a, b)| a != b)
        .map(|i| format!("first differing byte at offset {i}: core={:#04x} sdk={:#04x}", core[i], sdk[i]))
        .unwrap_or_else(|| "no differing byte in the common prefix — lengths differ".to_string());
    format!(
        "{label}: signing message MISMATCH — every transaction of this kind would be \
         rejected on the client signature.\n  core len={} sdk len={}\n  {first_diff}\n  \
         core={}\n  sdk ={}",
        core.len(),
        sdk.len(),
        hex::encode(core),
        hex::encode(sdk),
    )
}

#[test]
fn all_kinds_are_enumerated() {
    // Adding a `TxKind` breaks `kind_index`'s compile; this catches the case
    // where the arm was added but `ALL_KINDS` was not.
    assert_eq!(
        ALL_KINDS.len(),
        10,
        "ALL_KINDS is out of sync with TxKind — add the new variant and decide its \
         signing-message bind bytes in Core (validation.rs) + its KAT rows here (the SDK calls Core)"
    );
    for (i, kind) in ALL_KINDS.iter().enumerate() {
        assert_eq!(kind_index(kind), i, "ALL_KINDS[{i}] is out of order");
    }
}

/// The SDK field builder (what every SDK signer calls) maps each field to the
/// right slot — pinned to the Python KAT, never to Core's output.
#[test]
fn ki55_sdk_signing_message_matches_python_kat() {
    for (name, label, want) in KAT {
        let msg = signing_message(
            &FIXTURE.consumed_state_id, FIXTURE.wallet_seq, FIXTURE.sender, FIXTURE.receiver,
            FIXTURE.amount, FIXTURE.reference, FIXTURE.nonce, FIXTURE.epoch,
            kat_burn(label), kind_named(name),
        );
        let core = compute_signing_message_public(&tx_for(kind_named(name), kat_burn(label)));
        assert_eq!(blake3::hash(&msg).to_hex().as_str(), *want, "{}",
            diff_report(&core, &msg, &format!("SDK {name}/{label}")));
    }
}

#[test]
fn each_kind_produces_a_distinct_message() {
    // The bind tags exist so a signed claim cannot be re-labelled as another
    // kind with the signature still verifying. If two kinds share a message,
    // that property is gone — a tier-3 claim (500 AXC) could be re-labelled
    // tier-2 (500,000 AXC). `Normal` is the unbound baseline by design, so the
    // check is that every OTHER kind differs from it and from each other.
    let mut seen: Vec<(&TxKind, Vec<u8>)> = Vec::new();
    for kind in ALL_KINDS {
        let msg = compute_signing_message_public(&tx_for(kind.clone(), None));
        for (other, other_msg) in &seen {
            assert_ne!(
                &msg, other_msg,
                "{kind:?} and {other:?} sign IDENTICAL bytes — one kind can be \
                 re-labelled as the other without invalidating the signature"
            );
        }
        seen.push((kind, msg));
    }
}

/// KI#55 (2026-10-02) — KNOWN-ANSWER vectors for the client signing message of
/// EVERY kind, computed in Python from the YP §26.17 layout
/// (`consumed ‖ seq_le ‖ sender ‖ receiver ‖ amount_le ‖ reference ‖ nonce_le ‖
/// epoch_le ‖ burn_target(32, zeros if none) ‖ "AXIOM/2.11" [‖ <KIND>_BIND ‖ 0x01]`,
/// scratchpad `kat_bind.py`), NOT from either Rust builder: `blake3(message)` for
/// the `FIXTURE`, with no burn target and with `burn_target = 0xAB × 32`.
/// Independent of the code it guards — a builder that changes one byte fails here
/// even when every builder agrees with every other (the reason a pure
/// SDK-vs-Core equality test stops being a check once the SDK CALLS Core).
const KAT: &[(&str, &str, &str)] = &[
    ("Normal", "NONE", "f0f52213cd07e9c141ca961fc6f3853749984b7318bc64a7985a6140771ae356"),
    ("Heal", "NONE", "f05f3593db8847c4df5b5d6216bef5a0602b6d64b36dcf6181701aaef9d2ac74"),
    ("GenesisClaim", "NONE", "07244c6200bc7aeb233e5209d8d674dcfc92a267bd34aee615fdeda4677b73ed"),
    ("ValidatorWithdrawalMint", "NONE", "fea311166a14d505b7973c05af419162a1d71c5bb1e170dab0c659e0845552d8"),
    ("HalReanchor", "NONE", "380fe0addb865d0c31cf091a7c6554734a99277034c54fb9744c957eabe6067b"),
    ("Recall", "NONE", "091aab48f4815079b71bf67a2890a4ade29ce4b166101baa040abdbc1cfb5305"),
    ("ValidatorFoundationStakeClaim", "NONE", "36f4a0ced722aa8e9c42ae0fb87545b05bb8a08071b45a6b643ab7a879b2c8ac"),
    ("ValidatorCommunityStakeClaim", "NONE", "bcf89ca64640c6e5d9186c06abe75a9feb07bb780e67ed8b37f749c4bd46cf55"),
    ("VbcRequest", "NONE", "64bfa13f1ddab44ad82306b856b345cb83e124cc54e40a500af167f94b6465af"),
    ("EmissionClaim", "NONE", "3293ecf35d29ffc2a4cf7e23ec60cadf4c76236a2484aa7bf0c92837ec2e135d"),
    ("Normal", "BURN_AB", "0f1b47569f38a379ef81931f207bce5099d5decc80fe06c8873d158e32c5e4ee"),
    ("Heal", "BURN_AB", "f9f85b50f0c04b989d428a54289e672ad87e04f5d82a820631f9ccf033b258df"),
    ("GenesisClaim", "BURN_AB", "25b9ec47974ef300b78cf7fdcde2a18044d4695478ca2446cb12fd6c477d6669"),
    ("ValidatorWithdrawalMint", "BURN_AB", "19718c6e6fd6fdcc03e38e9ffd51a0cd9fe30b5caf077058ce35173caa69cd61"),
    ("HalReanchor", "BURN_AB", "6fe45c0ff070dedb40ef00a3b5fd4708550fd09b6ad17d3244ab0f79ffa5231a"),
    ("Recall", "BURN_AB", "ed2d0dfa30e73f457bbf670310d97dc36e33453852b15f9a6f53ea35ef6cee55"),
    ("ValidatorFoundationStakeClaim", "BURN_AB", "9e03858cc83aa1a1b2eeb0dfb095479c777202f5f827102f2d8aabb5757434dc"),
    ("ValidatorCommunityStakeClaim", "BURN_AB", "73d36f58712b60c701ed29f9b4a7ace58f75ccbb2f1ae4f42dde2b810474f203"),
    ("VbcRequest", "BURN_AB", "7ff712535001aec7a36f25c06d1ac3277955804c798c3a2a84817f39e961035b"),
    ("EmissionClaim", "BURN_AB", "ee5b9097452d8306b4b65360f71b861ff5a0203e36989cd054d270406d475263"),
];

fn kind_named(name: &str) -> TxKind {
    ALL_KINDS.iter().find(|k| format!("{k:?}") == name).cloned()
        .unwrap_or_else(|| panic!("KAT names an unknown kind {name}"))
}

fn kat_burn(label: &str) -> Option<[u8; 32]> {
    match label { "NONE" => None, "BURN_AB" => Some([0xAB; 32]), _ => panic!("bad label {label}") }
}

/// Step-0 anchor + permanent pin: Core's builder equals the Python layout for
/// every kind and both burn shapes.
#[test]
fn ki55_core_signing_message_matches_python_kat() {
    assert_eq!(KAT.len(), 2 * ALL_KINDS.len(), "one KAT row per kind per burn shape");
    for (name, label, want) in KAT {
        let msg = compute_signing_message_public(&tx_for(kind_named(name), kat_burn(label)));
        assert_eq!(blake3::hash(&msg).to_hex().as_str(), *want, "Core {name}/{label} drifted from the YP layout");
    }
}
