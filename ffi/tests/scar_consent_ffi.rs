//! FFI integration test — the scar-consent surface (YPX-001 §1.5.1).
//!
//! Exercises the three new wrappers the Mac app consumes —
//! `pending_scar_send`, `discard_pending_scar_send`, `recv_scar_consents`,
//! plus `send_with_scar_passcode`'s error surfacing — against synthetic
//! on-disk fixtures. No env required: the full protocol dance (pause →
//! notify → passcode → same-txid completion) is E2E-verified Linux-side
//! by tests/scar_consent_e2e.py; what THIS test pins is the FFI plumbing
//! the Swift app sits on (row mapping, consume-once maildir semantics,
//! error-code dispatch).

use axiom_sdk_ffi::AxiomWallet;

/// Unique scratch dir per run (no tempfile dep needed).
fn scratch_dir(tag: &str) -> String {
    let dir = std::env::temp_dir()
        .join(format!("axiom-scar-ffi-{}-{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir scratch");
    dir.to_string_lossy().to_string()
}

/// Locate the created "<pair>-normal" wallet dir under the parent.
fn normal_wallet_dir(parent: &str) -> String {
    let entries = std::fs::read_dir(parent).expect("read parent");
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if name.ends_with("-normal") {
            return e.path().to_string_lossy().to_string();
        }
    }
    panic!("no -normal wallet dir under {parent}");
}

#[test]
fn scar_consent_ffi_surface() {
    let parent = scratch_dir("pair");
    // Create via the SDK (the FFI's create_wallet_pair is uniffi-exported
    // but crate-private to Rust), drop the handles to release the flocks,
    // then re-open through the FFI object the Swift app actually uses.
    {
        let _pair = axiom_sdk::Wallet::create_pair(
            "scarffi",
            "scarffi@example.com",
            "test-wallet-key",
            &parent,
            axiom_sdk::FsStorage::new(),
            axiom_sdk::DesktopPlatform::new(),
            axiom_sdk::DesktopPlatform::new(),
        )
        .expect("create pair");
    }
    let wdir = normal_wallet_dir(&parent);
    let w = AxiomWallet::open(wdir.clone()).expect("open via FFI");

    // ── 1. pending_scar_send: None on a fresh wallet ────────────────
    assert!(w.pending_scar_send().is_none(), "fresh wallet must have no pending scar send");

    // ── 2. Synthetic pending record → row mapping ──────────────────
    // consumed_state_id deliberately does NOT match the wallet state →
    // the row must come back with current == false (the stale variant
    // the SendView renders with Discard-only).
    let ps = axiom_sdk::send::PendingScarSend {
        format_version: 2,
        txid: [0x7Au8; 32],
        consumed_state_id: vec![0xEE; 32], // mismatched on purpose
        wallet_seq: 999,
        to: "bob@example.com/deadbeef00".to_string(),
        receiver_address: None,
        amount: 123_456_789,
        reference: "scar-ffi-test".to_string(),
        nonce: 42,
        epoch: 7,
        gate_validator_id: [0x01; 32],
        created_at_secs: 1_700_000_000,
    };
    std::fs::create_dir_all(format!("{wdir}/scar_pending")).expect("mkdir scar_pending");
    let mut buf = Vec::new();
    ciborium::into_writer(&ps, &mut buf).expect("encode PendingScarSend");
    std::fs::write(format!("{wdir}/scar_pending/current.cbor"), &buf).expect("write record");

    let row = w.pending_scar_send().expect("pending row after fixture write");
    assert_eq!(row.txid_hex, hex::encode([0x7Au8; 32]));
    assert_eq!(row.to, "bob@example.com/deadbeef00");
    assert_eq!(row.amount, 123_456_789);
    assert_eq!(row.reference, "scar-ffi-test");
    assert_eq!(row.created_at_secs, 1_700_000_000);
    assert!(!row.current, "mismatched consumed_state_id must report current=false");

    // ── 3. discard clears the record ────────────────────────────────
    w.discard_pending_scar_send();
    assert!(w.pending_scar_send().is_none(), "record must be gone after discard");

    // ── 4. send_with_scar_passcode with no record → ScarConsentRequired,
    //       Recovery::Fatal, surfaced through FfiError::Other ─────────
    match w.send_with_scar_passcode(123_456) {
        Err(axiom_sdk_ffi::FfiError::Other { code, recovery, .. }) => {
            assert_eq!(code, "ScarConsentRequired");
            assert_eq!(recovery, "Fatal", "consent is a user decision — never auto-retried");
        }
        Err(e) => panic!("expected Other(ScarConsentRequired), got error {e:?}"),
        Ok(_) => panic!("expected Other(ScarConsentRequired), got Ok"),
    }

    // ── 5. recv_scar_consents: consume-once maildir semantics ──────
    // Raw-CBOR body (`{{ scar_consent: … }}`) — the dev receive-leg
    // format parse_scar_consent_file accepts directly. Addressed to one
    // of THIS wallet's tier addresses so the ownership filter passes.
    let my_addr = w
        .all_addresses()
        .expect("addresses")
        .first()
        .expect("at least one tier address")
        .address
        .clone();

    // `{ scar_consent: <notification> }` composed via ciborium::Value —
    // sdk-ffi has no direct serde dep, and Value::serialized reuses the
    // notification type's own derive so the fixture can't drift from
    // what the SDK decodes.
    fn consent_payload(
        n: &axiom_core_logic::types::ScarConsentNotification,
    ) -> Vec<u8> {
        let payload = ciborium::Value::Map(vec![(
            ciborium::Value::Text("scar_consent".to_string()),
            ciborium::Value::serialized(n).expect("notif → Value"),
        )]);
        let mut buf = Vec::new();
        ciborium::into_writer(&payload, &mut buf).expect("encode payload");
        buf
    }

    let notif = axiom_core_logic::types::ScarConsentNotification {
        txid: [0x33u8; 32],
        sender_wallet_id: "mallory@example.com/cafebabe00".to_string(),
        receiver_wallet_id: my_addr.clone(),
        amount: 555_000,
        scar_count: 2,
        passcode: 428_913,
    };
    let nbuf = consent_payload(&notif);
    std::fs::create_dir_all(format!("{wdir}/maildir/inbox/new")).expect("mkdir inbox/new");
    std::fs::create_dir_all(format!("{wdir}/maildir/inbox/cur")).expect("mkdir inbox/cur");
    std::fs::write(format!("{wdir}/maildir/inbox/new/consent1.eml"), &nbuf)
        .expect("write consent mail");

    // A notification addressed to a DIFFERENT wallet must be left alone.
    let other = axiom_core_logic::types::ScarConsentNotification {
        txid: [0x44u8; 32],
        sender_wallet_id: "mallory@example.com/cafebabe00".to_string(),
        receiver_wallet_id: "someoneelse@example.com/0011223344".to_string(),
        amount: 1,
        scar_count: 1,
        passcode: 111_111,
    };
    let obuf = consent_payload(&other);
    std::fs::write(format!("{wdir}/maildir/inbox/new/consent-other.eml"), &obuf)
        .expect("write other mail");

    let consents = w.recv_scar_consents().expect("recv consents");
    assert_eq!(consents.len(), 1, "exactly the one notification addressed to this wallet");
    let c = &consents[0];
    assert_eq!(c.txid_hex, hex::encode([0x33u8; 32]));
    assert_eq!(c.sender, "mallory@example.com/cafebabe00");
    assert_eq!(c.receiver, my_addr);
    assert_eq!(c.amount, 555_000);
    assert_eq!(c.scar_count, 2);
    assert_eq!(c.passcode, 428_913);

    // Consume-once: the file moved new → cur; a second scan returns
    // nothing (this is why the Swift side retains via ScarConsentStore).
    assert!(
        !std::path::Path::new(&format!("{wdir}/maildir/inbox/new/consent1.eml")).exists(),
        "consumed notification must leave inbox/new"
    );
    assert!(
        std::path::Path::new(&format!("{wdir}/maildir/inbox/cur/consent1.eml:2,S")).exists(),
        "consumed notification must land in inbox/cur"
    );
    let again = w.recv_scar_consents().expect("second scan");
    assert!(again.is_empty(), "consume-once: second scan must be empty");

    // The foreign-addressed one is still waiting in new/ untouched.
    assert!(
        std::path::Path::new(&format!("{wdir}/maildir/inbox/new/consent-other.eml")).exists(),
        "foreign notification must be left in inbox/new"
    );
}
