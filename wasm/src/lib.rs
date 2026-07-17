//! AXIOM SDK — WebAssembly bindings.
//!
//! This crate exposes [`axiom-sdk-core`] to JavaScript via `wasm-bindgen`.
//! Any web app — not only AXIOM's own webclient — can `import` the
//! generated `pkg/` and use the SDK directly.
//!
//! # Scope (phase 1)
//!
//! Pure-CPU + storage-only paths:
//!
//! - Wallet lifecycle: create, open, save, close, balance, status, info,
//!   sign, address.
//! - Inbox scan: `recv` (storage-only, no network).
//! - Denomination: `axc`, `axc_f`, `to_axc`, `format_axc`, `parse_axc`.
//! - Helpers: `wallet_id_extract_k`.
//!
//! # Not yet exposed (phase 2)
//!
//! `send`, `redeem`, `heal`. Those paths invoke synchronous IO
//! (`sleep_ms`, `NablaTransport::send_recv`) that has no direct browser
//! equivalent. They need an async wrapper layer and either a Web Worker
//! deployment model or a re-cut transport trait. Documented separately.
//!
//! # Storage / Platform
//!
//! See [`storage`] and [`platform`] modules. The default [`MemStorage`]
//! is fine for tests; real apps wire a [`JsStorage`] backed by OPFS,
//! IndexedDB, or any other persistence the host provides.

#![no_std]

extern crate alloc;

mod async_driver;
mod avm;
mod cl1_inputs;
mod platform;
mod storage;
mod transport;
mod vsp;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use axiom_sdk_core::machines::pending_scar::{
    PendingScarSend, PENDING_SCAR_SEND_FORMAT_VERSION,
};
use axiom_sdk_core::machines::{
    GenesisClaimConfig, GenesisClaimMachine, GenesisFundOutcome, GenesisValidator,
    HealConfig, HealMachine, HealOutcome, HealValidator,
    NablaQueryTxidMachine, PendingRound, PENDING_ROUND_FORMAT_VERSION,
    RedeemConfig, RedeemMachine, RedeemOutcome, RedeemValidator,
    SendConfig, SendMachine, SendOutcome, SendValidator,
};
use axiom_sdk_core::errors::ErrorCode;
use axiom_sdk_core::traits::{Platform, Storage};
use axiom_sdk_core::{Wallet as CoreWallet};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

pub use async_driver::{run_async, run_async_full};
pub use platform::WebPlatform;
pub use storage::{JsStorage, MemStorage};
pub use transport::JsAsyncTransport;

// Two concrete wallet types, picked at JS-call time. We don't expose the
// generic Wallet<S, P> directly — wasm-bindgen can't carry generics across
// the boundary. Each new Storage backend gets its own factory function.
type MemWallet = CoreWallet<MemStorage, WebPlatform>;
type JsWallet = CoreWallet<JsStorage, WebPlatform>;

enum WalletInner {
    Mem(MemWallet),
    Js(JsWallet),
}

/// JS-facing wallet handle. Holds the storage lock for its lifetime.
/// Call `close()` to persist and release.
#[wasm_bindgen]
pub struct Wallet {
    inner: Option<WalletInner>,
}

impl Wallet {
    fn map<R>(
        &self,
        f: impl FnOnce(&MemWallet) -> R,
        g: impl FnOnce(&JsWallet) -> R,
    ) -> Result<R, JsValue> {
        match self.inner.as_ref() {
            Some(WalletInner::Mem(w)) => Ok(f(w)),
            Some(WalletInner::Js(w)) => Ok(g(w)),
            None => Err(JsValue::from_str("wallet already closed")),
        }
    }

    fn map_mut<R>(
        &mut self,
        f: impl FnOnce(&mut MemWallet) -> R,
        g: impl FnOnce(&mut JsWallet) -> R,
    ) -> Result<R, JsValue> {
        match self.inner.as_mut() {
            Some(WalletInner::Mem(w)) => Ok(f(w)),
            Some(WalletInner::Js(w)) => Ok(g(w)),
            None => Err(JsValue::from_str("wallet already closed")),
        }
    }
}

#[wasm_bindgen]
impl Wallet {
    /// Create a new wallet backed by ephemeral in-memory storage.
    /// The wallet vanishes when the `MemStorage` reference is dropped.
    #[wasm_bindgen(js_name = createInMemory)]
    pub fn create_in_memory(
        name: &str,
        email: &str,
        wallet_key: &str,
        parent_dir: &str,
    ) -> Result<Wallet, JsValue> {
        let w = CoreWallet::<MemStorage, WebPlatform>::create(
            name,
            email,
            wallet_key,
            parent_dir,
            MemStorage::new(),
            WebPlatform::new(),
        )
        .map_err(sdk_to_js)?;
        Ok(Wallet { inner: Some(WalletInner::Mem(w)) })
    }

    /// Create a new wallet backed by a JS-side storage object.
    /// See `JsStorage` docs for the required JS interface.
    #[wasm_bindgen(js_name = createWithJsStorage)]
    pub fn create_with_js_storage(
        name: &str,
        email: &str,
        wallet_key: &str,
        parent_dir: &str,
        storage: JsValue,
    ) -> Result<Wallet, JsValue> {
        let w = CoreWallet::<JsStorage, WebPlatform>::create(
            name,
            email,
            wallet_key,
            parent_dir,
            JsStorage::new(storage),
            WebPlatform::new(),
        )
        .map_err(sdk_to_js)?;
        Ok(Wallet { inner: Some(WalletInner::Js(w)) })
    }

    /// Open an existing wallet from a JS-side storage object.
    #[wasm_bindgen(js_name = openWithJsStorage)]
    pub fn open_with_js_storage(dir: &str, storage: JsValue) -> Result<Wallet, JsValue> {
        let w = CoreWallet::<JsStorage, WebPlatform>::open(
            dir,
            JsStorage::new(storage),
            WebPlatform::new(),
        )
        .map_err(sdk_to_js)?;
        Ok(Wallet { inner: Some(WalletInner::Js(w)) })
    }

    /// Persist the wallet to its storage backend. Idempotent.
    #[wasm_bindgen]
    pub fn save(&self) -> Result<(), JsValue> {
        self.map(|w| w.save(), |w| w.save())?
            .map_err(sdk_to_js)
    }

    /// Persist and release the lock. The handle becomes unusable afterwards.
    #[wasm_bindgen]
    pub fn close(&mut self) -> Result<(), JsValue> {
        match self.inner.take() {
            Some(WalletInner::Mem(w)) => w.close().map_err(sdk_to_js),
            Some(WalletInner::Js(w)) => w.close().map_err(sdk_to_js),
            None => Err(JsValue::from_str("wallet already closed")),
        }
    }

    /// Current balance in atoms.
    #[wasm_bindgen(getter)]
    pub fn balance(&self) -> Result<u64, JsValue> {
        self.map(|w| w.balance(), |w| w.balance())
    }

    /// Wallet sequence number.
    #[wasm_bindgen(getter, js_name = walletSeq)]
    pub fn wallet_seq(&self) -> Result<u64, JsValue> {
        self.map(|w| w.wallet_seq(), |w| w.wallet_seq())
    }

    /// Primary wallet address (Standard tier, k=3).
    #[wasm_bindgen]
    pub fn address(&self) -> Result<String, JsValue> {
        self.map(|w| w.address(), |w| w.address())?
            .map_err(sdk_to_js)
    }

    /// Verify a typed wallet key against the stored auth_hash. Pure check —
    /// does not unlock or mutate. Used to gate reopen / re-prompt before
    /// signing. Returns `true` iff the key is correct.
    #[wasm_bindgen(js_name = verifyKey)]
    pub fn verify_key(&self, wallet_key: &str) -> Result<bool, JsValue> {
        self.map(|w| w.verify_wallet_key(wallet_key), |w| w.verify_wallet_key(wallet_key))
    }

    /// Sign an arbitrary message with the wallet's Ed25519 key.
    /// Returns 64-byte signature.
    #[wasm_bindgen]
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.map(|w| w.sign(message), |w| w.sign(message))?
            .map_err(sdk_to_js)
    }

    /// Wallet info as a plain JS object: `{name, address, addresses, email,
    /// balance, sdkVersion}` where `addresses` is `[[tierName, address], ...]`
    /// for all 7 YPX-007 security tiers.
    #[wasm_bindgen]
    pub fn info(&self) -> Result<JsValue, JsValue> {
        let info = self.map(|w| w.info(), |w| w.info())?
            .map_err(sdk_to_js)?;
        let view = WalletInfoView {
            name: info.name,
            address: info.address,
            addresses: info.addresses,
            email: info.email,
            balance: info.balance,
            sdk_version: info.sdk_version,
        };
        serde_wasm_bindgen::to_value(&view).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Full wallet status snapshot — pure local read, no network.
    /// See `WalletStatus` in `axiom-sdk-core` for fields.
    #[wasm_bindgen]
    pub fn status(&self) -> Result<JsValue, JsValue> {
        let s = self.map(|w| w.status(), |w| w.status())?
            .map_err(sdk_to_js)?;
        let view = WalletStatusView {
            balance: s.balance,
            balance_axc: s.balance_axc,
            health: s.health,
            scar_count: s.scar_count,
            wallet_seq: s.wallet_seq,
            state_id: s.state_id,
            address: s.address,
            pending_cheques: s.pending_cheques,
            // validator_id / committer ids are [u8;32] in the SDK; hex for JS.
            last_validator_ids: s.last_validator_ids.iter().map(hex::encode).collect(),
            has_receipt: s.has_receipt,
            has_fact_chain: s.has_fact_chain,
            poisoned_committers: s.poisoned_committers.iter().map(hex::encode).collect(),
            garbage_states: s.garbage_states,
            name: s.name,
            email: s.email,
        };
        serde_wasm_bindgen::to_value(&view).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Scan a maildir inbox for cheques addressed to this wallet.
    /// Storage-only — no network. Reads `{maildir_path}/inbox/new/`,
    /// moves this wallet's cheques to `inbox/cur/`, persists payloads
    /// under `cheques/`, and returns one `PendingCheque` per txid.
    ///
    /// Single-flight: throws `WalletBusy` if another protocol Machine
    /// is currently running on this wallet handle.
    #[wasm_bindgen]
    pub fn recv(&mut self, maildir_path: &str) -> Result<JsValue, JsValue> {
        let cheques = self
            .map_mut(
                |w| {
                    let _guard = w.try_acquire_machine_guard()?;
                    w.recv(maildir_path)
                },
                |w| {
                    let _guard = w.try_acquire_machine_guard()?;
                    w.recv(maildir_path)
                },
            )?
            .map_err(sdk_to_js)?;
        // Tier addresses of THIS wallet, to flag the genesis/airdrop cheque
        // (a self-send of GENESIS_CLAIM_AMOUNT) — same discriminator the FFI
        // and Core CL5 `is_airdrop_replay` use. Best-effort: an empty list
        // just leaves every cheque unflagged (shown as its raw sender).
        let my_tier_addrs: Vec<String> = self
            .map(|w| w.all_addresses(), |w| w.all_addresses())?
            .map(|v| v.into_iter().map(|(a, _, _, _)| a).collect())
            .unwrap_or_default();
        let views: Vec<PendingChequeView> = cheques
            .into_iter()
            .map(|c| {
                let is_genesis_airdrop = c.amount
                    == axiom_core_logic::types::GENESIS_CLAIM_AMOUNT
                    && my_tier_addrs.iter().any(|a| a == &c.sender);
                PendingChequeView {
                    cheque_id: c.cheque_id,
                    sender: c.sender,
                    amount: c.amount,
                    received_at: c.received_at,
                    ready: c.ready,
                    is_genesis_airdrop,
                }
            })
            .collect();
        serde_wasm_bindgen::to_value(&views).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Query a Nabla node for a transaction's attestation.
    ///
    /// Tries each address in turn and resolves with the first successful
    /// JSON response (parsed). Resolves with `null` if every address
    /// fails or returns non-JSON bytes. The Wallet itself is not read
    /// or written — this method is on the handle for JS-API symmetry
    /// with desktop.
    ///
    /// `transport` must implement the [`JsAsyncTransport`] interface.
    /// See [`crate::transport`] for the JS-side shape.
    #[wasm_bindgen(js_name = nablaQueryTxid)]
    pub fn nabla_query_txid(
        &self,
        transport: JsValue,
        addresses: js_sys::Array,
        txid_hex: String,
    ) -> Result<js_sys::Promise, JsValue> {
        let mut addrs: Vec<String> = Vec::with_capacity(addresses.length() as usize);
        for i in 0..addresses.length() {
            addrs.push(
                addresses
                    .get(i)
                    .as_string()
                    .ok_or_else(|| JsValue::from_str("addresses must be string[]"))?,
            );
        }
        Ok(wasm_bindgen_futures::future_to_promise(async move {
            let t = JsAsyncTransport::new(transport);
            let platform = WebPlatform::new();
            let mut machine = NablaQueryTxidMachine::new(addrs, txid_hex);
            let body = run_async(&mut machine, &t, &platform)
                .await
                .map_err(sdk_to_js)?;
            let parsed = body
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                .and_then(|v| serde_wasm_bindgen::to_value(&v).ok());
            Ok(parsed.unwrap_or(JsValue::NULL))
        }))
    }

    /// Diagnose wallet state and return a prioritised list of recovery
    /// actions. Empty array means the wallet is healthy.
    #[wasm_bindgen]
    pub fn diagnose(&self) -> Result<JsValue, JsValue> {
        let actions = self.map(|w| w.diagnose(), |w| w.diagnose())?
            .map_err(sdk_to_js)?;
        let views: Vec<DiagnoseActionView> = actions
            .into_iter()
            .map(|a| DiagnoseActionView {
                action: a.action,
                reason: a.reason,
                call: a.call,
                detail: a.detail,
            })
            .collect();
        serde_wasm_bindgen::to_value(&views).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Transaction history (newest first). `limit` = 0 for all. Pure local
    /// read of the wallet's recorded TxRecords. Returns an array of
    /// `{ txid, txType, amount, counterparty, timestamp, reference }`.
    #[wasm_bindgen(js_name = history)]
    pub fn history(&self, limit: u32) -> Result<JsValue, JsValue> {
        let lim = if limit == 0 { None } else { Some(limit) };
        let recs = self
            .map(
                |w| w.history(axiom_sdk_core::types::HistoryFilter { tx_type: None, limit: lim }),
                |w| w.history(axiom_sdk_core::types::HistoryFilter { tx_type: None, limit: lim }),
            )?
            .map_err(sdk_to_js)?;
        let views: Vec<HistoryView> = recs
            .into_iter()
            .map(|r| HistoryView {
                txid: r.txid,
                tx_type: format!("{:?}", r.tx_type),
                amount: r.amount,
                counterparty: r.counterparty,
                timestamp: r.timestamp,
                reference: r.reference.unwrap_or_default(),
                fee_breakdown: r
                    .fee_breakdown
                    .into_iter()
                    .map(|f| FeeShareView { validator_id_hex: f.validator_id_hex, amount: f.amount })
                    .collect(),
            })
            .collect();
        serde_wasm_bindgen::to_value(&views).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Append a transaction record to `history.cbor` (newest-last on disk;
    /// `history()` reverses for display). Called by the JS commit wrappers
    /// after each successful protocol op — the WASM machine/commit split
    /// doesn't carry the txid/amount/counterparty the native paths record
    /// inline, so the browser records it here where that context is known.
    /// `tx_type` is one of Send/Receive/Redeem/Heal/Burn/Genesis.
    #[wasm_bindgen(js_name = appendHistory)]
    pub fn append_history(
        &self,
        txid_hex: String,
        tx_type: String,
        amount: u64,
        counterparty: String,
        timestamp: u64,
        reference: Option<String>,
        fee_breakdown: JsValue,
    ) -> Result<(), JsValue> {
        use axiom_sdk_core::types::{TxFeeShare, TxRecord, TxType};
        let tt = match tx_type.as_str() {
            "Send" => TxType::Send,
            "Receive" => TxType::Receive,
            "Redeem" => TxType::Redeem,
            "Heal" => TxType::Heal,
            "Burn" => TxType::Burn,
            "Genesis" => TxType::Genesis,
            "HalReanchor" => TxType::HalReanchor,
            other => return Err(JsValue::from_str(&format!("appendHistory: bad tx_type {other}"))),
        };
        // `[{ validatorIdHex, amount }]` (e.g. redeemFund's feeBreakdown); empty
        // array / null for ops with no fee (send/heal/genesis).
        let fb: Vec<FeeShareView> = serde_wasm_bindgen::from_value(fee_breakdown).unwrap_or_default();
        let breakdown = fb
            .into_iter()
            .map(|f| TxFeeShare { validator_id_hex: f.validator_id_hex, amount: f.amount, is_overlapped: false })
            .collect();
        let rec = TxRecord {
            txid: txid_hex,
            tx_type: tt,
            amount,
            counterparty,
            timestamp,
            reference,
            fee_breakdown: breakdown,
        };
        self.map(|w| w.append_history(rec.clone()), |w| w.append_history(rec.clone()))?
            .map_err(sdk_to_js)
    }

    /// Genesis dev-funds claim — **fund phase** (async, network).
    ///
    /// Runs [`GenesisClaimMachine`]: builds a `kind=GenesisClaim` self-send,
    /// runs CL1 locally (embedded AVM), and drives the serial k-witness
    /// round over TOT (`transport`). Resolves with a plain JS object:
    ///
    /// ```js
    /// { txidHex, producedStateIdHex, receiptCbor: Uint8Array,
    ///   factChainCbor: Uint8Array, witnessCount }
    /// ```
    ///
    /// This call does NOT mutate the wallet (it only reads the keys + polls
    /// the inbox). Pass the returned `producedStateIdHex`/`receiptCbor`/
    /// `factChainCbor` to [`Wallet::commit_genesis_fund`] to advance wallet
    /// state, then register + redeem. The split keeps the network round off
    /// the `&mut self` borrow that a browser `Promise` can't hold.
    ///
    /// `params` is `{ amount, reference, offeredFee, validators: [{validatorId
    /// (hex), email}], k, inboxNew, inboxCur, pollIntervalMs, pollMaxRounds }`.
    /// `amount` / `offeredFee` are BigInt.
    #[wasm_bindgen(js_name = claimGenesisFund)]
    pub fn claim_genesis_fund(
        &self,
        transport: JsValue,
        params: JsValue,
        progress: JsValue,
    ) -> Result<js_sys::Promise, JsValue> {
        let p: GenesisParams = serde_wasm_bindgen::from_value(params)
            .map_err(|e| JsValue::from_str(&format!("claimGenesisFund: bad params: {e}")))?;
        if p.k == 0 || p.validators.len() < p.k {
            return Err(JsValue::from_str("claimGenesisFund: fewer validators than k"));
        }

        let mut validators = Vec::with_capacity(p.validators.len());
        for v in &p.validators {
            let bytes = hex::decode(&v.validator_id)
                .map_err(|_| JsValue::from_str("validatorId must be hex"))?;
            let id: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| JsValue::from_str("validatorId must be 32 bytes"))?;
            validators.push(GenesisValidator { validator_id: id, email: v.email.clone() });
        }

        let core_id = avm::core_id().map_err(|e| JsValue::from_str(&e))?;

        // Extract everything the machine needs synchronously — the async
        // future is `'static` and cannot borrow `self`.
        let private_key = self.map(|w| w.private_key().to_vec(), |w| w.private_key().to_vec())?;
        let public_key = self.map(|w| w.public_key().to_vec(), |w| w.public_key().to_vec())?;
        let address = self.map(|w| w.address(), |w| w.address())?.map_err(sdk_to_js)?;

        let cfg = GenesisClaimConfig {
            private_key,
            public_key,
            address,
            amount: p.amount,
            reference: p.reference,
            offered_fee: p.offered_fee,
            core_id,
            validators,
            k: p.k,
            inbox_new: p.inbox_new,
            inbox_cur: p.inbox_cur,
            poll_interval_ms: p.poll_interval_ms,
            poll_max_rounds: p.poll_max_rounds,
            nabla_tcp_addresses: p.nabla_tcp_addresses,
        };

        // Branch on the storage variant; each clones its (Rc- or JS-shared)
        // storage handle into the future so inbox renames hit the real store.
        match self.inner.as_ref() {
            Some(WalletInner::Mem(w)) => Ok(spawn_genesis(cfg, w.storage_ref().clone(), transport, progress)),
            Some(WalletInner::Js(w)) => Ok(spawn_genesis(cfg, w.storage_ref().clone(), transport, progress)),
            None => Err(JsValue::from_str("wallet already closed")),
        }
    }

    /// Genesis dev-funds claim — **commit phase** (sync, local).
    ///
    /// Advances wallet state with the [`Wallet::claim_genesis_fund`] outcome:
    /// `produced_state_id`, balance 0 (credited at redeem), wallet_seq 1, the
    /// receipt + FACT chain. Atomic via `commit_protocol_transition`, then
    /// persists. After this, register the txid with Nabla and redeem the
    /// cheque bundle (the normal receive/redeem path).
    #[wasm_bindgen(js_name = commitGenesisFund)]
    pub fn commit_genesis_fund(
        &mut self,
        produced_state_id: &[u8],
        receipt_cbor: &[u8],
        fact_chain_cbor: &[u8],
    ) -> Result<(), JsValue> {
        self.map_mut(
            |w| {
                w.commit_protocol_transition(
                    produced_state_id.to_vec(),
                    0,
                    1,
                    Some(receipt_cbor.to_vec()),
                    Some(fact_chain_cbor.to_vec()),
                )
            },
            |w| {
                w.commit_protocol_transition(
                    produced_state_id.to_vec(),
                    0,
                    1,
                    Some(receipt_cbor.to_vec()),
                    Some(fact_chain_cbor.to_vec()),
                )
            },
        )?
        .map_err(sdk_to_js)?;
        self.map(|w| w.save(), |w| w.save())?.map_err(sdk_to_js)
    }

    /// Redeem a stored cheque bundle — **redeem phase** (async, network).
    ///
    /// Runs [`RedeemMachine`]: query-txid → register-cheque-claim → CL5 →
    /// typed `RedeemRequestEnvelope` over TOT → k-witness round → finalize.
    /// The cheque bundle is loaded + assembled from `cheques/<id>.cbor`.
    /// Resolves with a plain JS object:
    ///
    /// ```js
    /// { producedStateIdHex, newBalance, newWalletSeq,
    ///   receiptCbor: Uint8Array, factChainCbor: Uint8Array, registered }
    /// ```
    ///
    /// Does NOT mutate the wallet — pass the result to
    /// [`Wallet::commit_redeem`] to credit the balance. `params` is
    /// `{ validators: [{validatorId (hex), email}], k, nablaTcpAddresses,
    /// inboxNew, inboxCur, pollIntervalMs, pollMaxRounds }`.
    #[wasm_bindgen(js_name = redeemFund)]
    pub fn redeem_fund(
        &self,
        transport: JsValue,
        cheque_id: String,
        params: JsValue,
        progress: JsValue,
    ) -> Result<js_sys::Promise, JsValue> {
        let p: RedeemParams = serde_wasm_bindgen::from_value(params)
            .map_err(|e| JsValue::from_str(&format!("redeemFund: bad params: {e}")))?;
        if p.k == 0 || p.validators.len() < p.k {
            return Err(JsValue::from_str("redeemFund: fewer validators than k"));
        }
        let mut validators = Vec::with_capacity(p.validators.len());
        for v in &p.validators {
            let id: [u8; 32] = hex::decode(&v.validator_id)
                .ok()
                .and_then(|b| b.as_slice().try_into().ok())
                .ok_or_else(|| JsValue::from_str("validatorId must be 32-byte hex"))?;
            validators.push(RedeemValidator { validator_id: id, email: v.email.clone() });
        }
        let core_id = avm::core_id().map_err(|e| JsValue::from_str(&e))?;

        let safe_id = cheque_id.replace([':', '/'], "_");
        // Load bundle + receiver state synchronously (the future can't borrow
        // self). redeem_inputs is generic over the wallet's Storage/Platform.
        let inp = self.map(|w| redeem_inputs(w, &safe_id), |w| redeem_inputs(w, &safe_id))??;
        // YPX-020: thread the receiver's current hibernation lock into CL5 so
        // §15 re-derives the anchor and Core rejects a redeem while hibernating.
        let current_hibernation = self.map(|w| w.hibernation_until(), |w| w.hibernation_until())?;

        let cfg = RedeemConfig {
            private_key: inp.private_key,
            public_key: inp.public_key,
            address: inp.address,
            current_balance: inp.current_balance,
            current_wallet_seq: inp.current_wallet_seq,
            current_state_id: inp.current_state_id,
            current_hibernation,
            cheque_bundle_cbor: inp.bundle_cbor,
            txid: inp.txid,
            cheque_amount: inp.amount,
            receiver_fact_chain_cbor: inp.receiver_fact_chain_cbor,
            validators,
            k: p.k,
            core_id,
            is_dev_class: inp.is_dev_class,
            nabla_tcp_addresses: p.nabla_tcp_addresses,
            inbox_new: p.inbox_new,
            inbox_cur: p.inbox_cur,
            poll_interval_ms: p.poll_interval_ms,
            poll_max_rounds: p.poll_max_rounds,
            // YPX-022 §2.2.2: Core CL5 gates the hibernation-EXIT self-redeem
            // (HAL/RECALL completion) on a verified-healthy OODS reading — a
            // completion redeem without one is refused retryable
            // (E_OODS_UNHEALTHY_RETRY). Mirror of native redeem.rs's carry.
            oods_attestation: self.map(
                |w| w.last_oods_attestation().and_then(|b| ciborium::from_reader(b).ok()),
                |w| w.last_oods_attestation().and_then(|b| ciborium::from_reader(b).ok()),
            )?,
        };

        match self.inner.as_ref() {
            Some(WalletInner::Mem(w)) => Ok(spawn_redeem(cfg, w.storage_ref().clone(), transport, progress)),
            Some(WalletInner::Js(w)) => Ok(spawn_redeem(cfg, w.storage_ref().clone(), transport, progress)),
            None => Err(JsValue::from_str("wallet already closed")),
        }
    }

    /// Redeem **commit phase** (sync, local). Credits the balance from a
    /// [`Wallet::redeem_fund`] outcome and durably marks the cheque redeemed
    /// (double-redeem guard), then persists.
    #[wasm_bindgen(js_name = commitRedeem)]
    pub fn commit_redeem(
        &mut self,
        produced_state_id: &[u8],
        new_balance: u64,
        new_wallet_seq: u64,
        receipt_cbor: &[u8],
        fact_chain_cbor: &[u8],
        cheque_id: &str,
    ) -> Result<(), JsValue> {
        self.map_mut(
            |w| {
                w.commit_protocol_transition(
                    produced_state_id.to_vec(),
                    new_balance,
                    new_wallet_seq,
                    Some(receipt_cbor.to_vec()),
                    Some(fact_chain_cbor.to_vec()),
                )?;
                w.mark_cheque_redeemed_durable(cheque_id)
            },
            |w| {
                w.commit_protocol_transition(
                    produced_state_id.to_vec(),
                    new_balance,
                    new_wallet_seq,
                    Some(receipt_cbor.to_vec()),
                    Some(fact_chain_cbor.to_vec()),
                )?;
                w.mark_cheque_redeemed_durable(cheque_id)
            },
        )?
        .map_err(sdk_to_js)?;
        self.map(|w| w.save(), |w| w.save())?.map_err(sdk_to_js)
    }

    /// Normal send — **send phase** (async, network). Runs [`SendMachine`]:
    /// build a `kind=Normal` TX → CL1 → S-ABR k-witness round over TOT →
    /// finalize (sender debited `amount`) → Nabla register. Does NOT mutate
    /// the wallet; pass the result to [`Wallet::commit_send`] to debit the
    /// balance. Resolves `{ txidHex, producedStateIdHex, newBalance,
    /// newWalletSeq, receiptCbor, factChainCbor, registered }`.
    ///
    /// `to` = receiver wallet_id; `amount` is atoms (BigInt). `params` is
    /// `{ validators: [{validatorId (hex), email}], k, nablaTcpAddresses,
    /// inboxNew, inboxCur, pollIntervalMs, pollMaxRounds }`.
    #[wasm_bindgen(js_name = sendFund)]
    pub fn send_fund(
        &self,
        transport: JsValue,
        to: String,
        amount: u64,
        reference: String,
        params: JsValue,
        progress: JsValue,
    ) -> Result<js_sys::Promise, JsValue> {
        let p: RedeemParams = serde_wasm_bindgen::from_value(params)
            .map_err(|e| JsValue::from_str(&format!("sendFund: bad params: {e}")))?;
        if p.k == 0 || p.validators.len() < p.k {
            return Err(JsValue::from_str("sendFund: fewer validators than k"));
        }
        let mut validators = Vec::with_capacity(p.validators.len());
        for v in &p.validators {
            let id: [u8; 32] = hex::decode(&v.validator_id)
                .ok()
                .and_then(|b| b.as_slice().try_into().ok())
                .ok_or_else(|| JsValue::from_str("validatorId must be 32-byte hex"))?;
            validators.push(SendValidator { validator_id: id, email: v.email.clone() });
        }
        let core_id = avm::core_id().map_err(|e| JsValue::from_str(&e))?;

        let inp = self.map(|w| send_inputs(w), |w| send_inputs(w))??;

        // Resumable rounds (2026-07-08): LATEST-WINS. Starting a NEW send
        // ABANDONS any earlier interrupted round before building its tx — two
        // rounds from the same state would be ambiguous to resume, so only the
        // latest interruption is resumable. Funds-safe: an abandoned round can
        // never finalize (the client drives every hop), so balance is untouched.
        let pr_path = self.map(|w| pending_round_path(w.dir()), |w| pending_round_path(w.dir()))?;
        let sp_path = self.map(|w| scar_pending_path(w.dir()), |w| scar_pending_path(w.dir()))?;
        let _ = self.map(
            |w| w.storage_ref().remove(&pr_path),
            |w| w.storage_ref().remove(&pr_path),
        );

        // YPX-001 §1.5.1 — scar-consent RE-INITIATION. When a passcode is
        // supplied we do NOT trust the JS args for the tx identity: recipient /
        // amount / reference / nonce / epoch all come from the PERSISTED paused
        // record, because the re-initiated tx must reproduce the SAME txid
        // (compute_txid excludes only `scar_passcode`). Drift in any of them
        // would mint a txid the validator has no stored entry for.
        let (to, amount, reference, scar_retry) = match p.scar_passcode {
            None => (to, amount, reference, None),
            Some(code) => {
                let rec = self.load_current_pending_scar()?.ok_or_else(|| {
                    JsValue::from_str(
                        "sendWithScarPasscode: no paused scar-consent send on this wallet, \
                         or the wallet moved since the pause. Start a fresh send — it will \
                         re-pause and re-notify the receiver with a new passcode.",
                    )
                })?;
                let retry = axiom_sdk_core::machines::send::ScarRetry {
                    nonce: rec.nonce,
                    epoch: rec.epoch,
                    passcode: code,
                    pinned_validator: rec.gate_validator_id,
                };
                (rec.to.clone(), rec.amount, rec.reference.clone(), Some(retry))
            }
        };

        // YPX-021 §8.2: carry the wallet's cached OODS reading (captured from
        // prior RegisterAcks) — mirror of native "the NEXT send carries it".
        let send_oods = self.map(
            |w| w.last_oods_attestation().and_then(|b| ciborium::from_reader(b).ok()),
            |w| w.last_oods_attestation().and_then(|b| ciborium::from_reader(b).ok()),
        )?;
        let cfg = SendConfig {
            oods_attestation: send_oods,
            private_key: inp.private_key,
            public_key: inp.public_key,
            sender_address: inp.sender_address,
            receiver_wallet_id: to,
            receiver_address: None,
            amount,
            reference,
            offered_fee: 100,
            core_id,
            current_balance: inp.current_balance,
            current_wallet_seq: inp.current_wallet_seq,
            current_state_id: inp.current_state_id,
            last_receipt_cbor: inp.last_receipt_cbor,
            fact_chain_cbor: inp.fact_chain_cbor,
            validators,
            k: p.k,
            blacklist: inp.blacklist,
            nabla_tcp_addresses: p.nabla_tcp_addresses,
            inbox_new: p.inbox_new,
            inbox_cur: p.inbox_cur,
            poll_interval_ms: p.poll_interval_ms,
            poll_max_rounds: p.poll_max_rounds,
            pending_round_path: pr_path,
            scar_pending_path: sp_path,
            scar_retry: scar_retry.clone(),
            resume: None,
        };

        match self.inner.as_ref() {
            Some(WalletInner::Mem(w)) => Ok(spawn_send(cfg, w.storage_ref().clone(), transport, progress)),
            Some(WalletInner::Js(w)) => Ok(spawn_send(cfg, w.storage_ref().clone(), transport, progress)),
            None => Err(JsValue::from_str("wallet already closed")),
        }
    }

    // ── Resumable send rounds (2026-07-08) — late-response salvage ──────────
    //
    // Witnessing has no protocol expiry, so a per-hop poll timeout only means
    // the browser stopped waiting; the signed tx + collected sigs stay valid
    // until the wallet's state moves, and a response arriving after the timeout
    // still counts. On timeout the SendMachine persists the round to
    // `{wallet_dir}/pending_round/current.cbor`; these three methods mirror the
    // native FFI (`resumable_send` / `resume_send` / `discard_resumable_send`).

    /// The interrupted-but-resumable send round on this wallet, if one is still
    /// valid (the wallet hasn't moved since the timeout). Returns a plain JS
    /// object `{ to, amount, sigsHave, sigsNeeded, createdAtSecs }` or `null`.
    /// A stale / wrong-format round is cleaned up and reported as `null`. Cheap
    /// local read — safe to poll on pane entry / overview render.
    // ── YPX-001 §1.5.1 — scar-consent (receiver-consent gate) ──────────────
    //
    // When a send's provenance carries unresolved scars (its own, or INHERITED
    // from the sender it received from — §1.5.1a), the overlapped validator
    // PAUSES the send: nothing is witnessed, no funds move, and the RECEIVER is
    // notified out-of-band with a 6-digit passcode. The sender re-initiates the
    // SAME transaction once the receiver shares it. Consent is a human hand-off
    // — the SDK never auto-resolves it.

    /// Load the persisted paused send, if any. `null` when there is none.
    /// `current: false` means the wallet moved since the pause — the stored
    /// txid can no longer match, so a fresh send is required.
    #[wasm_bindgen(js_name = pendingScarSend)]
    pub fn pending_scar_send(&self) -> Result<JsValue, JsValue> {
        let rec = match self.load_pending_scar_raw()? {
            Some(r) => r,
            None => return Ok(JsValue::NULL),
        };
        let (sid, seq) = self.map(
            |w| (w.state_id().to_vec(), w.wallet_seq()),
            |w| (w.state_id().to_vec(), w.wallet_seq()),
        )?;
        let current = rec.format_version == PENDING_SCAR_SEND_FORMAT_VERSION
            && rec.consumed_state_id == sid
            && rec.wallet_seq == seq + 1;
        let obj = js_sys::Object::new();
        let set = |k: &str, v: &JsValue| {
            let _ = js_sys::Reflect::set(&obj, &JsValue::from_str(k), v);
        };
        set("txid", &JsValue::from_str(&hex::encode(rec.txid)));
        set("to", &JsValue::from_str(&rec.to));
        set("amount", &JsValue::from(rec.amount));
        set("reference", &JsValue::from_str(&rec.reference));
        set("createdAtSecs", &JsValue::from(rec.created_at_secs));
        set("current", &JsValue::from_bool(current));
        Ok(obj.into())
    }

    /// Discard the paused send (the receiver declined, or the user gave up).
    /// Non-destructive: nothing was ever witnessed for the paused txid.
    #[wasm_bindgen(js_name = discardPendingScarSend)]
    pub fn discard_pending_scar_send(&self) -> Result<(), JsValue> {
        let dir = self.map(|w| w.dir().to_string(), |w| w.dir().to_string())?;
        let path = scar_pending_path(&dir);
        let _ = self.map(
            |w| w.storage_ref().remove(&path),
            |w| w.storage_ref().remove(&path),
        );
        Ok(())
    }

    /// Scan the maildir inbox for scar-consent notifications addressed to THIS
    /// wallet — i.e. incoming payments PAUSED pending this wallet's consent.
    /// Returns `[{ txid, sender, receiver, amount, scarCount, passcode }]`.
    ///
    /// ACCEPT = give the sender the passcode out-of-band (that hand-off IS the
    /// consent — there is deliberately no network call here). DECLINE = do
    /// nothing; the paused payment simply never happens and no funds move
    /// either way.
    #[wasm_bindgen(js_name = recvScarConsents)]
    pub fn recv_scar_consents(&mut self, maildir_path: String) -> Result<JsValue, JsValue> {
        let consents = self
            .map_mut(
                |w| w.recv_scar_consents(&maildir_path),
                |w| w.recv_scar_consents(&maildir_path),
            )?
            .map_err(|e| JsValue::from_str(&e.message))?;
        let arr = js_sys::Array::new();
        for n in &consents {
            let obj = js_sys::Object::new();
            let set = |k: &str, v: &JsValue| {
                let _ = js_sys::Reflect::set(&obj, &JsValue::from_str(k), v);
            };
            set("txid", &JsValue::from_str(&hex::encode(n.txid)));
            set("sender", &JsValue::from_str(&n.sender_wallet_id));
            set("receiver", &JsValue::from_str(&n.receiver_wallet_id));
            set("amount", &JsValue::from(n.amount));
            set("scarCount", &JsValue::from(n.scar_count));
            set("passcode", &JsValue::from(n.passcode));
            arr.push(&obj);
        }
        Ok(arr.into())
    }

    #[wasm_bindgen(js_name = resumableSend)]
    pub fn resumable_send(&self) -> Result<JsValue, JsValue> {
        let round = match self.load_current_pending_round()? {
            Some(r) => r,
            None => return Ok(JsValue::NULL),
        };
        let obj = js_sys::Object::new();
        let set = |k: &str, v: &JsValue| {
            let _ = js_sys::Reflect::set(&obj, &JsValue::from_str(k), v);
        };
        set("to", &JsValue::from_str(&round.to));
        set("amount", &JsValue::from(round.amount));
        set("sigsHave", &JsValue::from(round.accumulated_sigs.len() as u32));
        // The selected set's length IS the round's quorum k.
        set("sigsNeeded", &JsValue::from(round.validator_ids.len() as u32));
        set("createdAtSecs", &JsValue::from(round.created_at_secs));
        Ok(obj.into())
    }

    /// Resume the interrupted send round — **fund phase** (async, network).
    /// Re-enters the SAME [`SendMachine`] with the persisted round: sweep the
    /// inbox for responses that arrived after the timeout, then continue the
    /// remaining hops with the SAME tx (same txid ⇒ the content-keyed YPX-016
    /// witness cache replays a committed validator's response). Resolves with
    /// the SAME outcome shape as `sendFund` — pass it to [`Wallet::commit_send`].
    /// Errors with `WalletStateStale` if the wallet moved since the interruption
    /// (the round is discarded; nothing from it was committed). `params` is the
    /// same shape `sendFund` takes (validators, k, nablaTcpAddresses, inbox
    /// paths, poll settings); the recipient / amount / reference come from the
    /// persisted round.
    #[wasm_bindgen(js_name = resumeSend)]
    pub fn resume_send(
        &self,
        transport: JsValue,
        params: JsValue,
        progress: JsValue,
    ) -> Result<js_sys::Promise, JsValue> {
        let round = self.load_current_pending_round()?.ok_or_else(|| {
            let dir = self
                .map(|w| w.dir().to_string(), |w| w.dir().to_string())
                .unwrap_or_default();
            // Distinguish "moved" from "never existed" for a legible message.
            let path = pending_round_path(&dir);
            let existed = self
                .map(
                    |w| w.storage_ref().read(&path).ok().flatten().is_some(),
                    |w| w.storage_ref().read(&path).ok().flatten().is_some(),
                )
                .unwrap_or(false);
            if existed {
                JsValue::from_str(
                    "resumeSend: the wallet moved since the interrupted send — that round \
                     can no longer be resumed (nothing from it was committed). Send again.",
                )
            } else {
                JsValue::from_str("resumeSend: no interrupted send round is on record")
            }
        })?;

        let p: RedeemParams = serde_wasm_bindgen::from_value(params)
            .map_err(|e| JsValue::from_str(&format!("resumeSend: bad params: {e}")))?;
        if p.k == 0 || p.validators.len() < p.k {
            return Err(JsValue::from_str("resumeSend: fewer validators than k"));
        }
        let mut validators = Vec::with_capacity(p.validators.len());
        for v in &p.validators {
            let id: [u8; 32] = hex::decode(&v.validator_id)
                .ok()
                .and_then(|b| b.as_slice().try_into().ok())
                .ok_or_else(|| JsValue::from_str("validatorId must be 32-byte hex"))?;
            validators.push(SendValidator { validator_id: id, email: v.email.clone() });
        }
        let core_id = avm::core_id().map_err(|e| JsValue::from_str(&e))?;
        let inp = self.map(|w| send_inputs(w), |w| send_inputs(w))??;
        let pr_path = self.map(|w| pending_round_path(w.dir()), |w| pending_round_path(w.dir()))?;
        let sp_path = self.map(|w| scar_pending_path(w.dir()), |w| scar_pending_path(w.dir()))?;
        // A resume continues an interrupted round — never a scar re-initiation.
        let scar_retry: Option<axiom_sdk_core::machines::send::ScarRetry> = None;
        let send_oods = self.map(
            |w| w.last_oods_attestation().and_then(|b| ciborium::from_reader(b).ok()),
            |w| w.last_oods_attestation().and_then(|b| ciborium::from_reader(b).ok()),
        )?;
        let cfg = SendConfig {
            oods_attestation: send_oods,
            private_key: inp.private_key,
            public_key: inp.public_key,
            sender_address: inp.sender_address,
            // Recipient / amount / reference come from the persisted round.
            receiver_wallet_id: round.to.clone(),
            receiver_address: None,
            amount: round.amount,
            reference: round.reference.clone(),
            offered_fee: 100,
            core_id,
            current_balance: inp.current_balance,
            current_wallet_seq: inp.current_wallet_seq,
            current_state_id: inp.current_state_id,
            last_receipt_cbor: inp.last_receipt_cbor,
            fact_chain_cbor: inp.fact_chain_cbor,
            validators,
            k: p.k,
            blacklist: inp.blacklist,
            nabla_tcp_addresses: p.nabla_tcp_addresses,
            inbox_new: p.inbox_new,
            inbox_cur: p.inbox_cur,
            poll_interval_ms: p.poll_interval_ms,
            poll_max_rounds: p.poll_max_rounds,
            pending_round_path: pr_path,
            scar_pending_path: sp_path,
            scar_retry: scar_retry.clone(),
            resume: Some(round),
        };

        match self.inner.as_ref() {
            Some(WalletInner::Mem(w)) => Ok(spawn_send(cfg, w.storage_ref().clone(), transport, progress)),
            Some(WalletInner::Js(w)) => Ok(spawn_send(cfg, w.storage_ref().clone(), transport, progress)),
            None => Err(JsValue::from_str("wallet already closed")),
        }
    }

    /// Explicitly abandon the interrupted send round (the user chose not to
    /// resume). Nothing from it was committed; balance is untouched.
    #[wasm_bindgen(js_name = discardResumableSend)]
    pub fn discard_resumable_send(&self) -> Result<(), JsValue> {
        let dir = self.map(|w| w.dir().to_string(), |w| w.dir().to_string())?;
        let path = pending_round_path(&dir);
        let _ = self.map(
            |w| w.storage_ref().remove(&path),
            |w| w.storage_ref().remove(&path),
        );
        Ok(())
    }

    /// Load + guard the pending round: `Some` only when it decodes, is the
    /// current format, and still anchors to the wallet's live state
    /// (`consumed_state_id == state_id() && wallet_seq == wallet_seq() + 1` —
    /// the native `pending_round_is_current` rule). A stale / wrong-format
    /// round is removed and reported as `None`.
    /// Raw read of the paused-send record (no staleness filtering).
    fn load_pending_scar_raw(&self) -> Result<Option<PendingScarSend>, JsValue> {
        let dir = self.map(|w| w.dir().to_string(), |w| w.dir().to_string())?;
        let path = scar_pending_path(&dir);
        let bytes = self.map(
            |w| w.storage_ref().read(&path).ok().flatten(),
            |w| w.storage_ref().read(&path).ok().flatten(),
        )?;
        let bytes = match bytes {
            Some(b) => b,
            None => return Ok(None),
        };
        match ciborium::from_reader::<PendingScarSend, _>(bytes.as_slice()) {
            Ok(r) => Ok(Some(r)),
            // Undecodable / pre-mainnet format drift → treat as absent + clean up.
            Err(_) => {
                let _ = self.map(
                    |w| w.storage_ref().remove(&path),
                    |w| w.storage_ref().remove(&path),
                );
                Ok(None)
            }
        }
    }

    /// The paused send, but ONLY while it still anchors to the wallet's current
    /// state. A moved wallet can never reproduce the paused txid, so a stale
    /// record is discarded rather than used to mint an unmatchable tx.
    fn load_current_pending_scar(&self) -> Result<Option<PendingScarSend>, JsValue> {
        let rec = match self.load_pending_scar_raw()? {
            Some(r) => r,
            None => return Ok(None),
        };
        let (sid, seq) = self.map(
            |w| (w.state_id().to_vec(), w.wallet_seq()),
            |w| (w.state_id().to_vec(), w.wallet_seq()),
        )?;
        let stale = rec.format_version != PENDING_SCAR_SEND_FORMAT_VERSION
            || rec.consumed_state_id != sid
            || rec.wallet_seq != seq + 1;
        if stale {
            let dir = self.map(|w| w.dir().to_string(), |w| w.dir().to_string())?;
            let path = scar_pending_path(&dir);
            let _ = self.map(
                |w| w.storage_ref().remove(&path),
                |w| w.storage_ref().remove(&path),
            );
            return Ok(None);
        }
        Ok(Some(rec))
    }

    fn load_current_pending_round(&self) -> Result<Option<PendingRound>, JsValue> {
        let dir = self.map(|w| w.dir().to_string(), |w| w.dir().to_string())?;
        let path = pending_round_path(&dir);
        let bytes = self.map(
            |w| w.storage_ref().read(&path).ok().flatten(),
            |w| w.storage_ref().read(&path).ok().flatten(),
        )?;
        let bytes = match bytes {
            Some(b) => b,
            None => return Ok(None),
        };
        let round: PendingRound = match ciborium::from_reader(bytes.as_slice()) {
            Ok(r) => r,
            // Undecodable → treat as absent, clean it up.
            Err(_) => {
                let _ = self.map(|w| w.storage_ref().remove(&path), |w| w.storage_ref().remove(&path));
                return Ok(None);
            }
        };
        let stale = round.format_version != PENDING_ROUND_FORMAT_VERSION || {
            let (sid, seq) = self.map(
                |w| (w.state_id().to_vec(), w.wallet_seq()),
                |w| (w.state_id().to_vec(), w.wallet_seq()),
            )?;
            round.consumed_state_id != sid || round.wallet_seq != seq + 1
        };
        if stale {
            let _ = self.map(|w| w.storage_ref().remove(&path), |w| w.storage_ref().remove(&path));
            return Ok(None);
        }
        Ok(Some(round))
    }

    /// Send **commit phase** (sync, local). Debits the balance from a
    /// [`Wallet::send_fund`] outcome and persists.
    #[wasm_bindgen(js_name = commitSend)]
    pub fn commit_send(
        &mut self,
        produced_state_id: &[u8],
        new_balance: u64,
        new_wallet_seq: u64,
        receipt_cbor: &[u8],
        fact_chain_cbor: &[u8],
    ) -> Result<(), JsValue> {
        self.map_mut(
            |w| {
                w.commit_protocol_transition(
                    produced_state_id.to_vec(),
                    new_balance,
                    new_wallet_seq,
                    Some(receipt_cbor.to_vec()),
                    Some(fact_chain_cbor.to_vec()),
                )
            },
            |w| {
                w.commit_protocol_transition(
                    produced_state_id.to_vec(),
                    new_balance,
                    new_wallet_seq,
                    Some(receipt_cbor.to_vec()),
                    Some(fact_chain_cbor.to_vec()),
                )
            },
        )?
        .map_err(sdk_to_js)?;
        self.map(|w| w.save(), |w| w.save())?.map_err(sdk_to_js)
    }

    /// Heal / scar-burn — **heal phase** (async, network). Runs
    /// [`HealMachine`]: a `kind=Heal` self-send that re-anchors a poisoned
    /// state (TX_HEAL, when `garbage_state_ids` is non-empty) or burns the
    /// first scarred FACT link. Does NOT mutate the wallet; pass the result
    /// to [`Wallet::commit_heal`]. Resolves `{ txidHex, producedStateIdHex,
    /// newBalance, newWalletSeq, receiptCbor, factChainCbor, registered,
    /// clearClara }`. Errors if there's nothing to heal.
    #[wasm_bindgen(js_name = healFund)]
    pub fn heal_fund(
        &self,
        transport: JsValue,
        params: JsValue,
        progress: JsValue,
    ) -> Result<js_sys::Promise, JsValue> {
        let inp = self.map(|w| heal_inputs(w), |w| heal_inputs(w))??;
        self.heal_promise_for_kind(
            transport, params, progress,
            axiom_core_logic::types::TxKind::Heal, inp, "healFund",
         None,
        )
    }

    /// Explicit scar-burn — the de-orchestrated counterpart `heal` no longer
    /// does implicitly. Burns ONE scarred FACT link per call (a kind=Heal
    /// self-send to BURN with `burn_target` set; value is DESTROYED). The
    /// webclient surfaces this as a deliberate, user-confirmed action; re-call
    /// while scars remain. Two-phase like heal: pass the outcome to
    /// [`Wallet::commit_heal`] with `clear_clara=false`. Client-initiated only.
    #[wasm_bindgen(js_name = burnScarsFund)]
    pub fn burn_scars_fund(
        &self,
        transport: JsValue,
        params: JsValue,
        progress: JsValue,
    ) -> Result<js_sys::Promise, JsValue> {
        let inp = self.map(|w| burn_inputs(w), |w| burn_inputs(w))??;
        self.heal_promise_for_kind(
            transport, params, progress,
            axiom_core_logic::types::TxKind::Heal, inp, "burnScarsFund",
         None,
        )
    }

    /// YPX-020 HAL — RE-ANCHOR a healthy wallet whose prior witnesses are
    /// unreachable (dead-overlap). A `kind=HalReanchor` self-send Core CL2
    /// accepts WITHOUT the S-ABR overlap requirement; the produced state
    /// carries a hibernation lock. Two-phase like heal: pass the result to
    /// [`Wallet::commit_heal`] (which stamps `hibernationUntil`). Does NOT
    /// touch CLARA state. Client-initiated only (CLAUDE.md §14).
    #[wasm_bindgen(js_name = halReanchorFund)]
    pub fn hal_reanchor_fund(
        &self,
        transport: JsValue,
        params: JsValue,
        progress: JsValue,
    ) -> Result<js_sys::Promise, JsValue> {
        let inp = self.map(
            |w| hal_inputs(w, &axiom_core_logic::types::TxKind::HalReanchor),
            |w| hal_inputs(w, &axiom_core_logic::types::TxKind::HalReanchor),
        )??;
        self.heal_promise_for_kind(
            transport, params, progress,
            axiom_core_logic::types::TxKind::HalReanchor, inp, "halReanchorFund",
         None,
        )
    }

    // YPX-020 §2: no `halCompleteFund` — completion is the REDEEM of the
    // re-anchor's distress cheque (use `redeemFund` on that dust self-cheque).
    // Core's CL5 clears `hibernation_until` on the self-redeem; the webclient's
    // "Finish recovery" routes through the normal redeem path.

    /// YPX-020: current hibernation deadline (`0` = not hibernating). The
    /// webclient gates Send/Redeem and shows the recovery banner on this.
    #[wasm_bindgen(getter, js_name = hibernationUntil)]
    pub fn hibernation_until(&self) -> u64 {
        self.map(|w| w.hibernation_until(), |w| w.hibernation_until())
            .unwrap_or(0)
    }

    /// KI#34 WI2/WI5 — the sender's designated Nabla `nabla_hint` address for a
    /// pending cheque (`null` if none). The webclient's incoming-payment-check
    /// selector uses it: "Default" consults this node first; "Secure"/"Random"
    /// ignore it so a malicious sender can't steer the check to its own Nabla.
    #[wasm_bindgen(js_name = chequeNablaHint)]
    pub fn cheque_nabla_hint(&self, cheque_id: &str) -> Option<String> {
        self.map(
            |w| w.cheque_nabla_hint(cheque_id),
            |w| w.cheque_nabla_hint(cheque_id),
        )
        .ok()
        .flatten()
    }

    /// YPX-020 §2: clear the local hibernation flag after the completion redeem.
    /// Core's CL5 zeroes `hibernation_until` on the distress-cheque self-redeem
    /// (the witnessed receipt carries hibernation=0), but `commitRedeem` /
    /// `commit_protocol_transition` don't touch the local flag — so the webclient
    /// mirrors the clear here, exactly like native `heal::hal_complete`. Without
    /// it the wallet stays locally "hibernating" and the next send's §15 anchor
    /// recomputes a state_hash that won't match the hibernation=0 receipt
    /// (E_STATE_NOT_ANCHORED).
    #[wasm_bindgen(js_name = clearHibernation)]
    pub fn clear_hibernation(&mut self) -> Result<(), JsValue> {
        self.map_mut(
            |w| { w.set_hibernation_until(0); Ok(()) },
            |w| { w.set_hibernation_until(0); Ok(()) },
        )?
        .map_err(sdk_to_js)?;
        self.map(|w| w.save(), |w| w.save())?.map_err(sdk_to_js)
    }

    /// YPX-021 §8.2: stash the writer's OODS reading a fund outcome surfaced
    /// (`oodsAttestationCbor`) — mirror of native nabla.rs caching it from
    /// every RegisterAck. The NEXT op carries it; recoveries (heal / HAL /
    /// recall) REQUIRE a verified-healthy reading under Core's §8.5 gate.
    #[wasm_bindgen(js_name = stashOodsAttestation)]
    pub fn stash_oods_attestation(&mut self, att_cbor: &[u8]) -> Result<(), JsValue> {
        let v = att_cbor.to_vec();
        self.map_mut(
            |w| { w.set_last_oods_attestation(Some(v.clone())); Ok(()) },
            |w| { w.set_last_oods_attestation(Some(v.clone())); Ok(()) },
        )?
        .map_err(sdk_to_js)?;
        self.map(|w| w.save(), |w| w.save())?.map_err(sdk_to_js)
    }

    // ── YPX-022 RECALL (repurposed) — retract a COMPLETED-but-undelivered payment ──

    /// Stash a send's serde-CBOR transaction (the `sendTxCbor` field
    /// `sendFund` surfaces on resolve) so a completed-but-unclaimed payment
    /// can later be RECALLED (the recall carries the completed send's own
    /// signed tx — Nabla recomputes the txid from it). The browser wallet
    /// has no per-txid Send Proof store, so the most recent send is the
    /// recallable one; persisted in the wallet file.
    #[wasm_bindgen(js_name = stashLastSendTx)]
    pub fn stash_last_send_tx(&mut self, tx_cbor: &[u8]) -> Result<(), JsValue> {
        let v = tx_cbor.to_vec();
        self.map_mut(
            |w| { w.set_last_send_tx_cbor(Some(v.clone())); Ok(()) },
            |w| { w.set_last_send_tx_cbor(Some(v.clone())); Ok(()) },
        )?
        .map_err(sdk_to_js)?;
        self.map(|w| w.save(), |w| w.save())?.map_err(sdk_to_js)
    }

    /// YPX-022 (repurposed): whether a send's tx is cached (→ the "Recall a
    /// payment" affordance can target it). Only a send stashed from THIS
    /// wallet file is recallable — the recall must carry the completed
    /// send's exact signed tx.
    #[wasm_bindgen(getter, js_name = hasRecallableSend)]
    pub fn has_recallable_send(&self) -> bool {
        self.map(
            |w| w.last_send_tx_cbor().is_some(),
            |w| w.last_send_tx_cbor().is_some(),
        )
        .unwrap_or(false)
    }

    /// YPX-022 RECALL (repurposed) — **fund phase** (async, network). Opens
    /// the recall RESERVATION at Nabla FIRST (consume-once, §2.2.1 — refused
    /// with a legible reason unless the send is completion-registered,
    /// NotRedeemed, and aged into the recall window; the cheque STAYS
    /// redeemable and a racing redeem WINS until the witnessed self-send
    /// commits at hibernation-entry), then drives the witnessed
    /// `kind=Recall` self-send with the Nabla-stamped attestation (amount
    /// pinned to the retracted payment's). No
    /// debit — the later redeem of the recall cheque is the only balance
    /// write. Two-phase: pass the resolved outcome to
    /// [`Wallet::commit_recall`]. Completion = redeem the recall self-cheque
    /// after the hibernation window (standard redeem path) +
    /// [`Wallet::clear_hibernation`] + [`Wallet::mark_recall_completed_js`],
    /// exactly like HAL §2 finish-recovery.
    #[wasm_bindgen(js_name = recallFund)]
    pub fn recall_fund(
        &self,
        transport: JsValue,
        params: JsValue,
        progress: JsValue,
    ) -> Result<js_sys::Promise, JsValue> {
        let recall_tx = self
            .map(
                |w| w.last_send_tx_cbor().map(|b| b.to_vec()),
                |w| w.last_send_tx_cbor().map(|b| b.to_vec()),
            )?
            .ok_or_else(|| {
                JsValue::from_str(
                    "recallFund: no completed send is stashed in this wallet — \
                     only a payment sent from this wallet can be recalled (the \
                     recall carries the completed send's own signed transaction)",
                )
            })?;
        let inp = self.map(|w| recall_inputs(w), |w| recall_inputs(w))??;
        self.heal_promise_for_kind(
            transport, params, progress,
            axiom_core_logic::types::TxKind::Recall, inp, "recallFund",
            Some(recall_tx),
        )
    }

    /// YPX-022 **commit phase** for a recall (sync, local): persists the
    /// recall bookkeeping row (§2 "Record the recall", REQUIRED) and applies
    /// the witnessed outcome — which stamps the recall hibernation window
    /// the produced state carries. CLARA is never cleared by a recall.
    #[wasm_bindgen(js_name = commitRecall)]
    #[allow(clippy::too_many_arguments)]
    pub fn commit_recall(
        &mut self,
        produced_state_id: &[u8],
        new_balance: u64,
        new_wallet_seq: u64,
        receipt_cbor: &[u8],
        fact_chain_cbor: &[u8],
        hibernation_until: u64,
        recalled_txid: &[u8],
        recalled_state_id: &[u8],
        recall_amount: u64,
        recall_tick: u64,
    ) -> Result<(), JsValue> {
        let txid: [u8; 32] = recalled_txid
            .try_into()
            .map_err(|_| JsValue::from_str("commitRecall: recalled_txid not 32 bytes"))?;
        let state: [u8; 32] = recalled_state_id
            .try_into()
            .map_err(|_| JsValue::from_str("commitRecall: recalled_state_id not 32 bytes"))?;
        let record = axiom_sdk_core::wallet::RecallRecord {
            recalled_txid: txid,
            recalled_state_id: state,
            amount: recall_amount,
            recall_tick,
            recall_cheque_id: None, // filled at the recall cheque's self-redeem
        };
        self.map_mut(
            |w| { w.add_recall_record(record.clone()); Ok(()) },
            |w| { w.add_recall_record(record.clone()); Ok(()) },
        )?
        .map_err(sdk_to_js)?;
        // commit_heal persists (save) — the record rides the same save.
        self.commit_heal(
            produced_state_id, new_balance, new_wallet_seq,
            receipt_cbor, fact_chain_cbor,
            false, // recall never clears CLARA
            hibernation_until,
        )
    }

    /// YPX-022: the wallet's recall bookkeeping rows, for the UI/audit —
    /// `[{recalledTxidHex, amount, recallTick, recallChequeId|null}]`.
    #[wasm_bindgen(js_name = recallRecords)]
    pub fn recall_records_js(&self) -> Result<JsValue, JsValue> {
        let rows = self.map(
            |w| w.recall_records().to_vec(),
            |w| w.recall_records().to_vec(),
        )?;
        let arr = js_sys::Array::new();
        for r in rows {
            let obj = js_sys::Object::new();
            let set = |k: &str, v: &JsValue| {
                let _ = js_sys::Reflect::set(&obj, &JsValue::from_str(k), v);
            };
            set("recalledTxidHex", &JsValue::from_str(&hex::encode(r.recalled_txid)));
            set("amount", &JsValue::from(r.amount));
            set("recallTick", &JsValue::from(r.recall_tick));
            match &r.recall_cheque_id {
                Some(id) => set("recallChequeId", &JsValue::from_str(id)),
                None => set("recallChequeId", &JsValue::NULL),
            }
            arr.push(&obj);
        }
        Ok(arr.into())
    }

    /// YPX-022: fill `recall_cheque_id` on the recall record after the
    /// recall cheque's completion redeem (the webclient calls this alongside
    /// `clearHibernation` on the finish-reclaim leg — the wasm redeem path
    /// doesn't fill it implicitly the way native `redeem.rs` does). Returns
    /// `true` when a matching in-flight recall row was updated.
    #[wasm_bindgen(js_name = markRecallCompleted)]
    pub fn mark_recall_completed_js(
        &mut self,
        recalled_txid_hex: &str,
        cheque_id: &str,
    ) -> Result<bool, JsValue> {
        let txid: [u8; 32] = hex::decode(recalled_txid_hex)
            .ok()
            .and_then(|b| b.as_slice().try_into().ok())
            .ok_or_else(|| JsValue::from_str("markRecallCompleted: txid must be 32-byte hex"))?;
        let cid = cheque_id.to_string();
        let updated = self.map_mut(
            |w| Ok(w.mark_recall_completed(&txid, &cid)),
            |w| Ok(w.mark_recall_completed(&txid, &cid)),
        )?
        .map_err(sdk_to_js)?;
        if updated {
            self.map(|w| w.save(), |w| w.save())?.map_err(sdk_to_js)?;
        }
        Ok(updated)
    }

    /// Shared heal/HAL/burn fund body. The caller computes the inputs
    /// (`heal_inputs` / `hal_inputs` / `burn_inputs`) and passes them in, so
    /// the same machinery drives heal, HAL re-anchor, and explicit scar-burn
    /// without `heal_inputs` having to conflate them (de-orchestration —
    /// AXIOM_DESIGN_SelfTransactions.md). `kind` is the on-wire TX kind; burn
    /// rides `Heal` with `burn_target` set in `inp`.
    fn heal_promise_for_kind(
        &self,
        transport: JsValue,
        params: JsValue,
        progress: JsValue,
        kind: axiom_core_logic::types::TxKind,
        inp: HealInputs,
        label: &str,
        // YPX-022: the failed send's serde-CBOR on a kind=Recall round
        // (threads to HealConfig.recall_send_tx_cbor); None otherwise.
        recall_tx_cbor: Option<Vec<u8>>,
    ) -> Result<js_sys::Promise, JsValue> {
        let p: RedeemParams = serde_wasm_bindgen::from_value(params)
            .map_err(|e| JsValue::from_str(&format!("{label}: bad params: {e}")))?;
        if p.k == 0 || p.validators.len() < p.k {
            return Err(JsValue::from_str(&format!("{label}: fewer validators than k")));
        }
        let mut validators = Vec::with_capacity(p.validators.len());
        for v in &p.validators {
            let id: [u8; 32] = hex::decode(&v.validator_id)
                .ok()
                .and_then(|b| b.as_slice().try_into().ok())
                .ok_or_else(|| JsValue::from_str("validatorId must be 32-byte hex"))?;
            validators.push(HealValidator { validator_id: id, email: v.email.clone() });
        }
        let core_id = avm::core_id().map_err(|e| JsValue::from_str(&e))?;

        let cfg = HealConfig {
            private_key: inp.private_key,
            public_key: inp.public_key,
            address: inp.address,
            consumed_state_id: inp.consumed_state_id,
            wallet_seq: inp.wallet_seq,
            cl1_balance: inp.cl1_balance,
            amount: inp.amount,
            reference: inp.reference,
            burn_target: inp.burn_target,
            kind,
            cl1_hibernation_until: inp.cl1_hibernation_until,
            core_id,
            last_receipt_cbor: inp.last_receipt_cbor,
            fact_chain_cbor: inp.fact_chain_cbor,
            validators,
            k: p.k,
            blacklist: inp.blacklist,
            nabla_tcp_addresses: p.nabla_tcp_addresses,
            inbox_new: p.inbox_new,
            inbox_cur: p.inbox_cur,
            poll_interval_ms: p.poll_interval_ms,
            poll_max_rounds: p.poll_max_rounds,
            is_tx_heal: inp.is_tx_heal,
            // YPX-021 §8.5: Core's recovery gate REQUIRES a verified-healthy
            // OODS reading on heal / HAL / recall (None ⇒ unconditional
            // OodsUnhealthyRetry — live-gate bug #2). Mirror of native
            // recovery_oods (sdk/client/src/heal.rs).
            oods_attestation: self.map(
                |w| w.last_oods_attestation().and_then(|b| ciborium::from_reader(b).ok()),
                |w| w.last_oods_attestation().and_then(|b| ciborium::from_reader(b).ok()),
            )?,
            recall_send_tx_cbor: recall_tx_cbor,
        };

        match self.inner.as_ref() {
            Some(WalletInner::Mem(w)) => Ok(spawn_heal(cfg, w.storage_ref().clone(), transport, progress)),
            Some(WalletInner::Js(w)) => Ok(spawn_heal(cfg, w.storage_ref().clone(), transport, progress)),
            None => Err(JsValue::from_str("wallet already closed")),
        }
    }

    /// Heal **commit phase** (sync, local). Applies a [`Wallet::heal_fund`]
    /// outcome and clears CLARA state when `clear_clara` (TX_HEAL), then
    /// persists.
    #[wasm_bindgen(js_name = commitHeal)]
    pub fn commit_heal(
        &mut self,
        produced_state_id: &[u8],
        new_balance: u64,
        new_wallet_seq: u64,
        receipt_cbor: &[u8],
        fact_chain_cbor: &[u8],
        clear_clara: bool,
        // YPX-020: the produced state's hibernation deadline (from the heal /
        // HAL outcome). A HAL re-anchor stamps it; every other kind clears to
        // 0. The next send replays this in `current_state` so §15 re-derives
        // the witnessed hash and CL2 rejects WalletHibernating until the
        // deadline passes (or a HalComplete clears it). Mirrors the native
        // imperative path's `wallet.set_hibernation_until` on commit.
        hibernation_until: u64,
    ) -> Result<(), JsValue> {
        self.map_mut(
            |w| {
                w.commit_protocol_transition(
                    produced_state_id.to_vec(),
                    new_balance,
                    new_wallet_seq,
                    Some(receipt_cbor.to_vec()),
                    Some(fact_chain_cbor.to_vec()),
                )?;
                if clear_clara {
                    w.clear_clara_state();
                }
                w.set_hibernation_until(hibernation_until);
                Ok(())
            },
            |w| {
                w.commit_protocol_transition(
                    produced_state_id.to_vec(),
                    new_balance,
                    new_wallet_seq,
                    Some(receipt_cbor.to_vec()),
                    Some(fact_chain_cbor.to_vec()),
                )?;
                if clear_clara {
                    w.clear_clara_state();
                }
                w.set_hibernation_until(hibernation_until);
                Ok(())
            },
        )?
        .map_err(sdk_to_js)?;
        self.map(|w| w.save(), |w| w.save())?.map_err(sdk_to_js)
    }
}

/// Mode + state for a heal round, extracted from the wallet.
struct HealInputs {
    private_key: Vec<u8>,
    public_key: Vec<u8>,
    address: String,
    consumed_state_id: [u8; 32],
    wallet_seq: u64,
    cl1_balance: u64,
    amount: u64,
    reference: String,
    burn_target: Option<[u8; 32]>,
    is_tx_heal: bool,
    last_receipt_cbor: Option<Vec<u8>>,
    fact_chain_cbor: Option<Vec<u8>>,
    blacklist: Vec<[u8; 32]>,
    cl1_hibernation_until: u64,
}

fn heal_inputs<S: Storage, P: Platform>(w: &CoreWallet<S, P>) -> Result<HealInputs, JsValue> {
    let address = w.address().map_err(sdk_to_js)?;
    let hib = w.hibernation_until();
    let base = |consumed: [u8; 32]| -> HealInputs {
        HealInputs {
            private_key: w.private_key().to_vec(),
            public_key: w.public_key().to_vec(),
            address: address.clone(),
            consumed_state_id: consumed,
            wallet_seq: 0,
            cl1_balance: 0,
            amount: 0,
            reference: String::new(),
            burn_target: None,
            is_tx_heal: false,
            last_receipt_cbor: w.last_receipt().map(|b| b.to_vec()),
            fact_chain_cbor: w.fact_chain().map(|b| b.to_vec()),
            blacklist: w.poisoned_committers().to_vec(),
            cl1_hibernation_until: hib,
        }
    };
    let garbage = w.garbage_state_ids();
    if !garbage.is_empty() {
        // TX_HEAL: re-anchor the poisoned state.
        let consumed: [u8; 32] = garbage[0]
            .as_slice()
            .try_into()
            .map_err(|_| JsValue::from_str("healFund: poisoned state_id not 32 bytes"))?;
        let mut h = base(consumed);
        h.wallet_seq = w.poisoned_wallet_seq().unwrap_or(w.wallet_seq()) + 1;
        h.cl1_balance = w.poisoned_balance().unwrap_or(w.balance());
        h.amount = axiom_sdk_core::constants::DUST_THRESHOLD;
        h.reference = "heal".into();
        h.is_tx_heal = true;
        Ok(h)
    } else {
        // DE-ORCHESTRATION (AXIOM_DESIGN_SelfTransactions.md): heal NO LONGER
        // auto-burns scarred links. Burning DESTROYS value and must be an
        // explicit, user-decided action — it lives in `burn_inputs` /
        // `burnScarsFund` now. Heal only re-anchors a poisoned (garbage) state.
        Err(JsValue::from_str(
            "healFund: nothing to heal (no poisoned state). Scarred links are burned \
             explicitly via burnScarsFund — heal no longer auto-burns.",
        ))
    }
}

/// Inputs for an EXPLICIT scar-burn — the de-orchestrated counterpart that
/// `heal_inputs` used to carry implicitly. Resolves the first scarred FACT
/// link into a kind=Heal self-send with `burn_target` set + `amount` = the
/// scar amount (value DESTROYED). Errors when there is nothing to burn.
/// Burns ONE scar per call; the caller re-invokes while scars remain.
fn burn_inputs<S: Storage, P: Platform>(w: &CoreWallet<S, P>) -> Result<HealInputs, JsValue> {
    let address = w.address().map_err(sdk_to_js)?;
    let (tx_id, amount) = w
        .list_scars()
        .into_iter()
        .next()
        .ok_or_else(|| JsValue::from_str("burnScarsFund: no scarred links to burn"))?;
    let consumed: [u8; 32] = w
        .state_id()
        .try_into()
        .map_err(|_| JsValue::from_str("burnScarsFund: state_id not 32 bytes"))?;
    Ok(HealInputs {
        private_key: w.private_key().to_vec(),
        public_key: w.public_key().to_vec(),
        address,
        consumed_state_id: consumed,
        wallet_seq: w.wallet_seq() + 1,
        cl1_balance: w.balance(),
        amount,
        reference: "scar_burn".into(),
        burn_target: Some(tx_id),
        is_tx_heal: false,
        last_receipt_cbor: w.last_receipt().map(|b| b.to_vec()),
        fact_chain_cbor: w.fact_chain().map(|b| b.to_vec()),
        blacklist: w.poisoned_committers().to_vec(),
        cl1_hibernation_until: w.hibernation_until(),
    })
}

/// YPX-020: build the inputs for a HAL re-anchor / complete self-send.
///
/// Unlike [`heal_inputs`] (which targets a poisoned state or a scar), HAL
/// re-anchors the wallet's CURRENT state — it's the recovery path for a
/// HEALTHY wallet whose prior witnesses are unreachable. `consumed` is the
/// live state_id, `wallet_seq` advances from the live seq, the amount is a
/// DUST self-send, and `cl1_hibernation_until` replays the wallet's current
/// lock (0 for a first re-anchor; the stored lock for a completion, which
/// Core CL2 requires to be non-zero). Mirrors the native imperative
/// `do_clara_heal` input selection for the HAL kinds.
fn hal_inputs<S: Storage, P: Platform>(
    w: &CoreWallet<S, P>,
    kind: &axiom_core_logic::types::TxKind,
) -> Result<HealInputs, JsValue> {
    use axiom_core_logic::types::TxKind;
    let address = w.address().map_err(sdk_to_js)?;
    let consumed: [u8; 32] = w
        .state_id()
        .try_into()
        .map_err(|_| JsValue::from_str("halFund: state_id not 32 bytes"))?;
    let reference = match kind {
        TxKind::HalReanchor => "hal-reanchor",
        _ => return Err(JsValue::from_str("hal_inputs: non-HAL kind")),
    };
    Ok(HealInputs {
        private_key: w.private_key().to_vec(),
        public_key: w.public_key().to_vec(),
        address,
        consumed_state_id: consumed,
        wallet_seq: w.wallet_seq() + 1,
        cl1_balance: w.balance(),
        amount: axiom_sdk_core::constants::DUST_THRESHOLD,
        reference: reference.into(),
        burn_target: None,
        is_tx_heal: false, // HAL never clears CLARA (it's a healthy-wallet path)
        last_receipt_cbor: w.last_receipt().map(|b| b.to_vec()),
        fact_chain_cbor: w.fact_chain().map(|b| b.to_vec()),
        blacklist: w.poisoned_committers().to_vec(),
        cl1_hibernation_until: w.hibernation_until(),
    })
}

/// YPX-022: inputs for a RECALL self-send. Like HAL it consumes the
/// wallet's CURRENT state forward (the failed send already debited; the
/// recall re-credits via its cheque's later redeem), but under NORMAL
/// S-ABR overlap — the failed tx's own witnesses verify the sub-quorum
/// they recorded. `amount` is a placeholder: the machine overrides it with
/// the Nabla attestation's pinned amount before building the tx (Core CL2
/// requires `tx.amount == att.amount`). Mirrors the native `do_clara_heal`
/// input selection for `TxKind::Recall`.
fn recall_inputs<S: Storage, P: Platform>(w: &CoreWallet<S, P>) -> Result<HealInputs, JsValue> {
    let address = w.address().map_err(sdk_to_js)?;
    let consumed: [u8; 32] = w
        .state_id()
        .try_into()
        .map_err(|_| JsValue::from_str("recallFund: state_id not 32 bytes"))?;
    Ok(HealInputs {
        private_key: w.private_key().to_vec(),
        public_key: w.public_key().to_vec(),
        address,
        consumed_state_id: consumed,
        wallet_seq: w.wallet_seq() + 1,
        cl1_balance: w.balance(),
        amount: 0, // overridden by the machine with the attestation's pin
        reference: "recall".into(),
        burn_target: None,
        is_tx_heal: false, // recall never clears CLARA
        last_receipt_cbor: w.last_receipt().map(|b| b.to_vec()),
        fact_chain_cbor: w.fact_chain().map(|b| b.to_vec()),
        blacklist: w.poisoned_committers().to_vec(),
        cl1_hibernation_until: w.hibernation_until(),
    })
}

fn spawn_heal<S: Storage + 'static>(
    cfg: HealConfig,
    storage: S,
    transport: JsValue,
    progress: JsValue,
) -> js_sys::Promise {
    let on_step = progress.dyn_into::<js_sys::Function>().ok();
    wasm_bindgen_futures::future_to_promise(async move {
        let t = JsAsyncTransport::new(transport);
        let platform = WebPlatform::new();
        let mut machine = HealMachine::new(cfg);
        let outcome = run_async_full(&mut machine, &storage, &t, &platform, on_step)
            .await
            .map_err(sdk_to_js)?;
        Ok(heal_outcome_to_js(&outcome))
    })
}

fn heal_outcome_to_js(o: &HealOutcome) -> JsValue {
    let obj = js_sys::Object::new();
    let set = |k: &str, v: &JsValue| {
        let _ = js_sys::Reflect::set(&obj, &JsValue::from_str(k), v);
    };
    set("txidHex", &JsValue::from_str(&hex::encode(&o.txid)));
    set("producedStateIdHex", &JsValue::from_str(&hex::encode(&o.produced_state_id)));
    set("newBalance", &JsValue::from(o.new_balance));
    set("newWalletSeq", &JsValue::from(o.new_wallet_seq));
    let r = js_sys::Uint8Array::new_with_length(o.receipt_cbor.len() as u32);
    r.copy_from(&o.receipt_cbor);
    set("receiptCbor", &r);
    let fc = js_sys::Uint8Array::new_with_length(o.fact_chain_cbor.len() as u32);
    fc.copy_from(&o.fact_chain_cbor);
    set("factChainCbor", &fc);
    set("registered", &JsValue::from_bool(o.registered));
    set("clearClara", &JsValue::from_bool(o.clear_clara));
    // YPX-020/022: the hibernation deadline to write on commit (HAL re-anchor
    // and recall stamp it, every other kind clears to 0). JS passes it back
    // to commitHeal / commitRecall.
    set("hibernationUntil", &JsValue::from(o.hibernation_until));
    // YPX-022: the recall bookkeeping fields (kind=Recall only) — JS passes
    // them to commitRecall, which persists the wallet's recall record.
    if let Some(rc) = &o.recall {
        set("recalledTxidHex", &JsValue::from_str(&hex::encode(rc.recalled_txid)));
        set("recalledStateIdHex", &JsValue::from_str(&hex::encode(rc.recalled_state_id)));
        set("recallAmount", &JsValue::from(rc.amount));
        set("recallTick", &JsValue::from(rc.recall_tick));
    }
    set_oods_on(&obj, &o.oods_attestation_cbor);
    obj.into()
}

/// Sender-side inputs for a send round, extracted from the wallet.
struct SendInputs {
    private_key: Vec<u8>,
    public_key: Vec<u8>,
    sender_address: String,
    current_balance: u64,
    current_wallet_seq: u64,
    current_state_id: [u8; 32],
    last_receipt_cbor: Option<Vec<u8>>,
    fact_chain_cbor: Option<Vec<u8>>,
    blacklist: Vec<[u8; 32]>,
}

fn send_inputs<S: Storage, P: Platform>(w: &CoreWallet<S, P>) -> Result<SendInputs, JsValue> {
    let current_state_id: [u8; 32] = w
        .state_id()
        .try_into()
        .map_err(|_| JsValue::from_str("sendFund: state_id not 32 bytes"))?;
    let sender_address = w.address().map_err(sdk_to_js)?;
    Ok(SendInputs {
        private_key: w.private_key().to_vec(),
        public_key: w.public_key().to_vec(),
        sender_address,
        current_balance: w.balance(),
        current_wallet_seq: w.wallet_seq(),
        current_state_id,
        last_receipt_cbor: w.last_receipt().map(|b| b.to_vec()),
        fact_chain_cbor: w.fact_chain().map(|b| b.to_vec()),
        blacklist: w.poisoned_committers().to_vec(),
    })
}

/// `{wallet_dir}/pending_round/current.cbor` — the single-flight resumable
/// send round record (mirror of the native `pending_round_path`).
fn pending_round_path(dir: &str) -> String {
    format!("{}/pending_round/current.cbor", dir)
}

/// YPX-001 §1.5.1 — the scar-consent PAUSED send record. Same path + bytes as
/// the native SDK writes (`sdk-core::machines::pending_scar`), so a wallet
/// directory is portable between the browser and the desktop client.
fn scar_pending_path(dir: &str) -> String {
    format!("{}/scar_pending/current.cbor", dir)
}

/// Run a [`SendMachine`] to completion in a `'static` future.
///
/// Also enforces the resumable-round DISCARD guards around the run (the machine
/// only ever WRITES the round, on a per-hop timeout):
/// - **Success** → the round completed / is moot → remove the file.
/// - **`NetworkTimeout`** → the machine just persisted a resumable round → KEEP
///   it (this is the machine's ONLY retryable error).
/// - **Any other error** → a validator VERDICT / fatal → discard (a resume must
///   never replay a cached rejection).
///
/// Drives both a fresh `sendFund` (`resume = None`) and a `resumeSend`
/// (`resume = Some`) — the discard rule is identical either way.
fn spawn_send<S: Storage + 'static>(
    cfg: SendConfig,
    storage: S,
    transport: JsValue,
    progress: JsValue,
) -> js_sys::Promise {
    let on_step = progress.dyn_into::<js_sys::Function>().ok();
    let pr_path = cfg.pending_round_path.clone();
    wasm_bindgen_futures::future_to_promise(async move {
        let t = JsAsyncTransport::new(transport);
        let platform = WebPlatform::new();
        let mut machine = SendMachine::new(cfg);
        let result = run_async_full(&mut machine, &storage, &t, &platform, on_step).await;
        // YPX-022 RECALL: surface the built tx's serde-CBOR on BOTH paths —
        // a FAILED (sub-quorum) send is exactly what recall reclaims, so the
        // rejection carries `sendTxCbor` too (as a property on the Error).
        // JS stashes it via `wallet.stashLastSendTx()`, mirroring the native
        // capture at sdk/client/src/send.rs.
        let tx_cbor = machine.built_tx_cbor();
        match result {
            Ok(outcome) => {
                // Round complete (fresh: nothing was persisted; resume: the
                // resumed round is now moot) → discard.
                let _ = storage.remove(&pr_path);
                let obj = send_outcome_to_js(&outcome);
                if let Some(b) = &tx_cbor {
                    let arr = js_sys::Uint8Array::new_with_length(b.len() as u32);
                    arr.copy_from(b);
                    let _ = js_sys::Reflect::set(&obj, &JsValue::from_str("sendTxCbor"), &arr);
                }
                Ok(obj)
            }
            Err(e) => {
                // Verdict-discard: only a resumable NetworkTimeout keeps the
                // persisted round; every other error discards it.
                if e.code != ErrorCode::NetworkTimeout {
                    let _ = storage.remove(&pr_path);
                }
                let err = sdk_to_js(e);
                if let Some(b) = &tx_cbor {
                    let arr = js_sys::Uint8Array::new_with_length(b.len() as u32);
                    arr.copy_from(b);
                    let _ = js_sys::Reflect::set(&err, &JsValue::from_str("sendTxCbor"), &arr);
                }
                Err(err)
            }
        }
    })
}

/// `SendOutcome` → plain JS object for the send→commit handoff.
fn send_outcome_to_js(o: &SendOutcome) -> JsValue {
    let obj = js_sys::Object::new();
    let set = |k: &str, v: &JsValue| {
        let _ = js_sys::Reflect::set(&obj, &JsValue::from_str(k), v);
    };
    set("txidHex", &JsValue::from_str(&hex::encode(&o.txid)));
    set("producedStateIdHex", &JsValue::from_str(&hex::encode(&o.produced_state_id)));
    set("newBalance", &JsValue::from(o.new_balance));
    set("newWalletSeq", &JsValue::from(o.new_wallet_seq));
    let r = js_sys::Uint8Array::new_with_length(o.receipt_cbor.len() as u32);
    r.copy_from(&o.receipt_cbor);
    set("receiptCbor", &r);
    let fc = js_sys::Uint8Array::new_with_length(o.fact_chain_cbor.len() as u32);
    fc.copy_from(&o.fact_chain_cbor);
    set("factChainCbor", &fc);
    set("registered", &JsValue::from_bool(o.registered));
    set_oods_on(&obj, &o.oods_attestation_cbor);
    obj.into()
}

/// Receiver-side inputs for a redeem round, extracted from the wallet +
/// the stored cheque bundle. Generic over the wallet's Storage/Platform.
struct RedeemInputs {
    private_key: Vec<u8>,
    public_key: Vec<u8>,
    address: String,
    current_balance: u64,
    current_wallet_seq: u64,
    current_state_id: [u8; 32],
    receiver_fact_chain_cbor: Option<Vec<u8>>,
    is_dev_class: bool,
    bundle_cbor: Vec<u8>,
    txid: [u8; 32],
    amount: u64,
}

fn redeem_inputs<S: Storage, P: Platform>(
    w: &CoreWallet<S, P>,
    safe_id: &str,
) -> Result<RedeemInputs, JsValue> {
    let bundle_path = format!("{}/cheques/{}.cbor", w.dir(), safe_id);
    let bytes = w
        .storage_ref()
        .read(&bundle_path)
        .map_err(sdk_to_js)?
        .ok_or_else(|| JsValue::from_str("redeemFund: cheque bundle not found"))?;
    let (mut bundle_cbor, txid, amount) = axiom_sdk_core::recv::assemble_redeem_bundle(&bytes)
        .ok_or_else(|| JsValue::from_str("redeemFund: malformed cheque bundle"))?;
    // SEC-02 self-redeem blessing splice (mirror of native redeem.rs source-3).
    // For a self-send cheque (genesis claim / TX_HEAL) feed the wallet's
    // blessed fact_chain so Core CL5's genesis-mint gate doesn't reject with
    // GenesisNablaBlessingMissing. No-op for a normal (non-self) redeem.
    if let Some(spliced) = splice_self_redeem_blessing(w, &bundle_cbor) {
        bundle_cbor = spliced;
    }
    let current_state_id: [u8; 32] = w
        .state_id()
        .try_into()
        .map_err(|_| JsValue::from_str("redeemFund: state_id not 32 bytes"))?;
    Ok(RedeemInputs {
        private_key: w.private_key().to_vec(),
        public_key: w.public_key().to_vec(),
        address: w.address().map_err(sdk_to_js)?,
        current_balance: w.balance(),
        current_wallet_seq: w.wallet_seq(),
        current_state_id,
        receiver_fact_chain_cbor: w.fact_chain().map(|b| b.to_vec()),
        is_dev_class: w.is_dev_class(),
        bundle_cbor,
        txid,
        amount,
    })
}

/// SEC-02 self-redeem blessing splice — the WASM mirror of native
/// `redeem.rs` source-3 (`sdk/client/src/redeem.rs`).
///
/// A self-send cheque (genesis claim / TX_HEAL — `sender_wallet_pk` == our own
/// pk) embeds the WITNESS-TIME, still-scarred send link. The Nabla blessing
/// (`NablaConfirmation`) is attached to the WALLET's chain only AFTER the
/// witness round (register → fact-confirm), never back into the already-sent
/// cheque. Core CL5's genesis-mint gate verifies the SENDER chain and rejects
/// an un-blessed one with `GenesisNablaBlessingMissing` — so for a self-redeem
/// we feed the wallet's blessed chain (same links / sender_anchor / continuity,
/// only with the blessing present). `sender_fact_chain` is unsigned "money
/// provenance" (not covered by the cheque commitment — types.rs §1.6), so
/// replacing it is sound; native does the identical swap.
///
/// Returns a re-encoded bundle, or `None` to leave it unchanged (not a
/// self-send, or no stored chain — a normal receive keeps the sender's chain).
fn splice_self_redeem_blessing<S: Storage, P: Platform>(
    w: &CoreWallet<S, P>,
    bundle_cbor: &[u8],
) -> Option<Vec<u8>> {
    use axiom_core_logic::types::{ChequeBundle, FactChain};
    let mut bundle: ChequeBundle = ciborium::de::from_reader(bundle_cbor).ok()?;
    let my_pk: [u8; 32] = w.public_key().try_into().ok()?;
    let is_self = bundle.cheques.iter().any(|c| c.sender_wallet_pk == Some(my_pk));
    if !is_self {
        return None;
    }
    let blessed: FactChain = ciborium::de::from_reader(w.fact_chain()?).ok()?;
    for c in bundle.cheques.iter_mut() {
        c.sender_fact_chain = Some(blessed.clone());
    }
    bundle.fact_chain = Some(blessed);
    let mut buf = Vec::new();
    ciborium::into_writer(&bundle, &mut buf).ok()?;
    Some(buf)
}

/// Run a [`RedeemMachine`] to completion in a `'static` future.
fn spawn_redeem<S: Storage + 'static>(
    cfg: RedeemConfig,
    storage: S,
    transport: JsValue,
    progress: JsValue,
) -> js_sys::Promise {
    let on_step = progress.dyn_into::<js_sys::Function>().ok();
    wasm_bindgen_futures::future_to_promise(async move {
        let t = JsAsyncTransport::new(transport);
        let platform = WebPlatform::new();
        let mut machine = RedeemMachine::new(cfg);
        let outcome = run_async_full(&mut machine, &storage, &t, &platform, on_step)
            .await
            .map_err(sdk_to_js)?;
        Ok(redeem_outcome_to_js(&outcome))
    })
}

/// `RedeemOutcome` → plain JS object for the redeem→commit handoff.

/// YPX-021 §8.2: attach the RegisterAck's OODS reading (when captured) to an
/// outcome object as `oodsAttestationCbor` — genesis.js stashes it via
/// `wallet.stashOodsAttestation` so the NEXT op (esp. a recovery, which Core
/// REQUIRES a healthy reading for) carries it.
fn set_oods_on(obj: &js_sys::Object, oods: &Option<Vec<u8>>) {
    if let Some(b) = oods {
        let arr = js_sys::Uint8Array::new_with_length(b.len() as u32);
        arr.copy_from(b);
        let _ = js_sys::Reflect::set(obj, &JsValue::from_str("oodsAttestationCbor"), &arr);
    }
}

fn redeem_outcome_to_js(o: &RedeemOutcome) -> JsValue {
    let obj = js_sys::Object::new();
    let set = |k: &str, v: &JsValue| {
        let _ = js_sys::Reflect::set(&obj, &JsValue::from_str(k), v);
    };
    set(
        "producedStateIdHex",
        &JsValue::from_str(&hex::encode(&o.produced_state_id)),
    );
    // u64 → BigInt so they round-trip back into commitRedeem's u64 params.
    set("newBalance", &JsValue::from(o.new_balance));
    set("newWalletSeq", &JsValue::from(o.new_wallet_seq));
    let r = js_sys::Uint8Array::new_with_length(o.receipt_cbor.len() as u32);
    r.copy_from(&o.receipt_cbor);
    set("receiptCbor", &r);
    let fc = js_sys::Uint8Array::new_with_length(o.fact_chain_cbor.len() as u32);
    fc.copy_from(&o.fact_chain_cbor);
    set("factChainCbor", &fc);
    set("registered", &JsValue::from_bool(o.registered));
    // Per-validator receiver-pays fee split → the UI shows where the fee went.
    let fb: Vec<FeeShareView> = o
        .fee_breakdown
        .iter()
        .map(|f| FeeShareView { validator_id_hex: hex::encode(f.validator_id), amount: f.amount })
        .collect();
    if let Ok(v) = serde_wasm_bindgen::to_value(&fb) {
        set("feeBreakdown", &v);
    }
    set_oods_on(&obj, &o.oods_attestation_cbor);
    obj.into()
}

/// Run a [`GenesisClaimMachine`] to completion in a `'static` future and
/// serialize the outcome. Generic over the (owned) storage handle.
fn spawn_genesis<S: Storage + 'static>(
    cfg: GenesisClaimConfig,
    storage: S,
    transport: JsValue,
    progress: JsValue,
) -> js_sys::Promise {
    let on_step = progress.dyn_into::<js_sys::Function>().ok();
    wasm_bindgen_futures::future_to_promise(async move {
        let t = JsAsyncTransport::new(transport);
        let platform = WebPlatform::new();
        let mut machine = GenesisClaimMachine::new(cfg);
        let outcome = run_async_full(&mut machine, &storage, &t, &platform, on_step)
            .await
            .map_err(sdk_to_js)?;
        Ok(genesis_outcome_to_js(&outcome))
    })
}

/// `GenesisFundOutcome` → plain JS object for the fund→commit handoff.
fn genesis_outcome_to_js(o: &GenesisFundOutcome) -> JsValue {
    let obj = js_sys::Object::new();
    let set = |k: &str, v: &JsValue| {
        let _ = js_sys::Reflect::set(&obj, &JsValue::from_str(k), v);
    };
    set("txidHex", &JsValue::from_str(&hex::encode(&o.txid)));
    set(
        "producedStateIdHex",
        &JsValue::from_str(&hex::encode(&o.produced_state_id)),
    );
    let r = js_sys::Uint8Array::new_with_length(o.receipt_cbor.len() as u32);
    r.copy_from(&o.receipt_cbor);
    set("receiptCbor", &r);
    let fc = js_sys::Uint8Array::new_with_length(o.fact_chain_cbor.len() as u32);
    fc.copy_from(&o.fact_chain_cbor);
    set("factChainCbor", &fc);
    set("witnessCount", &JsValue::from_f64(o.witness_count as f64));
    set_oods_on(&obj, &o.oods_attestation_cbor);
    set("registered", &JsValue::from_bool(o.registered));
    obj.into()
}

// ── Boot: Core ELF + CoreID gate ─────────────────────────────────────────

/// Load the canonical Core ELF and verify its CoreID matches the network
/// canonical. MUST be called once at startup before any send/redeem —
/// the browser analog of `axiom_sdk::setup()`.
///
/// `elf_bytes` are the bytes of `axiom-core.elf` (the JS side fetches
/// the bundled file and passes them in). Returns the CoreID hex on
/// success. Errors — refusing to run — if the ELF's CoreID does not equal
/// `CANONICAL_CORE_ID` baked into this build, because the WASM client MUST
/// execute the SAME Core as the network validators or every DMAP proof it
/// produces is rejected (docs/AXIOM_DESIGN_WasmClient.md §2).
#[wasm_bindgen(js_name = setup)]
pub fn setup(elf_bytes: &[u8]) -> Result<String, JsValue> {
    let core_id = avm::init(elf_bytes).map_err(|e| JsValue::from_str(&e))?;
    let core_id_hex = hex::encode(core_id);
    let canonical = axiom_core_logic::version::CANONICAL_CORE_ID;
    // Empty canonical = a dev build with no baked AXIOM_CANONICAL_CORE_ID;
    // the gate is a no-op there (matches `axiom_sdk` runtime behaviour).
    if !canonical.is_empty() && canonical != core_id_hex {
        return Err(JsValue::from_str(&format!(
            "CoreID mismatch: bundled ELF is {core_id_hex} but this build expects \
             canonical {canonical}. The WASM client must run the SAME Core ELF as \
             the network validators (docs/AXIOM_DESIGN_WasmClient.md §2)."
        )));
    }
    Ok(core_id_hex)
}

/// CoreID (BLAKE3 of the loaded ELF) as hex. Errors if `setup()` hasn't run.
#[wasm_bindgen(js_name = getCoreId)]
pub fn get_core_id() -> Result<String, JsValue> {
    avm::core_id().map(hex::encode).map_err(|e| JsValue::from_str(&e))
}

/// Worker entry point: run CL1 through the AVM and return the signed DMAP
/// attestation bytes (empty on Core reject). The hosting page runs this in a
/// Web Worker that has called `setup(elf)` in its own context, so the heavy
/// AVM execution never blocks the UI thread. Mirrors the in-process
/// `avm::run_cl1` the async driver falls back to.
#[wasm_bindgen(js_name = cl1Run)]
pub fn cl1_run(
    tx_json: &[u8],
    current_state_json: &[u8],
    prev_receipts: Option<Vec<u8>>,
    fact_chain: Option<Vec<u8>>,
    client_private_key: &[u8],
    now: f64,
) -> Result<Vec<u8>, JsValue> {
    let prev: Vec<&[u8]> = prev_receipts.as_deref().map(|b| alloc::vec![b]).unwrap_or_default();
    avm::run_cl1(
        tx_json,
        current_state_json,
        &prev,
        fact_chain.as_deref(),
        client_private_key,
        now as u64,
    )
    .map_err(|e| JsValue::from_str(&e))
}

/// Worker entry point for CL5 (see [`cl1_run`]).
#[wasm_bindgen(js_name = cl5Run)]
#[allow(clippy::too_many_arguments)]
pub fn cl5_run(
    receiver_pk: &[u8],
    cheque_bundle: &[u8],
    current_balance: u64,
    wallet_seq: u64,
    current_hibernation: u64, // YPX-020 — receiver's hibernation_until (JS supplies from wallet state)
    state_id: &[u8],
    cheque_claim_proof: Option<Vec<u8>>,
    txid_attestation: Option<Vec<u8>>,
    client_private_key: &[u8],
    now: f64,
    // YPX-022 §2.2.2 — the wallet's cached OODS reading (CBOR), trailing arg
    // so an un-updated caller degrades to a flagless (non-completion) redeem.
    oods_attestation: Option<Vec<u8>>,
) -> Result<Vec<u8>, JsValue> {
    let sid: [u8; 32] = state_id
        .try_into()
        .map_err(|_| JsValue::from_str("cl5Run: state_id must be 32 bytes"))?;
    avm::run_cl5(
        receiver_pk,
        cheque_bundle,
        current_balance,
        wallet_seq,
        current_hibernation,
        sid,
        cheque_claim_proof.as_deref(),
        txid_attestation.as_deref(),
        oods_attestation.as_deref(),
        client_private_key,
        now as u64,
    )
    .map_err(|e| JsValue::from_str(&e))
}

/// The CoreID this build was compiled to expect (`CANONICAL_CORE_ID`).
/// Empty string in a dev build with no baked value.
#[wasm_bindgen(js_name = canonicalCoreId)]
pub fn canonical_core_id() -> String {
    axiom_core_logic::version::CANONICAL_CORE_ID.to_string()
}

// ── Free functions ──────────────────────────────────────────────────────

/// Whole AXC → atoms. `axc(1) === 10_000_000_000n`.
#[wasm_bindgen]
pub fn axc(whole: u64) -> u64 {
    axiom_denomination::axc(whole)
}

/// Fractional AXC → atoms. `axcF(0.5) === 5_000_000_000n`.
#[wasm_bindgen(js_name = axcF)]
pub fn axc_f(amount: f64) -> u64 {
    axiom_denomination::axc_f(amount)
}

/// Atoms → AXC as floating point.
#[wasm_bindgen(js_name = toAxc)]
pub fn to_axc(atoms: u64) -> f64 {
    axiom_denomination::to_axc(atoms)
}

/// Atoms → human display ("1.5 AXC").
#[wasm_bindgen(js_name = formatAxc)]
pub fn format_axc(atoms: u64) -> String {
    axiom_denomination::format_axc(atoms)
}

/// "1.5 AXC" → atoms. Throws if the input cannot be parsed.
#[wasm_bindgen(js_name = parseAxc)]
pub fn parse_axc(s: &str) -> Result<u64, JsValue> {
    axiom_denomination::parse_axc(s).map_err(|e| JsValue::from_str(e))
}

/// Atoms → 2-decimal L$ display for a given digit_version ("100.00 L$").
/// Money-style: whole amounts drop the decimals, a non-zero amount under
/// 0.01 L$ renders "< 0.01 L$", truncated (never rounded up). dv is the
/// Console's *suggested* digit_version (read from worldline.json by the
/// front-end); AXC/atoms are invariant. Mirrors the Mac FFI
/// `format_ldollar_short`.
#[wasm_bindgen(js_name = formatLdollarShort)]
pub fn format_ldollar_short(atoms: u64, dv: u32) -> String {
    axiom_denomination::format_ldollar_2dp(atoms, dv)
}

/// Smallest unit constant.
#[wasm_bindgen(js_name = atomsPerAxc)]
pub fn atoms_per_axc() -> u64 {
    axiom_denomination::ATOMS_PER_AXC
}

/// 乖乖 (椰子口味) — the axiom-denomination canary. Returning the art proves the
/// AXC/atom converter lib is linked into this wasm; if the dep is ever severed
/// this won't compile. The web wallet shows it as an easter egg (7 taps on the
/// build chip). See the kuaikuai consolidation rule in CLAUDE.md.
#[wasm_bindgen(js_name = kuaikuaiArt)]
pub fn kuaikuai_art() -> String {
    axiom_denomination::KUAIKUAI_ART.to_string()
}

/// Extract the security level `k` from a wallet address. Returns `null` for
/// special addresses (BURN, DEED) or invalid input.
#[wasm_bindgen(js_name = walletIdExtractK)]
pub fn wallet_id_extract_k(wallet_id: &str) -> Option<usize> {
    axiom_sdk_core::wallet_id_extract_k(wallet_id)
}

/// SDK version string.
#[wasm_bindgen(js_name = sdkVersion)]
pub fn sdk_version() -> String {
    axiom_sdk_core::constants::SDK_VERSION.to_string()
}

// ── Serializable view structs ──────────────────────────────────────────

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WalletInfoView {
    name: String,
    address: String,
    addresses: Vec<(String, String)>,
    email: String,
    balance: u64,
    sdk_version: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WalletStatusView {
    balance: u64,
    balance_axc: String,
    health: String,
    scar_count: u32,
    wallet_seq: u64,
    state_id: String,
    address: String,
    pending_cheques: u32,
    last_validator_ids: Vec<String>,
    has_receipt: bool,
    has_fact_chain: bool,
    poisoned_committers: Vec<String>,
    garbage_states: u32,
    name: String,
    email: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HistoryView {
    txid: String,
    tx_type: String,
    amount: u64,
    counterparty: String,
    timestamp: u64,
    reference: String,
    fee_breakdown: Vec<FeeShareView>,
}

/// One validator's slice of a redeem's receiver-pays fee. Used both ways:
/// emitted on `redeemFund`'s outcome + `history()`, and accepted back by
/// `appendHistory`.
#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(rename_all = "camelCase")]
struct FeeShareView {
    validator_id_hex: String,
    amount: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DiagnoseActionView {
    action: String,
    reason: String,
    call: String,
    detail: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GenesisParams {
    amount: u64,
    reference: String,
    offered_fee: u64,
    validators: Vec<GenesisValidatorParam>,
    k: usize,
    inbox_new: String,
    inbox_cur: String,
    poll_interval_ms: u64,
    poll_max_rounds: u32,
    #[serde(default)]
    nabla_tcp_addresses: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GenesisValidatorParam {
    validator_id: String,
    email: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RedeemParams {
    validators: Vec<GenesisValidatorParam>,
    k: usize,
    inbox_new: String,
    inbox_cur: String,
    poll_interval_ms: u64,
    poll_max_rounds: u32,
    nabla_tcp_addresses: Vec<String>,
    /// YPX-001 §1.5.1 — the receiver's 6-digit consent passcode. When present,
    /// `sendFund` RE-INITIATES the persisted paused send: recipient / amount /
    /// reference / nonce / epoch are taken from the stored record (NOT from the
    /// JS args) so the rebuilt tx reproduces the SAME txid and the validator can
    /// match its stored entry.
    #[serde(default)]
    scar_passcode: Option<u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PendingChequeView {
    cheque_id: String,
    sender: String,
    amount: u64,
    received_at: u64,
    ready: bool,
    /// True iff this is the wallet's genesis/airdrop cheque — a self-send
    /// (sender is one of this wallet's own tier addresses) of exactly
    /// `GENESIS_CLAIM_AMOUNT` (1 AXC). Mirrors `redeem.rs::is_airdrop_replay`
    /// and the macApp's `ChequeBundleRow.is_genesis_airdrop`. The Receive UI
    /// labels it "1 AXC airdrop" instead of a generic self-sender. HAL/HEAL
    /// dust self-cheques carry a different amount → not flagged.
    is_genesis_airdrop: bool,
}

// ── Error mapping ──────────────────────────────────────────────────────

fn sdk_to_js(e: axiom_sdk_core::SdkError) -> JsValue {
    let obj = js_sys::Object::new();
    let _ = js_sys::Reflect::set(
        &obj,
        &JsValue::from_str("code"),
        &JsValue::from_str(&format!("{:?}", e.code)),
    );
    let _ = js_sys::Reflect::set(
        &obj,
        &JsValue::from_str("message"),
        &JsValue::from_str(&e.message),
    );
    let _ = js_sys::Reflect::set(
        &obj,
        &JsValue::from_str("recovery"),
        &JsValue::from_str(&format!("{:?}", e.recovery)),
    );
    if let Some(nc) = e.network_code {
        let _ = js_sys::Reflect::set(
            &obj,
            &JsValue::from_str("networkCode"),
            &JsValue::from_str(&nc),
        );
    }
    obj.into()
}

// ── VSP (Validator Status Protocol) — YPX-008 cold discovery ──────
//
// Ported 2026-06-11 from the deleted `axiom-webclient` crate. The
// browser-side codec for the free, unauthenticated validator-status
// query (YPX-008). Used at cold-start to discover validators before
// the browser wallet has a `validators.list` to read.

/// Build a framed VSP request ready to ship to a validator's VSP
/// endpoint (e.g. via the JS `transport.js` channel). Returns the
/// raw wire bytes (`[u32-BE length | CBOR body]`).
#[wasm_bindgen(js_name = buildVspRequest)]
pub fn build_vsp_request() -> Result<Vec<u8>, JsValue> {
    vsp::build_request().map_err(|e| JsValue::from_str(&e))
}

/// Parse a framed VSP response into JSON. Browser JS then re-parses
/// the JSON; the CBOR→typed→JSON round-trip keeps the FFI surface
/// stable across builds (CBOR field renames don't ripple into the
/// JS bridge).
#[wasm_bindgen(js_name = parseVspResponse)]
pub fn parse_vsp_response(response_cbor: &[u8]) -> Result<String, JsValue> {
    vsp::parse_response(response_cbor).map_err(|e| JsValue::from_str(&e))
}

// ── Send Proof (bank-grade) — offline verify + certificate, WASM-safe ────────
// The verifier + renderers live in axiom-sdk-core::send_proof (no_std). These
// free functions expose them to the webclient: verify an imported .cbor offline
// and produce a certificate PDF — no network, no wallet.

#[derive(Serialize)]
struct SendProofVerdictView {
    valid: bool,
    reason: Option<String>,
    #[serde(rename = "txidHex")]
    txid_hex: String,
    #[serde(rename = "senderWalletId")]
    sender_wallet_id: String,
    #[serde(rename = "receiverWalletId")]
    receiver_wallet_id: String,
    amount: u64,
    reference: String,
    #[serde(rename = "messageUtf8")]
    message_utf8: Option<String>,
    #[serde(rename = "coreIdHex")]
    core_id_hex: String,
    #[serde(rename = "sdidHex")]
    sdid_hex: String,
    #[serde(rename = "witnessCount")]
    witness_count: usize,
}

fn opt32(v: Option<Vec<u8>>) -> Result<Option<[u8; 32]>, JsValue> {
    match v {
        None => Ok(None),
        Some(b) => <[u8; 32]>::try_from(b.as_slice())
            .map(Some)
            .map_err(|_| JsValue::from_str("expected 32-byte CoreID/SDID")),
    }
}

/// Verify an imported Send Proof CBOR bundle offline. Returns the decoded verdict
/// object `{ valid, reason, txidHex, senderWalletId, receiverWalletId, amount,
/// reference, messageUtf8, coreIdHex, sdidHex, witnessCount }`. Pass the published
/// anchor's CoreID/SDID (32-byte Uint8Array) to pin, or `undefined` to skip.
#[wasm_bindgen(js_name = verifySendProof)]
pub fn verify_send_proof_wasm(
    proof: &[u8],
    expected_core_id: Option<Vec<u8>>,
    expected_sdid: Option<Vec<u8>>,
) -> Result<JsValue, JsValue> {
    let cid = opt32(expected_core_id)?;
    let sdid = opt32(expected_sdid)?;
    let v = axiom_sdk_core::send_proof::verify_send_proof(proof, cid, sdid)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let view = SendProofVerdictView {
        valid: v.valid,
        reason: v.reason,
        txid_hex: v.txid_hex,
        sender_wallet_id: v.sender_wallet_id,
        receiver_wallet_id: v.receiver_wallet_id,
        amount: v.amount,
        reference: v.reference,
        message_utf8: v.message.as_ref().map(|m| String::from_utf8_lossy(m).into_owned()),
        core_id_hex: v.core_id_hex,
        sdid_hex: v.sdid_hex,
        witness_count: v.witness_count,
    };
    serde_wasm_bindgen::to_value(&view).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Verify an imported proof and, if valid, render its PDF certificate
/// (Uint8Array, with the CBOR bundle embedded). Rejects with the failing reason
/// if the proof is invalid (never renders an invalid certificate).
#[wasm_bindgen(js_name = certificatePdfFromProof)]
pub fn certificate_pdf_from_proof_wasm(
    proof: &[u8],
    expected_core_id: Option<Vec<u8>>,
    expected_sdid: Option<Vec<u8>>,
) -> Result<js_sys::Uint8Array, JsValue> {
    let cid = opt32(expected_core_id)?;
    let sdid = opt32(expected_sdid)?;
    let v = axiom_sdk_core::send_proof::verify_send_proof(proof, cid, sdid)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    if !v.valid {
        return Err(JsValue::from_str(v.reason.as_deref().unwrap_or("invalid send proof")));
    }
    let pdf = axiom_sdk_core::send_proof::render_send_certificate_pdf(&v, proof)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(js_sys::Uint8Array::from(&pdf[..]))
}

/// Render the human-readable text certificate for an imported, verified proof.
#[wasm_bindgen(js_name = renderSendCertificateText)]
pub fn render_send_certificate_text_wasm(
    proof: &[u8],
    expected_core_id: Option<Vec<u8>>,
    expected_sdid: Option<Vec<u8>>,
) -> Result<String, JsValue> {
    let cid = opt32(expected_core_id)?;
    let sdid = opt32(expected_sdid)?;
    let v = axiom_sdk_core::send_proof::verify_send_proof(proof, cid, sdid)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(axiom_sdk_core::send_proof::render_send_certificate(&v, proof))
}
