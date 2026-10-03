//! AXIOM SDK transport carriers.
//!
//! This crate sits next to `axiom-sdk` (it is NOT a dependency of it).
//! It provides ready-made carriers that ferry UMP payloads between the
//! wallet's `outbox/` and remote peers' inboxes — and back. The SDK
//! itself only writes outbox files and reads inbox files; carriers
//! make those bytes move.
//!
//! See `docs/AXIOM_DESIGN_TransportLayer.md` for the full architectural
//! contract. The headline rule: the SDK speaks UMP and writes to a
//! maildir; the transport speaks SMTP / HTTP / TCP / WebSocket /
//! whatever-else and ferries payloads. Replacing one with the other
//! requires zero SDK changes.
//!
//! Carriers shipped here:
//!
//! - [`kiddo`] — the SMTP carrier. Default for KIDDO + FATMAMA-shaped
//!   deployments. Watches outbox/, ships each file as SMTP DATA to a
//!   FATMAMA-style server, optionally listens on a local SMTP port for
//!   inbound delivery.
//!
//! Cross-machine INBOUND read is POP3 (RFC 1939), performed by the
//! application/relay (AxiomKiddo `Pop3Client.swift`, the web KIDDO, or the
//! soak's `--remote-validator` drainer) against a validator's own FATMAMA —
//! never HTTP. (The former `inbound_http` HTTP `/pop` puller was a no-HTTP-rule
//! violation with zero callers and was removed 2026-08-13.)
//!
//! Future carriers (designs in `AXIOM_DESIGN_TransportLayer.md` §6)
//! land in this crate the same way — sibling modules, no SDK change.

pub mod kiddo;
/// TOT raw-TCP intake sender (relocated from the SDK, 2026-09-13 — see its header).
pub mod tot;
