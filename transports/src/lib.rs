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
//! - [`inbound_http`] — HTTP /pop carrier. For cross-machine setups
//!   where the wallet can't share a filesystem with the env: pulls
//!   pending mail from FATMAMA's /pop endpoint and writes to inbox/.
//!   Pairs with `kiddo` (which ships outbound but doesn't pull inbound
//!   in cross-machine mode).
//!
//! Future carriers (designs in `AXIOM_DESIGN_TransportLayer.md` §6)
//! land in this crate the same way — sibling modules, no SDK change.

pub mod inbound_http;
pub mod kiddo;
