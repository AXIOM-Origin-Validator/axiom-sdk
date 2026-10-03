//! Application-level initialization and configuration.
//!
//! The SDK operates on an application directory that contains:
//! - Shared maildir (inbox/outbox for all wallets)
//! - Validator and Nabla seed lists (plain text, user-editable)
//! - Internal state files (CBOR, SDK-managed)
//! - Per-wallet directories under wallets/
//!
//! Call `App::init()` once to create the directory structure.
//! Call `App::open()` to load an existing application directory.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::errors::{ErrorCode, SdkError, SdkResult};
use crate::traits::Storage;

/// Proof capability declared by a validator. Drives which validators
/// the SDK considers when the wallet/app asks for `Zkvm`-grade security
/// (the default address tier accepts `Dmap`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofCap {
    /// DMAP attestation — fast path, default security tier.
    Dmap,
    /// zkVM STARK proof — high security tier (YPX-007).
    Zkvm,
}

impl ProofCap {
    pub fn as_str(self) -> &'static str {
        match self {
            ProofCap::Dmap => "dmap",
            ProofCap::Zkvm => "zkvm",
        }
    }

    /// Parse `"dmap"` / `"zkvm"` (case-insensitive). Empty/unknown → error.
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        match s.trim().to_ascii_lowercase().as_str() {
            "dmap" => Ok(ProofCap::Dmap),
            "zkvm" => Ok(ProofCap::Zkvm),
            _ => Err("proof_cap must be \"dmap\" or \"zkvm\""),
        }
    }
}

/// One parsed line of `validators.list` — a validator discovery hint.
///
/// File format — one quoted-CSV record per line, six fields:
/// ```text
/// "<name>", "<validator_id: 64 hex>", "<ed25519 pubkey: 64 hex, or empty>",
/// "<proof_cap: dmap|zkvm>", "<fee_rate: e.g. 1%, 0.08%, 0>", "<carriers>"
/// ```
/// - `name` — free-form operator label. Used for UI/logs only; safely
///   renameable. Not load-bearing for any protocol check.
/// - `validator_id` — required, 64 hex chars. = `blake3(sphincs_pk)`.
///   This is the immutable cryptographic identity; the comparison key
///   for S-ABR overlap selection. Like a pk.
/// - `ed25519_pk` — required field; empty (`""`) ⇒ Plain UMP envelope,
///   non-empty ⇒ sealed envelope. Transport concern only.
/// - `proof_cap` — `dmap` or `zkvm`; declares the validator's witness
///   proof capability (YPX-007).
/// - `fee_rate` — percentage string (`"1%"`, `"0.08%"`, `"0"`, `"0%"`).
///   Parsed to `u32` basis points (1% = 100 bps; minimum step = 0.01% =
///   1 bps; values below that round down). Drives the per-validator
///   `offered_fee = max(min_fee, amount * fee_rate_bps / 10_000)` at
///   witness-request build time.
/// - `carriers` — comma-separated `<scheme>:<addr>` tokens (`email`,
///   `TOT`, `FATMAMA`, `P2P` — scheme matched case-insensitively).
///
/// `#` lines and blank lines are comments. This is the single hand-edited
/// seed; no generator produces it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorHint {
    pub name: String,
    /// Validator's cryptographic identity — `blake3(sphincs_pk)`. The
    /// comparison key for S-ABR overlap, present on every `WitnessSig`
    /// the validator returns. Mandatory in the seed file.
    pub validator_id: [u8; 32],
    /// Validator's Ed25519 identity pubkey. The SDK seals the outbound
    /// UMP to it (Ed25519 → X25519 — `AXIOM_DESIGN_PublicMailCarriers.md`
    /// §3.1). `None` (empty field) ⇒ Plain envelope.
    pub ed25519_pk: Option<[u8; 32]>,
    /// Witness proof capability (YPX-007).
    pub proof_cap: ProofCap,
    /// Fee rate in basis points (1 bps = 0.01%). `50` = 0.50%.
    pub fee_rate_bps: u32,
    /// Carrier URIs, raw `<scheme>:<addr>` tokens, in file order.
    pub carriers: Vec<String>,
}

impl ValidatorHint {
    /// Address of the first carrier whose scheme matches `scheme`
    /// (case-insensitive), e.g. `hint.carrier("TOT")`.
    pub fn carrier(&self, scheme: &str) -> Option<&str> {
        carrier_addr(&self.carriers, scheme)
    }
    /// The validator's `email:` carrier address — the UMP `To:`.
    pub fn email(&self) -> Option<&str> {
        self.carrier("email")
    }
}

/// One parsed line of `nabla-nodes.list`. Same quoted-CSV format as
/// `ValidatorHint`. A Nabla node is reached over TCP, so every line
/// must carry a `TCP:` carrier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NablaNodeHint {
    pub name: String,
    /// The Nabla node's Ed25519 pubkey, when pinned in the seed.
    pub ed25519_pk: Option<[u8; 32]>,
    /// Carrier URIs, raw `<scheme>:<addr>` tokens, in file order.
    pub carriers: Vec<String>,
}

impl NablaNodeHint {
    /// Address of the first carrier whose scheme matches (case-insensitive).
    pub fn carrier(&self, scheme: &str) -> Option<&str> {
        carrier_addr(&self.carriers, scheme)
    }
    /// The Nabla node's TCP-CBOR `host:port`. Always present — the parser
    /// rejects a line with no `TCP:` carrier. HTTP address is derived
    /// (TCP − 1074) by `axiom_sdk::nabla::derive_http_addr`.
    pub fn tcp_address(&self) -> Option<&str> {
        self.carrier("tcp")
    }
}

/// Address of the first `<scheme>:<addr>` carrier matching `scheme`
/// (case-insensitive). The scheme is everything before the first `:`;
/// the address keeps any further colons (e.g. `TCP:host:port`).
fn carrier_addr<'a>(carriers: &'a [String], scheme: &str) -> Option<&'a str> {
    carriers.iter().find_map(|c| {
        let (s, addr) = c.split_once(':')?;
        s.eq_ignore_ascii_case(scheme).then_some(addr)
    })
}

/// Defaults that ship in `axiom.conf` for transport relays. The wallet
/// itself doesn't open SMTP/POP3 (CLAUDE.md §8 — that's AxiomKiddo's job),
/// but `axiom.conf` is the single source of truth so AxiomKiddo can
/// pick up new-account defaults instead of hardcoding 127.0.0.1.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransportDefaults {
    pub smtp_host: Option<String>,
    pub smtp_port: Option<u16>,
    pub pop3_host: Option<String>,
    pub pop3_port: Option<u16>,
}

/// Application-level handle.
///
/// Holds the app directory path and provides access to shared resources
/// (maildir path, validator list, Nabla list).
pub struct App {
    /// Application root directory.
    pub dir: String,
    /// Maildir root path (from axiom.conf, or default {dir}/maildir).
    pub maildir: String,
}

impl App {
    /// Initialize a new application directory.
    ///
    /// Creates the directory structure, default axiom.conf, empty seed
    /// files, and the shared maildir. Call this once on first run.
    pub fn init<S: Storage>(dir: &str, storage: &S) -> SdkResult<Self> {
        let maildir = format!("{}/maildir", dir);

        // Create directory structure
        for subdir in &[
            "",
            "/wallets",
            "/maildir",
            "/maildir/inbox", "/maildir/inbox/new", "/maildir/inbox/cur", "/maildir/inbox/tmp",
            "/maildir/outbox", "/maildir/outbox/new", "/maildir/outbox/cur", "/maildir/outbox/tmp",
        ] {
            storage.mkdir_p(&format!("{}{}", dir, subdir))?;
        }

        // Write default axiom.conf (if it doesn't exist)
        let conf_path = format!("{}/axiom.conf", dir);
        if storage.read(&conf_path)?.is_none() {
            let conf = format!(
                "# AXIOM SDK configuration\n\
                 #\n\
                 # maildir — where the SDK reads incoming and writes outgoing\n\
                 # payloads. The developer's transport layer (AxiomKiddo or\n\
                 # equivalent) connects this to the network.\n\
                 maildir = {dir}/maildir\n\
                 \n\
                 # Transport relay defaults (consumed by AxiomKiddo as the\n\
                 # initial smtp/pop3 host:port for new accounts). Fill these\n\
                 # in for cross-machine setups; leave commented for solo\n\
                 # loopback. The SDK itself does not open these sockets.\n\
                 # The HOST is yours to choose — the name below is an RFC 2606\n\
                 # documentation placeholder, not a service to connect to.\n\
                 # smtp_host = mail.example.org\n\
                 # smtp_port = 2525\n\
                 # pop3_host = mail.example.org\n\
                 # pop3_port = 2527\n",
                dir = dir
            );
            storage.write_atomic(&conf_path, conf.as_bytes())?;
        }

        // Write empty seed files (if they don't exist). Format: one
        // quoted-CSV record per line — "name", "ed25519 pubkey", "carriers".
        let validators_path = format!("{}/validators.list", dir);
        if storage.read(&validators_path)?.is_none() {
            storage.write_atomic(
                &validators_path,
                b"# AXIOM validators. Format (quoted CSV, 3 fields):\n\
                  #   \"name\", \"ed25519 pubkey (64 hex, or empty)\", \"carriers\"\n\
                  # carriers: comma-separated <scheme>:<addr> (email, TOT, FATMAMA, P2P).\n",
            )?;
        }

        let nabla_path = format!("{}/nabla-nodes.list", dir);
        if storage.read(&nabla_path)?.is_none() {
            storage.write_atomic(
                &nabla_path,
                b"# AXIOM Nabla nodes. Format (quoted CSV, 3 fields):\n\
                  #   \"name\", \"ed25519 pubkey (64 hex, or empty)\", \"carriers\"\n\
                  # carriers: comma-separated <scheme>:<addr>; a TCP: carrier is required.\n",
            )?;
        }

        Ok(App {
            dir: dir.to_string(),
            maildir,
        })
    }

    /// Open an existing application directory.
    ///
    /// Reads axiom.conf and returns the App handle.
    pub fn open<S: Storage>(dir: &str, storage: &S) -> SdkResult<Self> {
        let conf_path = format!("{}/axiom.conf", dir);
        let conf_data = storage.read(&conf_path)?
            .ok_or_else(|| SdkError::fatal(
                ErrorCode::WalletNotFound,
                format!("No axiom.conf at {}", dir),
            ))?;

        let conf_text = core::str::from_utf8(&conf_data)
            .map_err(|e| SdkError::fatal(ErrorCode::InternalError, format!("Bad axiom.conf: {}", e)))?;

        let maildir = parse_conf_maildir(conf_text)
            .unwrap_or_else(|| format!("{}/maildir", dir));

        Ok(App {
            dir: dir.to_string(),
            maildir,
        })
    }

    /// Path to the wallets directory.
    pub fn wallets_dir(&self) -> String {
        format!("{}/wallets", self.dir)
    }

    /// Read `<dir>/validators.list` and return one `ValidatorHint` per
    /// non-comment line. Blank lines and `#` lines are skipped; a line
    /// that is not a well-formed 3-field quoted-CSV record is rejected
    /// with `ErrorCode::InternalError` — silently dropping a malformed
    /// line risks shipping a UMP with no `To:`, failing far from the cause.
    pub fn read_validators<S: Storage>(&self, storage: &S) -> SdkResult<Vec<ValidatorHint>> {
        let path = format!("{}/validators.list", self.dir);
        let bytes = storage.read(&path)?.ok_or_else(|| SdkError::fatal(
            ErrorCode::InternalError,
            format!("missing {} — App::init should have created it", path),
        ))?;
        let text = core::str::from_utf8(&bytes).map_err(|e| SdkError::fatal(
            ErrorCode::InternalError,
            format!("{} is not UTF-8: {}", path, e),
        ))?;
        parse_validators_list(text, &path)
    }

    /// Read `<dir>/nabla-nodes.list` and return one `NablaNodeHint`
    /// per non-comment line. See `parse_nabla_nodes_list` for the
    /// format rules.
    pub fn read_nabla_nodes<S: Storage>(&self, storage: &S) -> SdkResult<Vec<NablaNodeHint>> {
        let path = format!("{}/nabla-nodes.list", self.dir);
        let bytes = storage.read(&path)?.ok_or_else(|| SdkError::fatal(
            ErrorCode::InternalError,
            format!("missing {} — App::init should have created it", path),
        ))?;
        let text = core::str::from_utf8(&bytes).map_err(|e| SdkError::fatal(
            ErrorCode::InternalError,
            format!("{} is not UTF-8: {}", path, e),
        ))?;
        parse_nabla_nodes_list(text, &path)
    }

    /// Read `<dir>/axiom.conf` and return the transport-relay defaults.
    /// All fields are optional — a missing key is `None`, not an error.
    pub fn read_transport_defaults<S: Storage>(&self, storage: &S) -> SdkResult<TransportDefaults> {
        let path = format!("{}/axiom.conf", self.dir);
        let bytes = storage.read(&path)?.ok_or_else(|| SdkError::fatal(
            ErrorCode::WalletNotFound,
            format!("missing {}", path),
        ))?;
        let text = core::str::from_utf8(&bytes).map_err(|e| SdkError::fatal(
            ErrorCode::InternalError,
            format!("{} is not UTF-8: {}", path, e),
        ))?;
        Ok(parse_transport_defaults(text))
    }
}

/// Parse the `maildir = ...` line from axiom.conf.
fn parse_conf_maildir(conf: &str) -> Option<String> {
    parse_conf_str(conf, "maildir")
}

fn parse_conf_str(conf: &str, key: &str) -> Option<String> {
    for line in conf.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix(key) {
            let rest = rest.trim();
            if let Some(value) = rest.strip_prefix('=') {
                return Some(value.trim().to_string());
            }
        }
    }
    None
}

fn parse_conf_u16(conf: &str, key: &str) -> Option<u16> {
    parse_conf_str(conf, key).and_then(|s| s.parse().ok())
}

/// Parse axiom.conf into a `TransportDefaults`. Unknown / missing keys
/// remain `None`; malformed port values are dropped silently (treated as
/// "key not set"), matching the relaxed comment-and-leave-blank semantics
/// of the file format.
fn parse_transport_defaults(conf: &str) -> TransportDefaults {
    TransportDefaults {
        smtp_host: parse_conf_str(conf, "smtp_host"),
        smtp_port: parse_conf_u16(conf, "smtp_port"),
        pop3_host: parse_conf_str(conf, "pop3_host"),
        pop3_port: parse_conf_u16(conf, "pop3_port"),
    }
}

/// Build a parse error pointing at a specific line of a seed file.
fn line_err(path: &str, lineno: usize, line: &str, reason: &str) -> SdkError {
    SdkError::fatal(
        ErrorCode::InternalError,
        format!("{}:{}: {} — got {:?}", path, lineno + 1, reason, line),
    )
}

/// Split one quoted-CSV record into its field contents. Each field is
/// `"`-wrapped; characters between a quote pair are taken verbatim (the
/// seed format never needs embedded quotes or escapes). Whitespace and
/// commas between fields are ignored; any other char outside quotes, or
/// an unterminated quote, is a hard error.
fn parse_quoted_fields(line: &str) -> Result<Vec<String>, &'static str> {
    let mut fields = Vec::new();
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            let mut field = String::new();
            let mut closed = false;
            for ch in chars.by_ref() {
                if ch == '"' {
                    closed = true;
                    break;
                }
                field.push(ch);
            }
            if !closed {
                return Err("unterminated quoted field");
            }
            fields.push(field);
        } else if c == ',' || c.is_whitespace() {
            // field separator — ignore
        } else {
            return Err("unexpected character outside quotes");
        }
    }
    Ok(fields)
}

/// Parse the pubkey field: empty ⇒ `None`; otherwise 64 hex chars.
fn parse_pubkey_field(field: &str) -> Result<Option<[u8; 32]>, &'static str> {
    let field = field.trim();
    if field.is_empty() {
        return Ok(None);
    }
    decode_hex32(field).map(Some)
}

/// Split the carriers field into its `<scheme>:<addr>` tokens. Empty
/// tokens (a stray comma) are dropped.
fn parse_carriers(field: &str) -> Vec<String> {
    field
        .split(',')
        .map(|c| c.trim())
        .filter(|c| !c.is_empty())
        .map(|c| c.to_string())
        .collect()
}

/// Parse validators.list. See `App::read_validators` for the rules.
fn parse_validators_list(text: &str, path: &str) -> SdkResult<Vec<ValidatorHint>> {
    let mut out = Vec::new();
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields = parse_quoted_fields(line)
            .map_err(|e| line_err(path, lineno, line, e))?;
        if fields.len() != 6 {
            return Err(line_err(
                path, lineno, line,
                "expected 6 quoted fields: \"name\", \"validator_id (64 hex)\", \
                 \"ed25519_pk (64 hex, or empty)\", \"proof_cap (dmap|zkvm)\", \
                 \"fee_rate (e.g. 1%, 0.08%, 0)\", \"carriers\"",
            ));
        }
        let mut it = fields.into_iter();
        let name = it.next().unwrap();
        let vid_field = it.next().unwrap();
        let pk_field = it.next().unwrap();
        let proof_cap_field = it.next().unwrap();
        let rate_field = it.next().unwrap();
        let carriers_field = it.next().unwrap();
        if name.is_empty() {
            return Err(line_err(path, lineno, line, "empty validator name"));
        }
        let validator_id = decode_hex32(&vid_field)
            .map_err(|e| line_err(path, lineno, line, e))?;
        let ed25519_pk = parse_pubkey_field(&pk_field)
            .map_err(|e| line_err(path, lineno, line, e))?;
        let proof_cap = ProofCap::parse(&proof_cap_field)
            .map_err(|e| line_err(path, lineno, line, e))?;
        let fee_rate_bps = parse_percent_to_bps(&rate_field)
            .map_err(|e| line_err(path, lineno, line, e))?;
        let carriers = parse_carriers(&carriers_field);
        out.push(ValidatorHint {
            name, validator_id, ed25519_pk, proof_cap, fee_rate_bps, carriers,
        });
    }
    Ok(out)
}

/// Parse a percentage string into basis points (`u32`). Accepts:
/// `"1%"` → `100`, `"0.08%"` → `8`, `"0.5%"` → `50`, `"0"`/`"0%"` → `0`.
/// Values below 0.01% round down to 0. Reject negative or >100%.
/// Trailing `%` is optional; bare numbers are treated as percent
/// (`"1"` ≡ `"1%"`) — the seed file convention is human-readable.
fn parse_percent_to_bps(s: &str) -> Result<u32, &'static str> {
    let trimmed = s.trim().trim_end_matches('%').trim();
    if trimmed.is_empty() {
        return Err("empty fee_rate");
    }
    // Manual parse: split on '.' to avoid pulling in libm/f64 for a
    // basis-point scale that's exactly representable in integers.
    let (int_part, frac_part) = match trimmed.split_once('.') {
        Some((i, f)) => (i, f),
        None => (trimmed, ""),
    };
    if int_part.starts_with('-') {
        return Err("fee_rate must be non-negative");
    }
    let int_val: u64 = int_part.parse()
        .map_err(|_| "fee_rate has non-numeric integer part")?;
    // Take at most 2 fractional digits (0.01% precision = 1 bps), pad with zeros.
    let frac_chars: String = frac_part.chars().take(2).collect();
    let frac_padded = format!("{:0<2}", frac_chars);
    let frac_val: u64 = if frac_padded.is_empty() {
        0
    } else {
        frac_padded.parse()
            .map_err(|_| "fee_rate has non-numeric fractional part")?
    };
    let bps = int_val.checked_mul(100)
        .and_then(|v| v.checked_add(frac_val))
        .ok_or("fee_rate overflow")?;
    if bps > 10_000 {
        return Err("fee_rate must be ≤ 100%");
    }
    Ok(bps as u32)
}

fn decode_hex32(s: &str) -> Result<[u8; 32], &'static str> {
    if s.len() != 64 {
        return Err("expected 64 hex chars (32 bytes)");
    }
    let mut out = [0u8; 32];
    for (i, byte_chars) in s.as_bytes().chunks_exact(2).enumerate() {
        let hi = hex_nibble(byte_chars[0])?;
        let lo = hex_nibble(byte_chars[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(c: u8) -> Result<u8, &'static str> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err("non-hex character"),
    }
}

/// Parse nabla-nodes.list. Same quoted-CSV record format as
/// validators.list: `"name", "pubkey", "carriers"`. A Nabla node is
/// reached over TCP-CBOR, so every line must carry a well-formed
/// `TCP:<host>:<port>` carrier — a line without one is rejected (the
/// picker would otherwise have no `send_recv` address). The HTTP
/// address is auto-derived (TCP − 1074) by
/// `axiom_sdk::nabla::derive_http_addr`.
fn parse_nabla_nodes_list(text: &str, path: &str) -> SdkResult<Vec<NablaNodeHint>> {
    let mut out = Vec::new();
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields = parse_quoted_fields(line)
            .map_err(|e| line_err(path, lineno, line, e))?;
        if fields.len() != 3 {
            return Err(line_err(
                path, lineno, line,
                "expected 3 quoted fields: \"name\", \"pubkey\", \"carriers\"",
            ));
        }
        let mut it = fields.into_iter();
        let name = it.next().unwrap();
        let pk_field = it.next().unwrap();
        let carriers_field = it.next().unwrap();
        if name.is_empty() {
            return Err(line_err(path, lineno, line, "empty Nabla node name"));
        }
        let ed25519_pk = parse_pubkey_field(&pk_field)
            .map_err(|e| line_err(path, lineno, line, e))?;
        let carriers = parse_carriers(&carriers_field);
        // A Nabla node must be reachable over TCP — require a
        // well-formed `host:port` TCP carrier.
        match carrier_addr(&carriers, "tcp") {
            None => return Err(line_err(path, lineno, line, "Nabla node has no TCP: carrier")),
            Some(addr) => {
                let (_host, port) = addr.rsplit_once(':').ok_or_else(|| {
                    line_err(path, lineno, line, "TCP carrier must be host:port")
                })?;
                port.parse::<u16>().map_err(|_| {
                    line_err(path, lineno, line, "TCP carrier port is not a u16")
                })?;
            }
        }
        out.push(NablaNodeHint { name, ed25519_pk, carriers });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_conf_maildir() {
        assert_eq!(
            parse_conf_maildir("maildir = /var/mail/axiom\n"),
            Some("/var/mail/axiom".to_string())
        );
        assert_eq!(
            parse_conf_maildir("# comment\nmaildir=/home/user/mail\n"),
            Some("/home/user/mail".to_string())
        );
        assert_eq!(
            parse_conf_maildir("# no maildir line\n"),
            None
        );
    }

    #[test]
    fn test_app_init_creates_structure() {
        use crate::traits::Storage;
        use alloc::collections::BTreeMap;
        use core::cell::RefCell;

        struct MemStorage {
            files: RefCell<BTreeMap<String, Vec<u8>>>,
            dirs: RefCell<Vec<String>>,
        }
        impl MemStorage {
            fn new() -> Self {
                Self { files: RefCell::new(BTreeMap::new()), dirs: RefCell::new(Vec::new()) }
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
            fn list_dir(&self, _: &str) -> SdkResult<Vec<String>> { Ok(Vec::new()) }
            fn rename(&self, _: &str, _: &str) -> SdkResult<()> { Ok(()) }
            fn mkdir_p(&self, path: &str) -> SdkResult<()> {
                self.dirs.borrow_mut().push(path.to_string());
                Ok(())
            }
            fn remove(&self, _: &str) -> SdkResult<()> { Ok(()) }
        }

        let storage = MemStorage::new();
        let app = App::init("/app", &storage).unwrap();

        assert_eq!(app.dir, "/app");
        assert_eq!(app.maildir, "/app/maildir");
        assert_eq!(app.wallets_dir(), "/app/wallets");

        let dirs = storage.dirs.borrow();
        assert!(dirs.iter().any(|d| d == "/app/wallets"));
        assert!(dirs.iter().any(|d| d == "/app/maildir/inbox/new"));
        assert!(dirs.iter().any(|d| d == "/app/maildir/inbox/cur"));
        assert!(dirs.iter().any(|d| d == "/app/maildir/inbox/tmp"));
        assert!(dirs.iter().any(|d| d == "/app/maildir/outbox/new"));
        assert!(dirs.iter().any(|d| d == "/app/maildir/outbox/cur"));
        assert!(dirs.iter().any(|d| d == "/app/maildir/outbox/tmp"));

        let files = storage.files.borrow();
        assert!(files.contains_key("/app/axiom.conf"));
        assert!(files.contains_key("/app/validators.list"));
        assert!(files.contains_key("/app/nabla-nodes.list"));
    }

    /// Test helper: build a 6-column validators.list line with given fields.
    fn vline(name: &str, vid: &str, pk: &str, cap: &str, rate: &str, carriers: &str) -> String {
        format!("\"{}\", \"{}\", \"{}\", \"{}\", \"{}\", \"{}\"\n",
                name, vid, pk, cap, rate, carriers)
    }

    const TEST_VID_ALPHA: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const TEST_VID_BETA:  &str = "2222222222222222222222222222222222222222222222222222222222222222";

    #[test]
    fn test_parse_validators_list_ok() {
        let text = format!(
            "# header\n{}\n{}",
            vline("alpha", TEST_VID_ALPHA, "", "dmap", "1%", "email:alpha@axiom, TOT:127.0.0.1:7400"),
            vline("beta",  TEST_VID_BETA,  "", "zkvm", "0.08%", "email:beta@axiom"),
        );
        let hints = parse_validators_list(&text, "test").unwrap();
        assert_eq!(hints.len(), 2);
        assert_eq!(hints[0].name, "alpha");
        assert_eq!(hints[0].validator_id[0], 0x11);
        assert_eq!(hints[0].proof_cap, ProofCap::Dmap);
        assert_eq!(hints[0].fee_rate_bps, 100); // 1% = 100 bps
        assert_eq!(hints[0].email(), Some("alpha@axiom"));
        assert_eq!(hints[0].carrier("tot"), Some("127.0.0.1:7400"));
        assert_eq!(hints[1].proof_cap, ProofCap::Zkvm);
        assert_eq!(hints[1].fee_rate_bps, 8); // 0.08% = 8 bps
    }

    #[test]
    fn test_parse_validators_list_pubkey() {
        let pk = "c78cd0dea53ab50eafbcc1e6ca42b67ee36be90bb8c4fb2054f08b53b97397f4";
        let text = vline("alpha", TEST_VID_ALPHA, pk, "dmap", "0", "email:alpha@axiom");
        let hints = parse_validators_list(&text, "test").unwrap();
        assert_eq!(hints.len(), 1);
        let key = hints[0].ed25519_pk.unwrap();
        assert_eq!(key[0], 0xc7);
        assert_eq!(key[31], 0xf4);
    }

    #[test]
    fn test_parse_validators_list_empty_pubkey_is_none() {
        let text = vline("alpha", TEST_VID_ALPHA, "", "dmap", "0", "email:alpha@axiom");
        let hints = parse_validators_list(&text, "test").unwrap();
        assert!(hints[0].ed25519_pk.is_none());
    }

    #[test]
    fn test_parse_validators_list_rejects_bad_pubkey() {
        let text = vline("alpha", TEST_VID_ALPHA, "deadbeef", "dmap", "0", "email:alpha@axiom");
        let err = parse_validators_list(&text, "test").unwrap_err();
        assert!(format!("{:?}", err).contains("64 hex"));
    }

    #[test]
    fn test_parse_validators_list_rejects_bad_validator_id() {
        let text = vline("alpha", "shorthex", "", "dmap", "0", "email:alpha@axiom");
        let err = parse_validators_list(&text, "test").unwrap_err();
        assert!(format!("{:?}", err).contains("64 hex"));
    }

    #[test]
    fn test_parse_validators_list_rejects_bad_proof_cap() {
        let text = vline("alpha", TEST_VID_ALPHA, "", "WAT", "0", "email:alpha@axiom");
        let err = parse_validators_list(&text, "test").unwrap_err();
        assert!(format!("{:?}", err).contains("dmap"));
    }

    #[test]
    fn test_parse_validators_list_rejects_wrong_field_count() {
        let text = "\"alpha\", \"email:alpha@axiom\"\n"; // only 2 fields
        let err = parse_validators_list(text, "test").unwrap_err();
        assert!(format!("{:?}", err).contains("6 quoted fields"));
    }

    #[test]
    fn test_parse_validators_list_rejects_unquoted() {
        let text = "alpha, , email:alpha@axiom\n"; // bare, not quoted
        assert!(parse_validators_list(text, "test").is_err());
    }

    #[test]
    fn test_percent_parser_bps() {
        assert_eq!(parse_percent_to_bps("1%").unwrap(), 100);
        assert_eq!(parse_percent_to_bps("1").unwrap(), 100);
        assert_eq!(parse_percent_to_bps("0.08%").unwrap(), 8);
        assert_eq!(parse_percent_to_bps("0.5%").unwrap(), 50);
        assert_eq!(parse_percent_to_bps("0").unwrap(), 0);
        assert_eq!(parse_percent_to_bps("0%").unwrap(), 0);
        assert_eq!(parse_percent_to_bps("100%").unwrap(), 10_000);
        assert_eq!(parse_percent_to_bps(" 2.5% ").unwrap(), 250);
        // Sub-0.01% rounds toward zero (third+ decimal digits truncated).
        assert_eq!(parse_percent_to_bps("0.005%").unwrap(), 0);
        // Above 100% rejected.
        assert!(parse_percent_to_bps("101%").is_err());
        // Negative rejected.
        assert!(parse_percent_to_bps("-1%").is_err());
        // Empty rejected.
        assert!(parse_percent_to_bps("").is_err());
        assert!(parse_percent_to_bps("%").is_err());
    }

    #[test]
    fn test_proof_cap_parse() {
        assert_eq!(ProofCap::parse("dmap").unwrap(), ProofCap::Dmap);
        assert_eq!(ProofCap::parse("DMAP").unwrap(), ProofCap::Dmap);
        assert_eq!(ProofCap::parse("zkvm").unwrap(), ProofCap::Zkvm);
        assert_eq!(ProofCap::parse(" zkvm ").unwrap(), ProofCap::Zkvm);
        assert!(ProofCap::parse("").is_err());
        assert!(ProofCap::parse("groth16").is_err());
    }

    #[test]
    fn test_parse_nabla_nodes_list_ok() {
        let text = "# header\n\
                    \"alpha\", \"\", \"TCP:127.0.0.1:7300\"\n\
                    \"beta\", \"\", \"TCP:127.0.0.1:7301\"\n";
        let nodes = parse_nabla_nodes_list(text, "test").unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name, "alpha");
        assert_eq!(nodes[0].tcp_address(), Some("127.0.0.1:7300"));
    }

    #[test]
    fn test_parse_nabla_nodes_list_accepts_utf8_name() {
        let text = "\"ペンギン\", \"\", \"TCP:10.0.0.5:7300\"\n";
        let nodes = parse_nabla_nodes_list(text, "test").unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "ペンギン");
    }

    #[test]
    fn test_parse_nabla_nodes_list_rejects_no_tcp_carrier() {
        let text = "\"alpha\", \"\", \"email:alpha@axiom\"\n";
        let err = parse_nabla_nodes_list(text, "test").unwrap_err();
        assert!(format!("{:?}", err).contains("TCP"));
    }

    #[test]
    fn test_parse_nabla_nodes_list_rejects_bad_port() {
        let text = "\"alpha\", \"\", \"TCP:127.0.0.1:abc\"\n";
        let err = parse_nabla_nodes_list(text, "test").unwrap_err();
        assert!(format!("{:?}", err).contains("u16"));
    }

    #[test]
    fn test_parse_nabla_nodes_list_rejects_wrong_field_count() {
        let err = parse_nabla_nodes_list("\"alpha\", \"TCP:1.2.3.4:7300\"\n", "test").unwrap_err();
        assert!(format!("{:?}", err).contains("3 quoted fields"));
    }

    #[test]
    fn test_parse_transport_defaults_partial() {
        let conf = "maildir = /app/maildir\n\
                    smtp_host = axiom-dev.mooo.com\n\
                    smtp_port = 2525\n\
                    # pop3_host = ...\n";
        let d = parse_transport_defaults(conf);
        assert_eq!(d.smtp_host.as_deref(), Some("axiom-dev.mooo.com"));
        assert_eq!(d.smtp_port, Some(2525));
        assert_eq!(d.pop3_host, None);
        assert_eq!(d.pop3_port, None);
    }
}
