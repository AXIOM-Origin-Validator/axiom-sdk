//! axiom-cli — command-line interface to the AXIOM SDK.
//!
//! Each subcommand maps to one SDK function. The soak test and other
//! harnesses spawn this binary instead of reimplementing protocol logic.

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.len() > 1 && args[1] == "--version" {
        println!("axiom-cli v{}", axiom_sdk::constants::SDK_VERSION);
        return;
    }

    if args.len() < 2 {
        print_usage();
        std::process::exit(1);
    }

    let result = match args[1].as_str() {
        "init" => cmd_init(&args[2..]),
        "wallet" => cmd_wallet(&args[2..]),
        "recv" => cmd_recv(&args[2..]),
        _ => {
            eprintln!("Unknown command: {}", args[1]);
            print_usage();
            std::process::exit(1);
        }
    };

    if let Err(e) = result {
        eprintln!("Error: {}", e.message);
        if let Some(ref nc) = e.network_code {
            eprintln!("  Network code: {}", nc);
        }
        eprintln!("  Recovery: {:?}", e.recovery);
        std::process::exit(1);
    }
}

fn cmd_wallet(args: &[String]) -> Result<(), axiom_sdk::SdkError> {
    if args.is_empty() {
        eprintln!("Usage: axiom-cli wallet <create|info|balance> ...");
        std::process::exit(1);
    }

    match args[0].as_str() {
        "create" => {
            // axiom-cli wallet create --name NAME --email EMAIL --wallet-key KEY --dir DIR
            let name = find_arg(args, "--name").unwrap_or_else(|| die("--name required"));
            let email = find_arg(args, "--email").unwrap_or_else(|| die("--email required"));
            let wallet_key = find_arg(args, "--wallet-key").unwrap_or_else(|| die("--wallet-key required"));
            let dir = find_arg(args, "--dir").unwrap_or_else(|| die("--dir required"));

            let storage = axiom_sdk::FsStorage::new();
            let platform = axiom_sdk::DesktopPlatform::new();
            let wallet = axiom_sdk::Wallet::create(&name, &email, &wallet_key, &dir, storage, platform)?;
            let info = wallet.info()?;

            println!("{{");
            println!("  \"name\": \"{}\",", info.name);
            println!("  \"email\": \"{}\",", info.email);
            println!("  \"address\": \"{}\",", info.address);
            println!("  \"balance\": {},", info.balance);
            println!("  \"dir\": \"{}/{}\"", dir, name);
            println!("}}");

            wallet.close()?;
            Ok(())
        }
        "info" => {
            let dir = find_arg(args, "--dir").unwrap_or_else(|| die("--dir required"));

            let storage = axiom_sdk::FsStorage::new();
            let platform = axiom_sdk::DesktopPlatform::new();
            let wallet = axiom_sdk::Wallet::open(&dir, storage, platform)?;
            let info = wallet.info()?;

            println!("{{");
            println!("  \"name\": \"{}\",", info.name);
            println!("  \"email\": \"{}\",", info.email);
            println!("  \"address\": \"{}\",", info.address);
            println!("  \"balance\": {},", info.balance);
            println!("  \"addresses\": [");
            for (i, (tier, addr)) in info.addresses.iter().enumerate() {
                let comma = if i < info.addresses.len() - 1 { "," } else { "" };
                println!("    {{\"{}\": \"{}\"}}{}", tier, addr, comma);
            }
            println!("  ]");
            println!("}}");

            wallet.close()?;
            Ok(())
        }
        "balance" => {
            let dir = find_arg(args, "--dir").unwrap_or_else(|| die("--dir required"));

            let storage = axiom_sdk::FsStorage::new();
            let platform = axiom_sdk::DesktopPlatform::new();
            let wallet = axiom_sdk::Wallet::open(&dir, storage, platform)?;
            println!("{}", wallet.balance());
            wallet.close()?;
            Ok(())
        }
        "dump-fact-chain" => {
            // Pretty-prints the wallet's FACT chain for debugging.
            // Shows: link state pair, witnesses, conf/burn/scar status,
            // A2 sender_anchor, continuity check, resolved counts,
            // checkpoint summary if present.
            let dir = find_arg(args, "--dir").unwrap_or_else(|| die("--dir required"));

            let storage = axiom_sdk::FsStorage::new();
            let platform = axiom_sdk::DesktopPlatform::new();
            let wallet = axiom_sdk::Wallet::open(&dir, storage, platform)?;
            let decoded =
                axiom_sdk::fact_dump::decode_fact_chain_bytes(wallet.fact_chain());
            print!("{}", axiom_sdk::fact_dump::format_fact_chain(decoded.as_ref()));
            wallet.close()?;
            Ok(())
        }
        other => {
            eprintln!("Unknown wallet subcommand: {}", other);
            std::process::exit(1);
        }
    }
}

fn cmd_init(args: &[String]) -> Result<(), axiom_sdk::SdkError> {
    let dir = find_arg(args, "--dir").unwrap_or_else(|| die("--dir required"));
    let storage = axiom_sdk::FsStorage::new();
    let app = axiom_sdk::App::init(&dir, &storage)?;
    println!("Initialized AXIOM app at {}", app.dir);
    println!("  Maildir: {}", app.maildir);
    println!("  Wallets: {}", app.wallets_dir());
    println!("  Edit validators.list and nabla-nodes.list to add seed nodes.");
    Ok(())
}

fn cmd_recv(args: &[String]) -> Result<(), axiom_sdk::SdkError> {
    let dir = find_arg(args, "--dir").unwrap_or_else(|| die("--dir required"));
    let maildir = find_arg(args, "--maildir").unwrap_or_else(|| die("--maildir required"));

    let storage = axiom_sdk::FsStorage::new();
    let platform = axiom_sdk::DesktopPlatform::new();
    let mut wallet = axiom_sdk::Wallet::open(&dir, storage, platform)?;
    let cheques = wallet.recv(&maildir)?;

    println!("[");
    for (i, c) in cheques.iter().enumerate() {
        let comma = if i < cheques.len() - 1 { "," } else { "" };
        println!("  {{\"cheque_id\": \"{}\", \"sender\": \"{}\", \"amount\": {}, \"ready\": {}}}{}",
            c.cheque_id, c.sender, c.amount, c.ready, comma);
    }
    println!("]");

    wallet.close()?;
    Ok(())
}

fn find_arg(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn die(msg: &str) -> ! {
    eprintln!("Error: {}", msg);
    std::process::exit(1);
}

fn print_usage() {
    eprintln!("axiom-cli v{}", axiom_sdk::constants::SDK_VERSION);
    eprintln!();
    eprintln!("Usage:");
    eprintln!("  axiom-cli --version");
    eprintln!("  axiom-cli init --dir D                       Initialize app directory");
    eprintln!("  axiom-cli wallet create --name N --email E --dir D");
    eprintln!("  axiom-cli wallet info --dir D");
    eprintln!("  axiom-cli wallet balance --dir D");
    eprintln!("  axiom-cli wallet dump-fact-chain --dir D     Pretty-print FACT chain (debug)");
    eprintln!("  axiom-cli recv --dir D --maildir M           Check inbox for cheques");
    eprintln!("  axiom-cli send ...                           (Step 3)");
    eprintln!("  axiom-cli redeem ...                         (Step 4)");
    eprintln!("  axiom-cli heal ...                           (Step 5)");
}
