use mtcore_client::{
    ClientConfig, ClientError, CodeDelivery, InitConnection, MtProtoClient, chat,
    get_password_request, parse_authorization, parse_password, parse_sent_code, persistence,
};
use mtcore_crypto::{RandomSource, RsaPublicKey, SrpParameters, SystemRandom, srp_client};
use mtcore_framing::Transport;
use mtcore_types::{MemoryBudget, ResourceLimits};
use std::io::BufRead;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::time::Duration;

const TEST_DC_KEY: &str = "-----BEGIN RSA PUBLIC KEY-----\n\
MIIBCgKCAQEAyMEdY1aR+sCR3ZSJrtztKTKqigvO/vBfqACJLZtS7QMgCGXJ6XIR\n\
yy7mx66W0/sOFa7/1mAZtEoIokDP3ShoqF4fVNb6XeqgQfaUHd8wJpDWHcR2OFwv\n\
plUUI1PLTktZ9uW2WE23b+ixNwJjJGwBDJPQEQFBE+vfmH0JP503wr5INS1poWg/\n\
j25sIWeYPHYeOrFp/eXaqhISP6G+q2IeTaWTXpwZj4LzXq5YOpk4bYEQ6mvRq7D1\n\
aHWfYmlEGepfaYR8Q0YqvvhYtMte3ITnuSJs171+GDqpdKcSwHnd6FudwGO4pcCO\n\
j4WcDuXc2CTHgH8gFTNhp/Y8/SpDOhvn9QIDAQAB\n\
-----END RSA PUBLIC KEY-----\n";

const PRODUCTION_KEY: &str = "-----BEGIN RSA PUBLIC KEY-----\n\
MIIBCgKCAQEA6LszBcC1LGzyr992NzE0ieY+BSaOW622Aa9Bd4ZHLl+TuFQ4lo4g\n\
5nKaMBwK/BIb9xUfg0Q29/2mgIR6Zr9krM7HjuIcCzFvDtr+L0GQjae9H0pRB2OO\n\
62cECs5HKhT5DZ98K33vmWiLowc621dQuwKWSQKjWf50XYFw42h21P2KXUGyp2y/\n\
+aEyZ+uVgLLQbRA1dEjSDZ2iGRy12Mk5gpYc397aYp438fsJoHIgJ2lgMv5h7WY9\n\
t6N/byY9Nw9p21Og3AoXSL2q/2IJ1WRUhebgAdGVMlV1fkuOQoEzR7EdpqtQD9Cs\n\
5+bfo3Nhmcyvk5ftB0WkJ9z6bNZ7yxrP8wIDAQAB\n\
-----END RSA PUBLIC KEY-----\n";

const DEFAULT_DC: i32 = 2;
const DEFAULT_LAYER: i32 = 181;

fn usage() -> String {
    "mtcore <check|login|dialogs|history|send|sync|logout|keygen> [options]

connects to a Telegram data centre and reports what came back.

options
  --dc <n>                 data centre to use, default 2
  --production             use the production data centre instead of test
  --transport <name>       abridged, intermediate or full, default intermediate
  --obfuscate              wrap the transport in the obfuscated header
  --layer <n>              layer sent in initConnection, default 181
  --address <host:port>    dial this address instead of the data centre, for a tunnel
  --timeout <seconds>      connect timeout, default 10

login options
  --interactive            ask for the code and the password on the terminal instead
  --phone <number>         the number to sign in, in international form
  --hash <phone_code_hash> the hash from the first login step
  --code <code>            the code that arrived on the phone
  --password <password>    the two-step verification password, when the account has one

session options
  --keychain               use the macOS keychain for the session key (keygen too)

chat options
  --peer <spec>            self, user:<id>:<hash>, chat:<id> or channel:<id>:<hash>
  --text <message>         the message to send
  --limit <n>              how many dialogs or messages to ask for, default 50
  --interval <seconds>     how often sync asks for changes, default 2
  --follow                 keep syncing instead of stopping after one pass

session options
  --session <path>         session file, default $HOME/.mtcore/session
  MTCORE_SESSION_KEY       64 hex characters, the key that seals the session file

environment
  MTCORE_API_ID            api id from my.telegram.org
  MTCORE_API_HASH          api hash from my.telegram.org"
        .to_string()
}

struct Options {
    session: Option<PathBuf>,
    peer: Option<String>,
    phone: Option<String>,
    interactive: bool,
    hash: Option<String>,
    code: Option<String>,
    password: Option<String>,
    text: Option<String>,
    limit: i32,
    interval: Duration,
    follow: bool,
    keychain: bool,
    dc: i32,
    production: bool,
    transport: Transport,
    obfuscate: bool,
    layer: i32,
    address: Option<SocketAddr>,
    timeout: Duration,
    api_id: i32,
    api_hash: String,
}

fn parse(args: &[String]) -> Result<Options, String> {
    let mut options = Options {
        dc: DEFAULT_DC,
        production: false,
        transport: Transport::Intermediate,
        obfuscate: false,
        layer: DEFAULT_LAYER,
        address: None,
        timeout: Duration::from_secs(10),
        api_id: 0,
        api_hash: String::new(),
        session: None,
        peer: None,
        phone: None,
        interactive: false,
        hash: None,
        code: None,
        password: None,
        text: None,
        limit: 50,
        interval: Duration::from_secs(2),
        follow: false,
        keychain: false,
    };
    let mut index = 0;
    while index < args.len() {
        let argument = args[index].as_str();
        let mut value = || -> Result<String, String> {
            index += 1;
            args.get(index)
                .cloned()
                .ok_or_else(|| format!("{argument} needs a value"))
        };
        match argument {
            "--dc" => {
                options.dc = value()?
                    .parse()
                    .map_err(|_| "--dc must be a number".to_string())?
            }
            "--production" => options.production = true,
            "--test" => options.production = false,
            "--obfuscate" => options.obfuscate = true,
            "--transport" => {
                options.transport = match value()?.as_str() {
                    "abridged" => Transport::Abridged,
                    "intermediate" => Transport::Intermediate,
                    "full" => Transport::Full,
                    other => return Err(format!("unknown transport {other}")),
                }
            }
            "--layer" => {
                options.layer = value()?
                    .parse()
                    .map_err(|_| "--layer must be a number".to_string())?
            }
            "--address" => {
                let raw = value()?;
                options.address = Some(
                    raw.to_socket_addrs()
                        .map_err(|error| format!("{raw}: {error}"))?
                        .next()
                        .ok_or_else(|| format!("{raw}: no address"))?,
                );
            }
            "--timeout" => {
                let seconds: u64 = value()?
                    .parse()
                    .map_err(|_| "--timeout must be a number".to_string())?;
                options.timeout = Duration::from_secs(seconds.max(1));
            }
            "--api-id" => {
                options.api_id = value()?
                    .parse()
                    .map_err(|_| "--api-id must be a number".to_string())?
            }
            "--api-hash" => options.api_hash = value()?,
            "--session" => options.session = Some(PathBuf::from(value()?)),
            "--peer" => options.peer = Some(value()?),
            "--phone" => options.phone = Some(value()?),
            "--interactive" => options.interactive = true,
            "--hash" => options.hash = Some(value()?),
            "--code" => options.code = Some(value()?),
            "--password" => options.password = Some(value()?),
            "--text" => options.text = Some(value()?),
            "--follow" => options.follow = true,
            "--keychain" => options.keychain = true,
            "--interval" => {
                let seconds: u64 = value()?
                    .parse()
                    .map_err(|_| "--interval must be a number".to_string())?;
                options.interval = Duration::from_secs(seconds.max(1));
            }
            "--limit" => {
                let limit: i32 = value()?
                    .parse()
                    .map_err(|_| "--limit must be a number".to_string())?;
                options.limit = limit.clamp(1, 100);
            }
            other => return Err(format!("unknown option {other}")),
        }
        index += 1;
    }
    if options.api_id == 0 {
        options.api_id = std::env::var("MTCORE_API_ID")
            .map_err(|_| "set MTCORE_API_ID or pass --api-id".to_string())?
            .parse()
            .map_err(|_| "MTCORE_API_ID must be a number".to_string())?;
    }
    if options.api_hash.is_empty() {
        options.api_hash = std::env::var("MTCORE_API_HASH")
            .map_err(|_| "set MTCORE_API_HASH or pass --api-hash".to_string())?;
    }
    Ok(options)
}

fn data_centre(options: &Options, dc: i32) -> SocketAddr {
    let host: [u8; 4] = match (options.production, dc) {
        (false, 1) => [149, 154, 175, 10],
        (false, 2) => [149, 154, 167, 40],
        (false, 3) => [149, 154, 175, 117],
        (false, 4) => [149, 154, 167, 92],
        (false, 5) => [91, 108, 56, 219],
        (true, 1) => [149, 154, 175, 50],
        (true, 2) => [149, 154, 167, 50],
        (true, 3) => [149, 154, 175, 100],
        (true, 4) => [149, 154, 167, 91],
        (true, 5) => [91, 108, 56, 130],
        _ => [149, 154, 167, 50],
    };
    SocketAddr::from((Ipv4Addr::new(host[0], host[1], host[2], host[3]), 443))
}

fn session_path(options: &Options) -> PathBuf {
    options.session.clone().unwrap_or_else(|| {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        PathBuf::from(home).join(".mtcore").join("session")
    })
}

const KEYCHAIN_SERVICE: &str = "mtcore-session";

fn keychain_key() -> Option<String> {
    if std::env::consts::OS != "macos" {
        return None;
    }
    let output = Command::new("security")
        .args(["find-generic-password", "-s", KEYCHAIN_SERVICE, "-w"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    Some(text.trim().to_string())
}

fn store_keychain_key(hex: &str) -> Result<(), String> {
    if std::env::consts::OS != "macos" {
        return Err("the keychain is only available on macOS".to_string());
    }
    let account = std::env::var("USER").unwrap_or_else(|_| "mtcore".to_string());
    let status = Command::new("security")
        .args([
            "add-generic-password",
            "-U",
            "-s",
            KEYCHAIN_SERVICE,
            "-a",
            &account,
            "-w",
            hex,
        ])
        .status()
        .map_err(|error| format!("security: {error}"))?;
    if !status.success() {
        return Err("security refused to store the key".to_string());
    }
    Ok(())
}

fn hex_key() -> Option<String> {
    if let Ok(raw) = std::env::var("MTCORE_SESSION_KEY") {
        if !raw.is_empty() {
            return Some(raw);
        }
    }
    keychain_key()
}

fn session_key() -> Option<[u8; 32]> {
    let raw = hex_key()?;
    if raw.len() != 64 {
        return None;
    }
    let mut key = [0u8; 32];
    for (index, chunk) in raw.as_bytes().chunks(2).enumerate() {
        let text = std::str::from_utf8(chunk).ok()?;
        key[index] = u8::from_str_radix(text, 16).ok()?;
    }
    Some(key)
}

fn stored_session(path: &std::path::Path) -> Result<Option<mtcore_client::ResumeState>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let key = session_key().ok_or_else(|| {
        format!(
            "{path:?} is sealed; set MTCORE_SESSION_KEY to the 64 hex characters that sealed it",
            path = path
        )
    })?;
    match persistence::load_sealed(path, &key) {
        Ok(state) => Ok(Some(state)),
        Err(error) => Err(format!("{path:?}: {error}")),
    }
}

fn store_session(client: &MtProtoClient, options: &Options) -> Result<PathBuf, String> {
    let path = session_path(options);
    let key = session_key().ok_or_else(|| {
        "set MTCORE_SESSION_KEY to 64 hex characters to store the session sealed".to_string()
    })?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| format!("{parent:?}: {error}"))?;
    }
    persistence::save_sealed(&path, &client.resume_state(), &key)
        .map_err(|error| format!("{path:?}: {error}"))?;
    Ok(path)
}

fn renew_protocol_session(
    mut state: mtcore_client::ResumeState,
) -> Result<mtcore_client::ResumeState, String> {
    let session_id = loop {
        let candidate = random_id()?;
        if candidate != 0 && candidate != state.session.session_id {
            break candidate;
        }
    };
    state.session.session_id = session_id;
    state.session.seq_no = 0;
    state.session.last_msg_id = 0;
    Ok(state)
}

fn connect(
    options: &Options,
    dc: i32,
    resume: Option<mtcore_client::ResumeState>,
) -> Result<MtProtoClient, String> {
    let resume = resume.map(renew_protocol_session).transpose()?;
    let dc = resume.as_ref().map_or(dc, |state| state.dc);
    let address = options.address.unwrap_or_else(|| data_centre(options, dc));
    let key = if options.production {
        PRODUCTION_KEY
    } else {
        TEST_DC_KEY
    };
    MtProtoClient::connect(ClientConfig {
        address,
        dc,
        test: !options.production,
        transport: options.transport,
        limits: ResourceLimits::default(),
        budget: MemoryBudget::new(8 * 1024 * 1024),
        timeout: options.timeout,
        server_keys: vec![
            RsaPublicKey::from_pem(key).map_err(|error| format!("pinned key: {error}"))?,
        ],
        session_id: None,
        obfuscate: options.obfuscate,
        temporary_key_expiry: None,
        max_attempts: 3,
        max_flood_wait: Duration::from_secs(5),
        resume,
    })
    .map_err(|error| format!("connect to {address}: {error}"))
}

fn run(options: Options) -> Result<(), String> {
    let path = session_path(&options);
    let stored = stored_session(&path)?;
    let resumed = stored.is_some();
    let mut client = connect(&options, options.dc, stored)?;
    println!(
        "connected dc={} network={} transport={:?} obfuscated={} session={}",
        client.dc(),
        if options.production {
            "production"
        } else {
            "test"
        },
        options.transport,
        options.obfuscate,
        if resumed { "restored" } else { "fresh" }
    );
    let init = InitConnection {
        layer: options.layer,
        api_id: options.api_id,
        device_model: "mtcore",
        system_version: "0.1",
        app_version: "0.1",
        system_lang_code: "en",
        lang_pack: "",
        lang_code: "en",
    };
    match client.get_config(&init) {
        Ok(config) => {
            println!(
                "config this_dc={} webfile_dc={} test_mode={} date={} expires={} options={}",
                config.this_dc,
                config.webfile_dc_id,
                config.test_mode,
                config.date,
                config.expires,
                config.dc_options.len()
            );
        }
        Err(error) => return Err(format!("help.getConfig: {error}")),
    }
    client.close().map_err(|error| format!("close: {error}"))?;
    Ok(())
}

fn password_option(options: &Options) -> Result<String, String> {
    if options.password.is_none() && options.interactive {
        if let Ok(stored) = std::env::var("MTCORE_LOGIN_PASSWORD") {
            if !stored.is_empty() {
                return Ok(stored);
            }
        }
        let typed = read_line("password: ", true)?;
        if !typed.is_empty() {
            return Ok(typed);
        }
    }
    if options.password.is_some() {
        eprintln!(
            "note: a password on the command line is visible to other processes; prefer MTCORE_LOGIN_PASSWORD"
        );
    }
    options
        .password
        .clone()
        .or_else(|| std::env::var("MTCORE_LOGIN_PASSWORD").ok())
        .filter(|password| !password.is_empty())
        .ok_or_else(|| {
            "the account has two-step verification; pass --password or set MTCORE_LOGIN_PASSWORD"
                .to_string()
        })
}

fn login(options: Options) -> Result<(), String> {
    let phone = options
        .phone
        .clone()
        .ok_or_else(|| "--phone is required for login".to_string())?;
    if options.interactive && (options.hash.is_some() || options.code.is_some()) {
        return Err("--interactive requests its own code; omit --hash and --code".to_string());
    }
    let path = session_path(&options);
    let stored = stored_session(&path)?;
    let mut dc = stored.as_ref().map_or(options.dc, |state| state.dc);
    let mut client = connect(&options, dc, stored)?;
    let init = InitConnection {
        layer: options.layer,
        api_id: options.api_id,
        device_model: "mtcore",
        system_version: "0.1",
        app_version: "0.1",
        system_lang_code: "en",
        lang_pack: "",
        lang_code: "en",
    };
    let mut code = options.code.clone();
    let hash = match options.hash.clone() {
        Some(hash) => hash,
        None => {
            let body = match client.send_code(&phone, options.api_id, &options.api_hash, &init) {
                Ok(body) => body,
                Err(ClientError::Migration { dc: target }) => {
                    eprintln!("the account lives on data centre {target}, moving there");
                    client.close().ok();
                    dc = target;
                    client = connect(&options, dc, None)?;
                    client
                        .send_code(&phone, options.api_id, &options.api_hash, &init)
                        .map_err(|error| format!("auth.sendCode on dc {dc}: {error}"))?
                }
                Err(error) => return Err(format!("auth.sendCode: {error}")),
            };
            let sent = parse_sent_code(&body).map_err(|error| format!("auth.sentCode: {error}"))?;
            println!(
                "sent code by {} to {phone}",
                match &sent.delivery {
                    CodeDelivery::App { length } => format!("telegram app, {length} digits"),
                    CodeDelivery::Sms { length } => format!("sms, {length} digits"),
                    CodeDelivery::Call { length } => format!("call, {length} digits"),
                    CodeDelivery::FlashCall { pattern } => format!("flash call, {pattern}"),
                    CodeDelivery::MissedCall { prefix, length } => {
                        format!("missed call, {prefix} then {length} digits")
                    }
                    CodeDelivery::Unsupported(code) => format!("unknown delivery {code}"),
                }
            );
            if let Some(timeout) = sent.timeout {
                println!("next code in {timeout} seconds");
            }
            if options.interactive {
                print!("Enter the new code from Telegram: ");
                io::stdout().flush().map_err(|error| error.to_string())?;
                let mut input = String::new();
                io::stdin()
                    .read_line(&mut input)
                    .map_err(|error| error.to_string())?;
                let input = input.trim();
                if input.is_empty() || !input.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err("enter the numeric code from Telegram".to_string());
                }
                code = Some(input.to_string());
                sent.phone_code_hash
            } else {
                println!("phone_code_hash {}", sent.phone_code_hash);
                println!(
                    "next: mtcore login --phone {phone} --hash {} --code <the code>",
                    sent.phone_code_hash
                );
                client.close().map_err(|error| format!("close: {error}"))?;
                return Ok(());
            }
        }
    };
    let signed = match client.sign_in(&phone, &hash, code.as_deref(), None, &init) {
        Err(ClientError::Migration { dc: target }) => {
            eprintln!("the account lives on data centre {target}, moving there");
            client.close().ok();
            dc = target;
            client = connect(&options, dc, None)?;
            client.sign_in(&phone, &hash, code.as_deref(), None, &init)
        }
        other => other,
    };
    let needs_password = match &signed {
        Ok(body) if parse_authorization(body) => {
            let stored = store_session(&client, &options)?;
            println!("signed in, session sealed in {stored:?}");
            client.close().map_err(|error| format!("close: {error}"))?;
            return Ok(());
        }
        Ok(_) => return Err("auth.signIn answered with an unexpected body".to_string()),
        Err(ClientError::Rpc { code, message })
            if *code == 401 && message.contains("SESSION_PASSWORD_NEEDED") =>
        {
            true
        }
        Err(error) => return Err(format!("auth.signIn: {error}")),
    };
    if !needs_password {
        return Err("auth.signIn did not report a two-step password".to_string());
    }
    let password = password_option(&options)?;
    let body = client
        .invoke_api(&get_password_request(), &init)
        .map_err(|error| format!("account.getPassword: {error}"))?;
    let parameters = parse_password(&body).map_err(|error| format!("account.password: {error}"))?;
    if !parameters.has_password {
        return Err("the account reported no password after asking for one".to_string());
    }
    let mut random = SystemRandom::new();
    let mut private = [0u8; 256];
    random
        .fill(&mut private)
        .map_err(|error| format!("entropy: {error}"))?;
    let srp = SrpParameters {
        generator: parameters.generator,
        prime: &parameters.prime,
        salt1: &parameters.salt1,
        salt2: &parameters.salt2,
        server_public: &parameters.server_public,
        iterations: 100_000,
    };
    let proof =
        srp_client(&srp, password.as_bytes(), &private).map_err(|error| format!("srp: {error}"))?;
    let body = client
        .check_password(parameters.srp_id, &proof.public, &proof.proof, &init)
        .map_err(|error| format!("auth.checkPassword: {error}"))?;
    if !parse_authorization(&body) {
        return Err("auth.checkPassword answered without an authorization".to_string());
    }
    let stored = store_session(&client, &options)?;
    println!("signed in past two-step verification, session sealed in {stored:?}");
    client.close().map_err(|error| format!("close: {error}"))?;
    Ok(())
}

fn peer_option(options: &Options) -> Result<chat::Peer, String> {
    let raw = options
        .peer
        .as_deref()
        .ok_or_else(|| "--peer is required, for example --peer self".to_string())?;
    chat::Peer::parse(raw).map_err(|error| error.to_string())
}

fn read_line(prompt: &str, hidden: bool) -> Result<String, String> {
    let mut stderr = std::io::stderr();
    eprint!("{prompt}");
    stderr.flush().ok();
    let restore = hidden && std::env::consts::OS != "windows";
    if restore {
        Command::new("stty").arg("-echo").status().ok();
    }
    let mut line = String::new();
    let read = std::io::stdin().lock().read_line(&mut line);
    if restore {
        Command::new("stty").arg("echo").status().ok();
        eprintln!();
    }
    read.map_err(|error| format!("stdin: {error}"))?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn keygen(options: &Options) -> Result<(), String> {
    let mut random = SystemRandom::new();
    let mut key = [0u8; 32];
    random
        .fill(&mut key)
        .map_err(|error| format!("entropy: {error}"))?;
    let hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
    if options.keychain {
        store_keychain_key(&hex)?;
        println!(
            "generated a session key and stored it in the macOS keychain as {KEYCHAIN_SERVICE}"
        );
    } else {
        println!("{hex}");
        println!("export MTCORE_SESSION_KEY={hex}");
    }
    Ok(())
}

fn random_id() -> Result<i64, String> {
    let mut random = SystemRandom::new();
    let mut bytes = [0u8; 8];
    random
        .fill(&mut bytes)
        .map_err(|error| format!("entropy: {error}"))?;
    Ok(i64::from_le_bytes(bytes))
}

fn open_session(options: &Options) -> Result<MtProtoClient, String> {
    let path = session_path(options);
    let stored = stored_session(&path)?;
    let dc = stored.as_ref().map_or(options.dc, |state| state.dc);
    let client = connect(options, dc, stored)?;
    println!(
        "connected dc={} network={} session={}",
        client.dc(),
        if options.production {
            "production"
        } else {
            "test"
        },
        if path.exists() { "restored" } else { "fresh" }
    );
    Ok(client)
}

fn init_for(options: &Options) -> InitConnection<'_> {
    InitConnection {
        layer: options.layer,
        api_id: options.api_id,
        device_model: "mtcore",
        system_version: "0.1",
        app_version: "0.1",
        system_lang_code: "en",
        lang_pack: "",
        lang_code: "en",
    }
}

fn show_dialogs(options: &Options) -> Result<(), String> {
    let mut client = open_session(options)?;
    let init = init_for(options);
    let request = chat::get_dialogs_request(options.limit).map_err(|error| error.to_string())?;
    let body = client
        .invoke_api(&request, &init)
        .map_err(|error| format!("messages.getDialogs: {error}"))?;
    let dialogs = chat::parse_dialogs(&body).map_err(|error| error.to_string())?;
    for dialog in &dialogs {
        println!(
            "{} {:?} top={} unread={}{}",
            dialog.peer.label(),
            dialog.title,
            dialog.top_message,
            dialog.unread_count,
            if dialog.pinned { " pinned" } else { "" }
        );
    }
    println!("{} dialogs", dialogs.len());
    client.close().map_err(|error| format!("close: {error}"))?;
    Ok(())
}

fn show_history(options: &Options) -> Result<(), String> {
    let peer = peer_option(options)?;
    let mut client = open_session(options)?;
    let init = init_for(options);
    let request =
        chat::get_history_request(&peer, options.limit).map_err(|error| error.to_string())?;
    let body = client
        .invoke_api(&request, &init)
        .map_err(|error| format!("messages.getHistory: {error}"))?;
    let messages = chat::parse_history(&body).map_err(|error| error.to_string())?;
    for message in messages.iter().rev() {
        let text = if message.service {
            format!("<service {0} bytes>", message.text.len())
        } else {
            message.text.clone()
        };
        println!(
            "[{}] {} {} {}: {}",
            message.id,
            message.date,
            if message.out { "out" } else { "in" },
            message.peer.label(),
            text
        );
    }
    println!("{} messages", messages.len());
    client.close().map_err(|error| format!("close: {error}"))?;
    Ok(())
}

fn send_text(options: &Options) -> Result<(), String> {
    let peer = peer_option(options)?;
    let text = options
        .text
        .clone()
        .ok_or_else(|| "--text is required".to_string())?;
    let mut client = open_session(options)?;
    let init = init_for(options);
    let request = chat::send_message_request(&peer, &text, random_id()?)
        .map_err(|error| error.to_string())?;
    client
        .invoke_api(&request, &init)
        .map_err(|error| format!("messages.sendMessage: {error}"))?;
    println!("sent {} bytes to {}", text.len(), peer.label());
    client.close().map_err(|error| format!("close: {error}"))?;
    Ok(())
}

fn sync(options: &Options) -> Result<(), String> {
    let mut client = open_session(options)?;
    let init = init_for(options);
    let body = client
        .invoke_api(&chat::get_state_request(), &init)
        .map_err(|error| format!("updates.getState: {error}"))?;
    let (mut pts, mut qts, mut date) =
        chat::parse_state(&body).map_err(|error| error.to_string())?;
    println!("state pts={pts} qts={qts} date={date}");
    loop {
        let request =
            chat::get_difference_request(pts, qts, date).map_err(|error| error.to_string())?;
        let body = client
            .invoke_api(&request, &init)
            .map_err(|error| format!("updates.getDifference: {error}"))?;
        let difference = chat::parse_difference(&body).map_err(|error| error.to_string())?;
        for message in &difference.messages {
            println!(
                "[{}] {} {} {}: {}",
                message.id,
                message.date,
                if message.out { "out" } else { "in" },
                message.peer.label(),
                message.text
            );
        }
        if let Some(next) = difference.state {
            if !difference.complete && next == (pts, qts, date) {
                return Err(
                    "updates.getDifference returned a slice without advancing state".into(),
                );
            }
            (pts, qts, date) = next;
            if !difference.complete {
                continue;
            }
        } else if let Some(next_date) = difference.empty_date {
            date = next_date;
        } else if !difference.complete {
            println!("the difference was too long, a full resync is needed");
            break;
        }
        if !options.follow {
            break;
        }
        std::thread::sleep(options.interval);
    }
    client.close().map_err(|error| format!("close: {error}"))?;
    Ok(())
}

fn log_out(options: &Options) -> Result<(), String> {
    let path = session_path(options);
    let mut client = open_session(options)?;
    let init = init_for(options);
    client
        .invoke_api(&chat::log_out_request(), &init)
        .map_err(|error| format!("auth.logOut: {error}"))?;
    client.close().map_err(|error| format!("close: {error}"))?;
    match std::fs::remove_file(&path) {
        Ok(()) => println!("logged out, removed {path:?}"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            println!("logged out, there was no session file at {path:?}")
        }
        Err(error) => return Err(format!("logged out, but {path:?}: {error}")),
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "help" {
        println!("{}", usage());
        return ExitCode::from(2);
    }
    let command = args[0].clone();
    let known = [
        "check", "login", "dialogs", "history", "send", "sync", "logout", "keygen",
    ];
    let rest = if known.contains(&command.as_str()) {
        &args[1..]
    } else {
        return match args[0].as_str() {
            "--help" | "help" => {
                println!("{}", usage());
                ExitCode::SUCCESS
            }
            other => {
                eprintln!("unknown command {other}\n\n{}", usage());
                ExitCode::from(2)
            }
        };
    };
    let options = match parse(rest) {
        Ok(options) => options,
        Err(error) => {
            eprintln!("{error}\n\n{}", usage());
            return ExitCode::from(2);
        }
    };
    let outcome = match command.as_str() {
        "login" => login(options),
        "dialogs" => show_dialogs(&options),
        "history" => show_history(&options),
        "send" => send_text(&options),
        "sync" => sync(&options),
        "logout" => log_out(&options),
        "keygen" => keygen(&options),
        _ => run(options),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("failed: {error}");
            ExitCode::FAILURE
        }
    }
}
