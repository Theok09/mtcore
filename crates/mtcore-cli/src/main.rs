use mtcore_client::{ClientConfig, InitConnection, MtProtoClient};
use mtcore_crypto::RsaPublicKey;
use mtcore_framing::Transport;
use mtcore_types::{MemoryBudget, ResourceLimits};
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::process::ExitCode;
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
    "mtcore check [options]

connects to a Telegram data centre and reports what came back.

options
  --dc <n>                 data centre to use, default 2
  --production             use the production data centre instead of test
  --transport <name>       abridged, intermediate or full, default intermediate
  --obfuscate              wrap the transport in the obfuscated header
  --layer <n>              layer sent in initConnection, default 181
  --address <host:port>    dial this address instead of the data centre, for a tunnel
  --timeout <seconds>      connect timeout, default 10

environment
  MTCORE_API_ID            api id from my.telegram.org
  MTCORE_API_HASH          api hash from my.telegram.org"
        .to_string()
}

struct Options {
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

fn data_centre(options: &Options) -> SocketAddr {
    let (host, port) = match (options.production, options.dc) {
        (false, 2) => ([149u8, 154, 167, 40], 443),
        (true, 1) => ([149u8, 154, 175, 51], 443),
        (true, 3) => ([149u8, 154, 175, 99], 443),
        (true, 4) => ([149u8, 154, 167, 91], 443),
        (true, 5) => ([91u8, 108, 56, 217], 443),
        _ => ([149u8, 154, 167, 50], 443),
    };
    SocketAddr::from((Ipv4Addr::new(host[0], host[1], host[2], host[3]), port))
}

fn run(options: Options) -> Result<(), String> {
    let address = options.address.unwrap_or_else(|| data_centre(&options));
    let key = if options.production {
        PRODUCTION_KEY
    } else {
        TEST_DC_KEY
    };
    let mut client = MtProtoClient::connect(ClientConfig {
        address,
        dc: options.dc,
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
        resume: None,
    })
    .map_err(|error| format!("connect to {address}: {error}"))?;
    println!(
        "connected dc={} network={} transport={:?} obfuscated={} address={}",
        client.dc(),
        if options.production {
            "production"
        } else {
            "test"
        },
        options.transport,
        options.obfuscate,
        address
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "help" {
        println!("{}", usage());
        return ExitCode::from(2);
    }
    let rest = if args[0] == "check" {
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
    match run(options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("failed: {error}");
            ExitCode::FAILURE
        }
    }
}
