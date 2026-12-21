use mtcore_client::{ClientConfig, InitConnection, MtProtoClient};
use mtcore_crypto::RsaPublicKey;
use mtcore_framing::Transport;
use mtcore_types::{MemoryBudget, ResourceLimits};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

const TEST_DC_KEY: &str = "-----BEGIN RSA PUBLIC KEY-----\n\
MIIBCgKCAQEAyMEdY1aR+sCR3ZSJrtztKTKqigvO/vBfqACJLZtS7QMgCGXJ6XIR\n\
yy7mx66W0/sOFa7/1mAZtEoIokDP3ShoqF4fVNb6XeqgQfaUHd8wJpDWHcR2OFwv\n\
plUUI1PLTktZ9uW2WE23b+ixNwJjJGwBDJPQEQFBE+vfmH0JP503wr5INS1poWg/\n\
j25sIWeYPHYeOrFp/eXaqhISP6G+q2IeTaWTXpwZj4LzXq5YOpk4bYEQ6mvRq7D1\n\
aHWfYmlEGepfaYR8Q0YqvvhYtMte3ITnuSJs171+GDqpdKcSwHnd6FudwGO4pcCO\n\
j4WcDuXc2CTHgH8gFTNhp/Y8/SpDOhvn9QIDAQAB\n\
-----END RSA PUBLIC KEY-----\n";

const HELP_GET_NEAREST_DC: u32 = 0x1fb3_3026;
const HELP_GET_CONFIG: u32 = 0xc4f9_186b;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let address = SocketAddr::from((Ipv4Addr::new(149, 154, 167, 40), 443));
    let key = RsaPublicKey::from_pem(TEST_DC_KEY)?;
    println!("server key fingerprint {}", key.fingerprint());
    let mut client = MtProtoClient::connect(ClientConfig {
        address,
        dc: 2,
        test: true,
        transport: Transport::Intermediate,
        limits: ResourceLimits::default(),
        budget: MemoryBudget::new(4 * 1024 * 1024),
        timeout: Duration::from_secs(15),
        server_keys: vec![key],
        session_id: None,
        obfuscate: std::env::var("MTCORE_OBFUSCATE").is_ok(),
        temporary_key_expiry: std::env::var("MTCORE_TEMPORARY_KEY")
            .ok()
            .and_then(|value| value.parse::<i32>().ok()),
        max_attempts: 3,
        max_flood_wait: std::time::Duration::from_secs(0),
        resume: None,
    })
    .map_err(|error| format!("handshake failed: {error}"))?;
    println!("mode {:?} dc {}", client.mode(), client.dc());
    println!(
        "auth key id {} server time {} clock offset {}s salt {}",
        client.auth_key().expect("auth key").id(),
        client.server_time(),
        client.clock_offset(),
        client.session_salt()
    );
    let ping_id = client
        .ping(0x0123_4567_89ab_cdef)
        .map_err(|error| format!("ping failed: {error}"))?;
    println!("ping -> pong {ping_id:#018x}");
    let salts = client
        .get_future_salts(4)
        .map_err(|error| format!("future salts failed: {error}"))?;
    println!("future salts {}", salts.len());
    for salt in &salts {
        println!(
            "  salt {} valid {}..{}",
            salt.salt, salt.valid_since, salt.valid_until
        );
    }
    match std::env::var("MTCORE_API_ID")
        .ok()
        .and_then(|value| value.parse::<i32>().ok())
    {
        Some(api_id) => {
            let init = InitConnection {
                layer: 198,
                api_id,
                device_model: "mtcore",
                system_version: std::env::consts::OS,
                app_version: env!("CARGO_PKG_VERSION"),
                system_lang_code: "en",
                lang_pack: "",
                lang_code: "en",
            };
            for (name, constructor) in [
                ("help.getNearestDc", HELP_GET_NEAREST_DC),
                ("help.getConfig", HELP_GET_CONFIG),
            ] {
                let mut query = Vec::new();
                query.extend_from_slice(&constructor.to_le_bytes());
                match client.invoke_api(&query, &init) {
                    Ok(response) => println!(
                        "{name} returned constructor {:#010x} with {} bytes",
                        u32::from_le_bytes(response[..4].try_into()?),
                        response.len()
                    ),
                    Err(error) => println!("{name} failed: {error}"),
                }
            }
        }
        None => println!("set MTCORE_API_ID to exercise an API-level query"),
    }
    client.close().ok();
    Ok(())
}
