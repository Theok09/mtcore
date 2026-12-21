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

const PRODUCTION_KEY: &str = "-----BEGIN RSA PUBLIC KEY-----\n\
MIIBCgKCAQEA6LszBcC1LGzyr992NzE0ieY+BSaOW622Aa9Bd4ZHLl+TuFQ4lo4g\n\
5nKaMBwK/BIb9xUfg0Q29/2mgIR6Zr9krM7HjuIcCzFvDtr+L0GQjae9H0pRB2OO\n\
62cECs5HKhT5DZ98K33vmWiLowc621dQuwKWSQKjWf50XYFw42h21P2KXUGyp2y/\n\
+aEyZ+uVgLLQbRA1dEjSDZ2iGRy12Mk5gpYc397aYp438fsJoHIgJ2lgMv5h7WY9\n\
t6N/byY9Nw9p21Og3AoXSL2q/2IJ1WRUhebgAdGVMlV1fkuOQoEzR7EdpqtQD9Cs\n\
5+bfo3Nhmcyvk5ftB0WkJ9z6bNZ7yxrP8wIDAQAB\n\
-----END RSA PUBLIC KEY-----\n";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let api_id: i32 = std::env::var("MTCORE_API_ID")
        .map_err(|_| "set MTCORE_API_ID")?
        .parse()
        .map_err(|_| "MTCORE_API_ID must be a number")?;
    let _api_hash = std::env::var("MTCORE_API_HASH").map_err(|_| "set MTCORE_API_HASH")?;
    let layer: i32 = std::env::var("MTCORE_LAYER")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(181);
    let test = std::env::var("MTCORE_PRODUCTION").is_err();
    let transport = match std::env::var("MTCORE_TRANSPORT").as_deref() {
        Ok("abridged") => Transport::Abridged,
        Ok("full") => Transport::Full,
        _ => Transport::Intermediate,
    };
    let target = if test {
        SocketAddr::from((Ipv4Addr::new(149, 154, 167, 40), 443))
    } else {
        SocketAddr::from((Ipv4Addr::new(149, 154, 167, 50), 443))
    };

    let mut client = MtProtoClient::connect(ClientConfig {
        address: target,
        dc: 2,
        test,
        transport,
        limits: ResourceLimits::default(),
        budget: MemoryBudget::new(8 * 1024 * 1024),
        timeout: Duration::from_secs(10),
        server_keys: vec![RsaPublicKey::from_pem(if test {
            TEST_DC_KEY
        } else {
            PRODUCTION_KEY
        })?],
        session_id: None,
        obfuscate: std::env::var("MTCORE_OBFUSCATE").is_ok(),
        temporary_key_expiry: None,
        max_attempts: 3,
        max_flood_wait: Duration::from_secs(5),
        resume: None,
    })?;
    println!(
        "connected to dc {} ({}) layer {}",
        client.dc(),
        if test { "test" } else { "production" },
        layer
    );
    let init = InitConnection {
        layer,
        api_id,
        device_model: "mtcore",
        system_version: "0.1",
        app_version: "0.1",
        system_lang_code: "en",
        lang_pack: "",
        lang_code: "en",
    };
    match client.invoke_api(&0x1fb33026u32.to_le_bytes(), &init) {
        Ok(body) => println!("getNearestDc: {} bytes {}", body.len(), hex(&body)),
        Err(error) => println!("getNearestDc failed: {error}"),
    }
    match client.get_config(&init) {
        Ok(config) => {
            println!(
                "config: this_dc {} webfile_dc {} test_mode {} date {} expires {} options {}",
                config.this_dc,
                config.webfile_dc_id,
                config.test_mode,
                config.date,
                config.expires,
                config.dc_options.len()
            );
            for option in config.dc_options.iter().take(12) {
                println!(
                    "  dc {} {} media_only={} tcpo_only={} cdn={} ipv6={}",
                    option.id,
                    option.endpoint(),
                    option.media_only,
                    option.tcpo_only,
                    option.cdn,
                    option.ipv6
                );
            }
        }
        Err(error) => println!("get_config failed: {error}"),
    }
    if std::env::var("MTCORE_PROBE_LOGIN").is_ok() {
        let api_hash = std::env::var("MTCORE_API_HASH").map_err(|_| "set MTCORE_API_HASH")?;
        let phone =
            std::env::var("MTCORE_PROBE_PHONE").unwrap_or_else(|_| "+9996612345".to_string());
        match client.send_code(&phone, api_id, &api_hash, &init) {
            Ok(body) => println!(
                "sendCode: {} bytes {}",
                body.len(),
                hex(&body[..body.len().min(24)])
            ),
            Err(error) => println!("sendCode rejected as expected: {error}"),
        }
    }
    client.close()?;
    Ok(())
}
