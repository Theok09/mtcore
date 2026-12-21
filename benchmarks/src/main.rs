use mtcore_crypto::{SeededRandom, ige_decrypt, ige_encrypt, sha256, sha256_pair};
use mtcore_framing::{Decode, Decoder, Encoder, Transport};
use mtcore_protocol::{AuthKey, Incoming, Session};
use mtcore_schema::Schema;
use mtcore_tl::{TlReader, TlWriter};
use std::time::{Duration, Instant};

fn report(label: &str, iterations: u32, elapsed: Duration) {
    println!(
        "{label:<30} {:>10.3} us/op",
        elapsed.as_secs_f64() * 1e6 / f64::from(iterations)
    );
}

const SERVER_KEY_OFFSET: usize = 8;

fn server_keys(auth_key: &mtcore_protocol::AuthKey, msg_key: &[u8]) -> ([u8; 32], [u8; 32]) {
    let key = auth_key.as_bytes();
    let mut first_input = Vec::with_capacity(36);
    first_input.extend_from_slice(msg_key);
    first_input.extend_from_slice(&key[SERVER_KEY_OFFSET..SERVER_KEY_OFFSET + 36]);
    let first = sha256(&first_input);
    let mut second_input = Vec::with_capacity(36);
    second_input.extend_from_slice(&key[40 + SERVER_KEY_OFFSET..76 + SERVER_KEY_OFFSET]);
    second_input.extend_from_slice(msg_key);
    let second = sha256(&second_input);
    let mut aes_key = [0u8; 32];
    aes_key[..8].copy_from_slice(&first[..8]);
    aes_key[8..24].copy_from_slice(&second[8..24]);
    aes_key[24..].copy_from_slice(&first[24..32]);
    let mut aes_iv = [0u8; 32];
    aes_iv[..8].copy_from_slice(&second[..8]);
    aes_iv[8..24].copy_from_slice(&first[8..24]);
    aes_iv[24..].copy_from_slice(&second[24..32]);
    (aes_key, aes_iv)
}

fn server_seal(auth_key: &mtcore_protocol::AuthKey, body: &[u8], msg_id: i64) -> Vec<u8> {
    let mut plaintext = Vec::with_capacity(32 + body.len() + 16);
    plaintext.extend_from_slice(&11i64.to_le_bytes());
    plaintext.extend_from_slice(&7i64.to_le_bytes());
    plaintext.extend_from_slice(&msg_id.to_le_bytes());
    plaintext.extend_from_slice(&1i32.to_le_bytes());
    plaintext.extend_from_slice(&(body.len() as i32).to_le_bytes());
    plaintext.extend_from_slice(body);
    let padding = 12 + (16 - (plaintext.len() + 12) % 16) % 16;
    plaintext.resize(plaintext.len() + padding, 0x11);
    let digest = sha256_pair(
        &auth_key.as_bytes()[88 + SERVER_KEY_OFFSET..120 + SERVER_KEY_OFFSET],
        &plaintext,
    );
    let msg_key: [u8; 16] = digest[8..24].try_into().expect("msg key");
    let (aes_key, aes_iv) = server_keys(auth_key, &msg_key);
    ige_encrypt(&aes_key, &aes_iv, &mut plaintext).expect("encrypt");
    let mut payload = Vec::with_capacity(24 + plaintext.len());
    payload.extend_from_slice(&auth_key.id().to_le_bytes());
    payload.extend_from_slice(&msg_key);
    payload.extend_from_slice(&plaintext);
    payload
}

fn percentile(samples: &mut [Duration], fraction: f64) -> Duration {
    samples.sort_unstable();
    let index = ((samples.len() as f64 - 1.0) * fraction).round() as usize;
    samples.get(index).copied().unwrap_or_default()
}

fn main() {
    let iterations = 20_000;

    let mut block = vec![0x5au8; 192];
    let key = [1u8; 32];
    let iv = [2u8; 32];
    let start = Instant::now();
    for _ in 0..iterations {
        ige_encrypt(&key, &iv, &mut block).expect("encrypt");
    }
    report("ige encrypt 192B", iterations, start.elapsed());
    let start = Instant::now();
    for _ in 0..iterations {
        ige_decrypt(&key, &iv, &mut block).expect("decrypt");
    }
    report("ige decrypt 192B", iterations, start.elapsed());

    let start = Instant::now();
    for _ in 0..iterations {
        std::hint::black_box(sha256(std::hint::black_box(&block)));
    }
    report("sha256 192B", iterations, start.elapsed());

    let start = Instant::now();
    let mut total = 0usize;
    for _ in 0..iterations {
        let mut writer = TlWriter::new(128);
        writer.write_u32(0x7abe_77ec).expect("id");
        writer.write_i64(1234).expect("ping id");
        writer.write_str("mtcore").expect("string");
        let body = writer.into_vec();
        total += body.len();
        let mut reader = TlReader::new(&body, body.len(), 4);
        std::hint::black_box(reader.read_u32().expect("id"));
        std::hint::black_box(reader.read_i64().expect("ping id"));
        std::hint::black_box(reader.read_str().expect("string"));
    }
    report("tl encode+decode", iterations, start.elapsed());
    assert!(total > 0);

    let transport = Transport::Intermediate;
    let mut encoder = Encoder::new(transport, 1024);
    let payload = encoder.encode(&[0xabu8; 128], &[]).expect("frame").to_vec();
    let mut stream = Vec::with_capacity(payload.len() * 1024);
    for _ in 0..1024 {
        stream.extend_from_slice(&payload);
    }
    let mut decoder = Decoder::new(transport, 1024);
    let start = Instant::now();
    let mut offset = 0usize;
    let mut frames = 0usize;
    while let Ok(Decode::Item { consumed, .. }) = decoder.decode(&stream[offset..]) {
        frames += 1;
        offset += consumed;
        if frames == 1024 {
            break;
        }
    }
    let elapsed = start.elapsed();
    println!(
        "{:<30} {:>10.3} GB/s",
        "transport parse",
        (1024 * 128) as f64 / elapsed.as_secs_f64() / 1e9
    );

    let auth_key = AuthKey::new([3u8; 256]);
    let body = vec![0u8; 128];
    let mut random = SeededRandom::from_seed([9u8; 32]);
    let start = Instant::now();
    for _ in 0..iterations {
        let mut session = Session::new(auth_key.clone(), 7, 11).expect("session");
        let (sealed, _) = session
            .encode_single(&body, true, 1_783_000_000, &mut random)
            .expect("encode");
        std::hint::black_box(sealed);
    }
    report("session seal 128B", iterations, start.elapsed());

    let payloads: Vec<Vec<u8>> = (0..iterations)
        .map(|index| {
            server_seal(
                &auth_key,
                &body,
                1_783_000_000_000_000_001 + i64::from(index) * 4,
            )
        })
        .collect();
    let mut samples = Vec::with_capacity(payloads.len());
    for payload in &payloads {
        let mut session = Session::new(auth_key.clone(), 7, 11).expect("session");
        let start = Instant::now();
        let decoded = session.decode(payload).expect("decode");
        samples.push(start.elapsed());
        assert!(!decoded.is_empty());
    }
    let total: Duration = samples.iter().sum();
    report("session open 128B", payloads.len() as u32, total);
    println!(
        "{:<30} p50 {:>7.3} p95 {:>7.3} p99 {:>7.3} us",
        "open latency",
        percentile(&mut samples, 0.50).as_secs_f64() * 1e6,
        percentile(&mut samples, 0.95).as_secs_f64() * 1e6,
        percentile(&mut samples, 0.99).as_secs_f64() * 1e6
    );

    let mut rpc_body = Vec::new();
    rpc_body.extend_from_slice(&0xf35c_6d01u32.to_le_bytes());
    rpc_body.extend_from_slice(&77i64.to_le_bytes());
    rpc_body.extend_from_slice(&[0x34u8, 0x12, 0x00, 0x00]);
    let start = Instant::now();
    for _ in 0..iterations {
        let mut reader = TlReader::new(&rpc_body, rpc_body.len(), 4);
        let constructor = reader.read_u32().expect("constructor");
        let request_id = reader.read_i64().expect("request id");
        let result = reader.read_raw(reader.remaining()).expect("result");
        std::hint::black_box((constructor, request_id, result.len()));
    }
    report("rpc dispatch", iterations, start.elapsed());

    let mut dc_options = Vec::new();
    dc_options.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
    dc_options.extend_from_slice(&2u32.to_le_bytes());
    for id in [2i32, 4] {
        dc_options.extend_from_slice(&0x18b7_a10du32.to_le_bytes());
        dc_options.extend_from_slice(&0i32.to_le_bytes());
        dc_options.extend_from_slice(&id.to_le_bytes());
        dc_options.push(14);
        dc_options.extend_from_slice(b"149.154.167.4");
        dc_options.extend_from_slice(&[0, 0]);
        dc_options.extend_from_slice(&443i32.to_le_bytes());
    }
    let text = Schema::vendored_text();
    let start = Instant::now();
    let schema = Schema::parse(text).expect("parse");
    println!(
        "{:<30} {:>10.3} ms/op ({} constructors)",
        "schema parse",
        start.elapsed().as_secs_f64() * 1e3,
        schema.len()
    );
    let mut samples = Vec::with_capacity(iterations as usize);
    for _ in 0..iterations {
        let start = Instant::now();
        let value = schema.decode(&dc_options).expect("decode");
        samples.push(start.elapsed());
        std::hint::black_box(value);
    }
    let total: Duration = samples.iter().sum();
    report("schema decode 2 dcOption", iterations, total);
    println!(
        "{:<30} p50 {:>7.3} p95 {:>7.3} p99 {:>7.3} us",
        "schema decode latency",
        percentile(&mut samples, 0.50).as_secs_f64() * 1e6,
        percentile(&mut samples, 0.95).as_secs_f64() * 1e6,
        percentile(&mut samples, 0.99).as_secs_f64() * 1e6
    );

    let start = Instant::now();
    let sessions: Vec<Session> = (0..10_000)
        .map(|index| Session::new(auth_key.clone(), index + 1, 11).expect("session"))
        .collect();
    let elapsed = start.elapsed();
    println!(
        "{:<30} {:>10.0} sessions/s ({} bytes each)",
        "session churn",
        10_000.0 / elapsed.as_secs_f64(),
        std::mem::size_of_val(&sessions[0])
    );
    drop(sessions);

    if let Ok(path) = std::env::current_exe() {
        if let Ok(metadata) = std::fs::metadata(path) {
            println!(
                "{:<30} {:>10.2} MiB",
                "benchmark binary size",
                metadata.len() as f64 / (1024.0 * 1024.0)
            );
        }
    }

    let incoming = [Incoming::Pong {
        ping_id: 1,
        message_id: 2,
    }];
    assert_eq!(incoming.len(), 1);
}
