use mtcore_crypto::{SeededRandom, ige_decrypt, ige_encrypt, sha256};
use mtcore_protocol::{AuthKey, Session};
use mtcore_schema::Schema;
use std::time::{Duration, Instant};

fn report(label: &str, iterations: u32, elapsed: Duration) {
    println!(
        "{label:<28} {:>10.3} us/op",
        elapsed.as_secs_f64() * 1e6 / f64::from(iterations)
    );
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

    let auth_key = AuthKey::new([3u8; 256]);
    let body = vec![0u8; 128];
    let mut random = SeededRandom::from_seed([9u8; 32]);
    let start = Instant::now();
    for _ in 0..iterations {
        let mut session = Session::new(auth_key.clone(), 7, 11).expect("session");
        let (payload, _) = session
            .encode_single(&body, true, 1_783_000_000, &mut random)
            .expect("encode");
        std::hint::black_box(payload);
    }
    report("session seal 128B", iterations, start.elapsed());

    let mut payloads = Vec::with_capacity(iterations as usize);
    for _ in 0..iterations {
        let mut session = Session::new(auth_key.clone(), 7, 11).expect("session");
        let (payload, _) = session
            .encode_single(&body, true, 1_783_000_000, &mut random)
            .expect("encode");
        payloads.push(payload);
    }
    let start = Instant::now();
    for payload in &payloads {
        let mut session = Session::new(auth_key.clone(), 7, 11).expect("session");
        std::hint::black_box(session.decode(payload).is_ok());
    }
    report("session open 128B", iterations, start.elapsed());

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
        "{:<28} {:>10.3} ms/op ({} constructors, {} bytes)",
        "schema parse",
        start.elapsed().as_secs_f64() * 1e3,
        schema.len(),
        text.len()
    );
    let start = Instant::now();
    for _ in 0..iterations {
        std::hint::black_box(schema.decode(&dc_options).expect("decode"));
    }
    report("schema decode 2 dcOption", iterations, start.elapsed());

    let arrow = mtcore_protocol::generated::ids::DC_OPTION;
    assert_eq!(arrow, 0x18b7_a10d);
}
