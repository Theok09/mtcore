use mtcore_crypto::SeededRandom;
use mtcore_protocol::{AuthKey, Session};
use std::time::{Duration, Instant};

fn main() {
    let mut random = SeededRandom::from_seed([9u8; 32]);
    let auth_key = AuthKey::new([7u8; 256]);
    let body = vec![0x42u8; 128];
    let iterations = 20_000;
    let mut encode_time = Duration::ZERO;
    let mut decode_time = Duration::ZERO;
    for _ in 0..iterations {
        let mut client = Session::new(auth_key.clone(), 5, 9).expect("session");
        let start = Instant::now();
        let (payload, _) = client
            .encode_single(&body, true, 1_783_000_000, &mut random)
            .expect("encode");
        encode_time += start.elapsed();
        let mut server = Session::new(auth_key.clone(), 5, 9).expect("session");
        let start = Instant::now();
        let _ = server.decode(&payload);
        decode_time += start.elapsed();
    }
    println!(
        "encode: {:.2} us/op, decode: {:.2} us/op, payload {} bytes",
        encode_time.as_secs_f64() * 1e6 / iterations as f64,
        decode_time.as_secs_f64() * 1e6 / iterations as f64,
        body.len()
    );
}
