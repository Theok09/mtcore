use mtcore_crypto::{RandomSource, SystemRandom, ige_decrypt, ige_encrypt, sha256};
use std::time::Instant;

fn probe() {
    let n = 50_000;
    let mut data = vec![3u8; 192];
    let key = [1u8; 32];
    let iv = [2u8; 32];
    let start = Instant::now();
    for _ in 0..n {
        std::hint::black_box(sha256(std::hint::black_box(&data)));
    }
    println!(
        "sha256 192B: {:.3} us",
        start.elapsed().as_secs_f64() * 1e6 / n as f64
    );
    let start = Instant::now();
    for _ in 0..n {
        ige_encrypt(&key, &iv, &mut data).unwrap();
        ige_decrypt(&key, &iv, &mut data).unwrap();
    }
    println!(
        "ige enc+dec 192B: {:.3} us",
        start.elapsed().as_secs_f64() * 1e6 / n as f64
    );
    let mut random = SystemRandom::new();
    let mut scratch = vec![0u8; 96];
    let start = Instant::now();
    for _ in 0..n {
        random.fill(&mut scratch).unwrap();
    }
    println!(
        "random 96B: {:.3} us",
        start.elapsed().as_secs_f64() * 1e6 / n as f64
    );
    let start = Instant::now();
    for _ in 0..n {
        let mut v = Vec::with_capacity(224);
        v.extend_from_slice(&data);
        std::hint::black_box(v);
    }
    println!(
        "alloc+copy 224B: {:.3} us",
        start.elapsed().as_secs_f64() * 1e6 / n as f64
    );
}

fn throughput() {
    let n = 2_000;
    let mut data = vec![3u8; 16 * 1024];
    let key = [1u8; 32];
    let iv = [2u8; 32];
    let start = Instant::now();
    for _ in 0..n {
        ige_encrypt(&key, &iv, &mut data).unwrap();
    }
    let elapsed = start.elapsed();
    println!(
        "ige throughput: {:.0} MB/s",
        (n * data.len()) as f64 / elapsed.as_secs_f64() / 1e6
    );
    let start = Instant::now();
    for _ in 0..n {
        std::hint::black_box(sha256(std::hint::black_box(&data)));
    }
    println!(
        "sha256 throughput: {:.0} MB/s",
        (n * data.len()) as f64 / start.elapsed().as_secs_f64() / 1e6
    );
}

fn main() {
    probe();
    throughput();
}
