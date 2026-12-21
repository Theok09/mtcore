use mtcore_crypto::RandomSource;
use mtcore_crypto::{SeededRandom, ige_decrypt, ige_encrypt, sha256, sha256_pair};
use mtcore_framing::{Decode, Decoder, Encoder, Transport};
use mtcore_protocol::parallel::WorkerPool;
use mtcore_protocol::{AuthKey, Incoming, Session, open_frame};
use mtcore_schema::Schema;
use mtcore_tl::{TlReader, TlWriter};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

struct CountingAllocator;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static ALLOCATED_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        ALLOCATED_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        ALLOCATED_BYTES.fetch_add(size.saturating_sub(layout.size()), Ordering::Relaxed);
        unsafe { System.realloc(pointer, layout, size) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn measure_allocations(label: &str, iterations: u32, mut work: impl FnMut()) {
    let allocations = ALLOCATIONS.load(Ordering::Relaxed);
    let bytes = ALLOCATED_BYTES.load(Ordering::Relaxed);
    for _ in 0..iterations {
        work();
    }
    let allocations = ALLOCATIONS.load(Ordering::Relaxed) - allocations;
    let bytes = ALLOCATED_BYTES.load(Ordering::Relaxed) - bytes;
    println!(
        "{label:<30} {:>10.2} allocs/op {:>10.1} bytes/op",
        allocations as f64 / f64::from(iterations),
        bytes as f64 / f64::from(iterations)
    );
}

fn process_cpu_seconds() -> f64 {
    let pid = std::process::id().to_string();
    let output = std::process::Command::new("ps")
        .args(["-o", "time=", "-p", &pid])
        .output();
    let text = match output {
        Ok(output) => String::from_utf8_lossy(&output.stdout).trim().to_string(),
        Err(_) => return 0.0,
    };
    let mut parts = text.split(':').rev();
    let seconds: f64 = parts
        .next()
        .and_then(|part| part.parse().ok())
        .unwrap_or(0.0);
    let minutes: f64 = parts
        .next()
        .and_then(|part| part.parse().ok())
        .unwrap_or(0.0);
    let hours: f64 = parts
        .next()
        .and_then(|part| part.parse().ok())
        .unwrap_or(0.0);
    hours * 3600.0 + minutes * 60.0 + seconds
}

fn report(label: &str, iterations: u32, elapsed: Duration) {
    println!(
        "{label:<30} {:>10.3} us/op",
        elapsed.as_secs_f64() * 1e6 / f64::from(iterations)
    );
}

const SERVER_KEY_OFFSET: usize = 8;

fn server_keys(auth_key: &mtcore_protocol::AuthKey, msg_key: &[u8]) -> ([u8; 32], [u8; 32]) {
    let key = auth_key.as_bytes();
    let mut first_input = Vec::with_capacity(52);
    first_input.extend_from_slice(msg_key);
    first_input.extend_from_slice(&key[SERVER_KEY_OFFSET..SERVER_KEY_OFFSET + 36]);
    let first = sha256(&first_input);
    let mut second_input = Vec::with_capacity(52);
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
        std::hint::black_box(mtcore_crypto::IgeCipher::new(&key));
    }
    report("ige cipher setup", iterations, start.elapsed());
    let prepared = mtcore_crypto::IgeCipher::new(&key);
    let mut prepared_block = vec![0x5au8; 192];
    let start = Instant::now();
    for _ in 0..iterations {
        prepared.encrypt(&iv, &mut prepared_block).expect("encrypt");
    }
    report("ige encrypt prepared 192B", iterations, start.elapsed());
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
    for _ in 0..1_000 {
        let stream = SeededRandom::from_system().expect("stream");
        std::hint::black_box(&stream);
    }
    report("seeded random from system", 1_000, start.elapsed());
    let mut padding_stream = SeededRandom::from_seed([21u8; 32]);
    let mut padding_block = [0u8; 64];
    let start = Instant::now();
    for _ in 0..iterations {
        padding_stream.fill(&mut padding_block).expect("random");
    }
    report("padding keystream 64B", iterations, start.elapsed());
    let mut padding_stream = SeededRandom::from_seed([22u8; 32]);
    let start = Instant::now();
    for _ in 0..iterations {
        let mut choice = [0u8; 1];
        padding_stream.fill(&mut choice).expect("random");
        let mut padding = [0u8; 48];
        padding_stream.fill(&mut padding).expect("random");
        std::hint::black_box((choice, padding));
    }
    report("padding stream 49B", iterations, start.elapsed());
    let auth_bytes = [3u8; 256];
    let msg_key = [9u8; 16];
    let auth_key_ref = mtcore_protocol::AuthKey::new(auth_bytes);
    let start = Instant::now();
    for _ in 0..iterations {
        let (derived, _iv) = mtcore_protocol::session_message_keys(&auth_key_ref, &msg_key, 0);
        std::hint::black_box(derived);
    }
    report("session message keys", iterations, start.elapsed());
    let start = Instant::now();
    for _ in 0..iterations {
        let frame: Vec<u8> = Vec::with_capacity(240);
        std::hint::black_box(frame);
    }
    report("frame allocation 240B", iterations, start.elapsed());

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
    let large_body = vec![0x5au8; 4096];
    let mut large_random = SeededRandom::from_seed([13u8; 32]);
    let mut large_session = Session::new(auth_key.clone(), 9, 11).expect("session");
    let mut large_payloads: Vec<Vec<u8>> = (0..2_000)
        .map(|index| {
            server_seal(
                &auth_key,
                &large_body,
                1_783_000_000_000_000_001 + i64::from(index) * 4,
            )
        })
        .collect();
    let mut peer = Session::new(auth_key.clone(), 7, 11).expect("session");
    let mut opened = 0usize;
    let start = Instant::now();
    for payload in &large_payloads {
        if peer.decode(payload).is_ok() {
            opened += 1;
        }
    }
    let elapsed = start.elapsed();
    assert_eq!(opened, large_payloads.len());
    println!(
        "{:<30} {:>10.1} MB/s",
        "session open 4KiB",
        (large_payloads.len() as f64 * large_body.len() as f64) / elapsed.as_secs_f64() / 1e6
    );
    large_payloads.truncate(64);
    let start = Instant::now();
    for _ in 0..600 {
        let (sealed, _) = large_session
            .encode_single(&large_body, true, 1_790_000_000, &mut large_random)
            .expect("encode");
        std::hint::black_box(sealed);
    }
    let elapsed = start.elapsed();
    println!(
        "{:<30} {:>10.1} MB/s",
        "session seal 4KiB",
        (600.0 * large_body.len() as f64) / elapsed.as_secs_f64() / 1e6
    );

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
    let mut borrowed_samples = Vec::with_capacity(iterations as usize);
    for _ in 0..iterations {
        let start = Instant::now();
        let value = schema.decode_borrowed(&dc_options).expect("decode");
        borrowed_samples.push(start.elapsed());
        std::hint::black_box(value);
    }
    let borrowed_total: Duration = borrowed_samples.iter().sum();
    report(
        "schema decode borrowed 2 dcOption",
        iterations,
        borrowed_total,
    );
    println!(
        "{:<30} p50 {:>7.3} p95 {:>7.3} p99 {:>7.3} us",
        "schema decode latency",
        percentile(&mut samples, 0.50).as_secs_f64() * 1e6,
        percentile(&mut samples, 0.95).as_secs_f64() * 1e6,
        percentile(&mut samples, 0.99).as_secs_f64() * 1e6
    );

    let shared_key = std::sync::Arc::new(auth_key.clone());
    let start = Instant::now();
    let sessions: Vec<Session> = (0..10_000)
        .map(|index| {
            Session::with_shared_key(std::sync::Arc::clone(&shared_key), index + 1, 11)
                .expect("session")
        })
        .collect();
    let elapsed = start.elapsed();
    println!(
        "{:<30} {:>10.0} sessions/s ({} bytes each)",
        "session churn",
        10_000.0 / elapsed.as_secs_f64(),
        std::mem::size_of_val(&sessions[0])
    );
    drop(sessions);

    let mut seal_session = Session::new(auth_key.clone(), 7, 11).expect("session");
    measure_allocations("session seal allocations", 2_000, || {
        let (sealed, _) = seal_session
            .encode_single(&body, true, 1_783_000_000, &mut random)
            .expect("encode");
        std::hint::black_box(sealed);
    });
    let mut open_session = Session::new(auth_key.clone(), 7, 11).expect("session");
    let mut payload_index = 0usize;
    measure_allocations("session open allocations", 2_000, || {
        payload_index = (payload_index + 1) % payloads.len();
        std::hint::black_box(open_session.decode(&payloads[payload_index]).is_ok());
    });
    let mut owned_session = Session::new(auth_key.clone(), 7, 11).expect("session");
    let bodies: Vec<Vec<u8>> = (0..2_000).map(|_| body.clone()).collect();
    let mut bodies = bodies.into_iter();
    measure_allocations("session seal owned allocations", 2_000, || {
        let next = bodies.next().unwrap_or_default();
        let (sealed, _) = owned_session
            .encode_owned(next, true, 1_783_000_000, &mut random)
            .expect("encode");
        std::hint::black_box(sealed);
    });
    let mut seal_buffer = Vec::new();
    let mut scratch_session = Session::new(auth_key.clone(), 7, 11).expect("session");
    measure_allocations("session seal into buffer", 2_000, || {
        let id = scratch_session
            .seal_into(&mut seal_buffer, &body, true, 1_783_000_000, &mut random)
            .expect("seal");
        std::hint::black_box((id, seal_buffer.len()));
    });
    let mut open_buffer = Vec::new();
    let mut open_session_into = Session::new(auth_key.clone(), 7, 11).expect("session");
    let mut into_index = 0usize;
    let parallel_frames: Vec<Vec<u8>> = large_payloads.iter().take(64).cloned().collect();
    let parallel_borrowed: Vec<&[u8]> = parallel_frames
        .iter()
        .map(|frame| frame.as_slice())
        .collect();
    let mut serial_session = Session::new(auth_key.clone(), 7, 11).expect("session");
    let start = Instant::now();
    for frame in &parallel_borrowed {
        let mut items = Vec::new();
        serial_session
            .decode_into(frame, &mut items)
            .expect("decode");
        std::hint::black_box(items.len());
    }
    let elapsed = start.elapsed();
    println!(
        "{:<30} {:>10.1} MB/s",
        "frames serial 4KiB x64",
        (parallel_borrowed.len() as f64 * 4096.0) / elapsed.as_secs_f64() / 1e6
    );
    for workers in [2usize, 4, 8] {
        let mut session = Session::new(auth_key.clone(), 7, 11).expect("session");
        let mut items = Vec::new();
        let start = Instant::now();
        session
            .decode_frames_parallel(&parallel_borrowed, workers, &mut items)
            .expect("parallel decode");
        let elapsed = start.elapsed();
        println!(
            "{:<30} {:>10.1} MB/s",
            format!("frames parallel {} workers", workers),
            (parallel_borrowed.len() as f64 * 4096.0) / elapsed.as_secs_f64() / 1e6
        );
        std::hint::black_box(items.len());
    }

    for limit in [4usize, 8, 0] {
        let policy = mtcore_protocol::parallel::DispatchPolicy {
            max_workers: limit,
            ..Default::default()
        };
        let mut pool = WorkerPool::with_policy(32, policy);
        let mut samples = Vec::with_capacity(8);
        for _ in 0..8 {
            let frames: Vec<Vec<u8>> = parallel_frames.clone();
            let mut session = Session::new(auth_key.clone(), 7, 11).expect("session");
            let mut items: Vec<Incoming> = Vec::new();
            let start = Instant::now();
            let recycled = session
                .decode_frames_pooled(&mut pool, frames, &mut items)
                .expect("pooled decode");
            samples.push(start.elapsed());
            std::hint::black_box((items.len(), recycled.len()));
        }
        samples.sort();
        let total: f64 = samples.iter().map(|sample| sample.as_secs_f64()).sum();
        let label = if limit == 0 {
            "frames policy cores".to_string()
        } else {
            format!("frames policy {limit} workers")
        };
        println!(
            "{:<30} {:>10.1} MB/s p50 {:>7.1} us",
            label,
            (parallel_frames.len() as f64 * 4096.0) / (total / samples.len() as f64) / 1e6,
            samples[samples.len() / 2].as_secs_f64() * 1e6
        );
        pool.shutdown();
    }

    for workers in [1usize, 2, 4, 8, 16, 32] {
        let mut pool = WorkerPool::new(workers);
        let mut samples = Vec::with_capacity(8);
        let mut recycled = Vec::new();
        for _ in 0..8 {
            let frames: Vec<Vec<u8>> = parallel_frames.clone();
            let mut session = Session::new(auth_key.clone(), 7, 11).expect("session");
            let mut items: Vec<Incoming> = Vec::new();
            let start = Instant::now();
            recycled = session
                .decode_frames_pooled(&mut pool, frames, &mut items)
                .expect("pooled decode");
            samples.push(start.elapsed());
            std::hint::black_box(items.len());
        }
        samples.sort();
        let total: f64 = samples.iter().map(|sample| sample.as_secs_f64()).sum();
        println!(
            "{:<30} {:>10.1} MB/s p50 {:>7.1} us",
            format!("frames pooled {workers} workers"),
            (parallel_frames.len() as f64 * 4096.0) / (total / samples.len() as f64) / 1e6,
            samples[samples.len() / 2].as_secs_f64() * 1e6
        );
        std::hint::black_box(recycled);
        pool.shutdown();
    }

    {
        let auth_key_arc = Arc::new(auth_key.clone());
        for workers in [1usize, 2, 4, 8] {
            let chunk = parallel_frames.len().div_ceil(workers);
            let mut samples = Vec::with_capacity(8);
            for _ in 0..8 {
                let mut plaintexts: Vec<Vec<u8>> =
                    parallel_frames.iter().map(|_| Vec::new()).collect();
                let start = Instant::now();
                std::thread::scope(|scope| {
                    let mut handles = Vec::new();
                    for (outputs, inputs) in plaintexts
                        .chunks_mut(chunk)
                        .zip(parallel_frames.chunks(chunk))
                    {
                        let key = Arc::clone(&auth_key_arc);
                        handles.push(scope.spawn(move || {
                            for (output, frame) in outputs.iter_mut().zip(inputs.iter()) {
                                let _ = open_frame(&key, frame, output);
                            }
                        }));
                    }
                    for handle in handles {
                        let _ = handle.join();
                    }
                });
                samples.push(start.elapsed());
                std::hint::black_box(plaintexts.len());
            }
            samples.sort();
            let total: f64 = samples.iter().map(|sample| sample.as_secs_f64()).sum();
            println!(
                "{:<30} {:>10.1} MB/s p50 {:>7.1} us",
                format!("decrypt only {workers} workers"),
                (parallel_frames.len() as f64 * 4096.0) / (total / samples.len() as f64) / 1e6,
                samples[samples.len() / 2].as_secs_f64() * 1e6
            );
        }
        for workers in [1usize, 2, 4, 8] {
            let chunk = parallel_frames.len().div_ceil(workers);
            let mut samples = Vec::with_capacity(8);
            for _ in 0..8 {
                let start = Instant::now();
                let mut digest = [0u8; 32];
                std::thread::scope(|scope| {
                    let mut handles = Vec::new();
                    for inputs in parallel_frames.chunks(chunk) {
                        handles.push(scope.spawn(move || {
                            let mut local = [0u8; 32];
                            for frame in inputs {
                                local = sha256(frame);
                            }
                            local
                        }));
                    }
                    for handle in handles {
                        if let Ok(value) = handle.join() {
                            digest = value;
                        }
                    }
                });
                samples.push(start.elapsed());
                std::hint::black_box(digest);
            }
            samples.sort();
            let total: f64 = samples.iter().map(|sample| sample.as_secs_f64()).sum();
            println!(
                "{:<30} {:>10.1} MB/s p50 {:>7.1} us",
                format!("sha256 baseline {workers} workers"),
                (parallel_frames.len() as f64 * 4096.0) / (total / samples.len() as f64) / 1e6,
                samples[samples.len() / 2].as_secs_f64() * 1e6
            );
        }

        for jobs in [1usize, 2, 4, 8] {
            let mut pool = WorkerPool::new(jobs);
            let mut samples = Vec::with_capacity(32);
            for _ in 0..32 {
                let start = Instant::now();
                let (sender, receiver) = std::sync::mpsc::channel();
                for _ in 0..jobs {
                    let channel = sender.clone();
                    let _ = pool.submit(Box::new(move || {
                        let _ = channel.send(());
                    }));
                }
                drop(sender);
                for _ in 0..jobs {
                    let _ = receiver.recv();
                }
                samples.push(start.elapsed());
            }
            samples.sort();
            println!(
                "{:<30} {:>10.2} us p50 {:>7.2} us",
                format!("pool round trip {jobs} jobs"),
                samples.iter().map(|s| s.as_secs_f64() * 1e6).sum::<f64>() / samples.len() as f64,
                samples[samples.len() / 2].as_secs_f64() * 1e6
            );
            pool.shutdown();
        }
        let mut session = Session::new(auth_key.clone(), 7, 11).expect("session");
        let mut pool = WorkerPool::new(8);
        measure_allocations("pooled decode 4KiB x64", 8, || {
            let frames = parallel_frames.clone();
            let mut items: Vec<Incoming> = Vec::new();
            let recycled = session
                .decode_frames_pooled(&mut pool, frames, &mut items)
                .expect("pooled");
            std::hint::black_box((items.len(), recycled.len()));
        });
        {
            let mut session = Session::new(auth_key.clone(), 7, 11).expect("session");
            session.set_buffer_pool(Arc::new(mtcore_protocol::BufferPool::new(8 * 1024, 64)));
            let mut pool = WorkerPool::new(8);
            for _ in 0..4 {
                let frames = parallel_frames.clone();
                let mut items: Vec<Incoming> = Vec::new();
                let _ = session
                    .decode_frames_pooled(&mut pool, frames, &mut items)
                    .expect("warm");
            }
            {
                let mut single: Vec<Incoming> = Vec::new();
                measure_allocations("decode, one frame serial", 64, || {
                    single.clear();
                    session
                        .decode_into(&parallel_frames[0], &mut single)
                        .expect("decode");
                    std::hint::black_box(single.len());
                });
            }
            measure_allocations("decode, frames cloned", 8, || {
                let mut items: Vec<Incoming> = Vec::new();
                let recycled = session
                    .decode_frames_pooled(&mut pool, parallel_frames.clone(), &mut items)
                    .expect("pooled");
                std::hint::black_box((items.len(), recycled.len()));
            });
            let mut handover: Vec<Vec<u8>> = parallel_frames.clone();
            let mut items: Vec<Incoming> = Vec::new();
            measure_allocations("decode, buffers returned", 8, || {
                items.clear();
                let taken = std::mem::take(&mut handover);
                let decoded = session
                    .decode_frames_pooled(&mut pool, taken, &mut items)
                    .expect("pooled");
                handover = decoded;
            });
            let clone_count = {
                let before = ALLOCATIONS.load(Ordering::Relaxed);
                let frames = parallel_frames.clone();
                let after = ALLOCATIONS.load(Ordering::Relaxed);
                std::hint::black_box(frames.len());
                after - before
            };
            println!("{:<30} {:>10} allocs", "frame clone per batch", clone_count);
            pool.shutdown();
        }

        let buffers = Arc::new(mtcore_protocol::BufferPool::new(8 * 1024, 64));
        let mut session = Session::new(auth_key.clone(), 7, 11).expect("session");
        session.set_buffer_pool(Arc::clone(&buffers));
        let mut pool = WorkerPool::new(8);
        for _ in 0..4 {
            let frames = parallel_frames.clone();
            let mut items: Vec<Incoming> = Vec::new();
            let _ = session
                .decode_frames_pooled(&mut pool, frames, &mut items)
                .expect("warm pooled decode");
        }
        measure_allocations("pooled decode with buffers", 8, || {
            let frames = parallel_frames.clone();
            let mut items: Vec<Incoming> = Vec::new();
            let recycled = session
                .decode_frames_pooled(&mut pool, frames, &mut items)
                .expect("pooled");
            std::hint::black_box((items.len(), recycled.len()));
        });
        for scrub in [true, false] {
            let pool = mtcore_protocol::BufferPool::new(8 * 1024, 64);
            let pool = if scrub { pool } else { pool.without_scrub() };
            let buffers = Arc::new(pool);
            let mut session = Session::new(auth_key.clone(), 7, 11).expect("session");
            session.set_buffer_pool(Arc::clone(&buffers));
            let mut pool = WorkerPool::new(8);
            for _ in 0..4 {
                let frames = parallel_frames.clone();
                let mut items: Vec<Incoming> = Vec::new();
                let _ = session
                    .decode_frames_pooled(&mut pool, frames, &mut items)
                    .expect("warm");
            }
            let mut samples = Vec::with_capacity(8);
            for _ in 0..8 {
                let frames = parallel_frames.clone();
                let mut items: Vec<Incoming> = Vec::new();
                let start = Instant::now();
                let recycled = session
                    .decode_frames_pooled(&mut pool, frames, &mut items)
                    .expect("pooled");
                samples.push(start.elapsed());
                std::hint::black_box((items.len(), recycled.len()));
            }
            samples.sort();
            let total: f64 = samples.iter().map(|sample| sample.as_secs_f64()).sum();
            println!(
                "{:<30} {:>10.1} MB/s p50 {:>7.1} us",
                if scrub {
                    "scrubbed buffers 8 workers"
                } else {
                    "unscrubbed buffers 8 workers"
                },
                (parallel_frames.len() as f64 * 4096.0) / (total / samples.len() as f64) / 1e6,
                samples[samples.len() / 2].as_secs_f64() * 1e6
            );
            pool.shutdown();
        }

        println!(
            "{:<30} {:>10.2} us p50 {:>7.2} us",
            "buffer pool reuse",
            buffers.reused() as f64,
            buffers.created() as f64
        );
    }

    {
        let bodies: Vec<Vec<u8>> = (0..32).map(|index| vec![index as u8; 120]).collect();
        let entries: Vec<mtcore_protocol::ContainerEntry<'_>> = bodies
            .iter()
            .enumerate()
            .map(|(index, body)| mtcore_protocol::ContainerEntry {
                body: body.as_slice(),
                msg_id: 1_782_999_999_000_000_001 + index as i64 * 4,
                seq_no: 1,
            })
            .collect();
        let container = mtcore_protocol::write_container(&entries).expect("container");
        let sealed = server_seal(&auth_key, &container, 1_783_000_000_000_000_001);
        let mut session = Session::new(auth_key.clone(), 7, 11).expect("session");
        let mut items = Vec::new();
        let start = Instant::now();
        for _ in 0..64 {
            session.decode_into(&sealed, &mut items).expect("decode");
            std::hint::black_box(items.len());
        }
        report("container 32 messages x120B", 64, start.elapsed());
        measure_allocations("container 32 messages x120B", 64, || {
            let mut items: Vec<Incoming> = Vec::new();
            session.decode_into(&sealed, &mut items).expect("decode");
            std::hint::black_box(items.len());
        });
    }

    let small_frames: Vec<Vec<u8>> = (0..64)
        .map(|index| {
            server_seal(
                &auth_key,
                &body,
                1_783_000_000_000_000_001 + i64::from(index) * 4,
            )
        })
        .collect();
    let small_borrowed: Vec<&[u8]> = small_frames.iter().map(|frame| frame.as_slice()).collect();
    let mut small_serial = Session::new(auth_key.clone(), 7, 11).expect("session");
    let start = Instant::now();
    for frame in &small_borrowed {
        let mut items = Vec::new();
        small_serial.decode_into(frame, &mut items).expect("decode");
        std::hint::black_box(items.len());
    }
    println!(
        "{:<30} {:>10.1} frames/ms",
        "frames serial 128B x64",
        64.0 / start.elapsed().as_secs_f64() / 1e3
    );
    let mut small_parallel = Session::new(auth_key.clone(), 7, 11).expect("session");
    let mut small_items = Vec::new();
    let start = Instant::now();
    small_parallel
        .decode_frames_parallel(&small_borrowed, 4, &mut small_items)
        .expect("parallel");
    println!(
        "{:<30} {:>10.1} frames/ms",
        "frames parallel 4 workers 128B x64",
        64.0 / start.elapsed().as_secs_f64() / 1e3
    );
    std::hint::black_box(small_items.len());
    {
        let mut pool = WorkerPool::new(4);
        let mut samples = Vec::with_capacity(8);
        for _ in 0..8 {
            let frames = small_frames.clone();
            let mut session = Session::new(auth_key.clone(), 7, 11).expect("session");
            let mut items: Vec<Incoming> = Vec::new();
            let start = Instant::now();
            let recycled = session
                .decode_frames_pooled(&mut pool, frames, &mut items)
                .expect("pooled");
            samples.push(start.elapsed());
            std::hint::black_box((items.len(), recycled.len()));
        }
        samples.sort();
        let total: f64 = samples.iter().map(|sample| sample.as_secs_f64()).sum();
        println!(
            "{:<30} {:>10.1} frames/ms p50 {:>7.1} us",
            "frames pooled 4 workers 128B",
            64.0 * samples.len() as f64 / total / 1e3,
            samples[samples.len() / 2].as_secs_f64() * 1e6
        );
    }

    let mut bare_session = Session::new(auth_key.clone(), 7, 11).expect("session");
    bare_session.set_outbox_limit(0);
    let mut bare_buffer = Vec::new();
    measure_allocations("session seal into buffer (no outbox)", 2_000, || {
        let id = bare_session
            .seal_into(&mut bare_buffer, &body, true, 1_783_000_000, &mut random)
            .expect("seal");
        std::hint::black_box((id, bare_buffer.len()));
    });
    measure_allocations("session open into buffer", 2_000, || {
        into_index = (into_index + 1) % payloads.len();
        open_session_into
            .decode_into(&payloads[into_index], &mut open_buffer)
            .expect("open");
        std::hint::black_box(open_buffer.len());
    });
    measure_allocations("schema decode allocations", 2_000, || {
        std::hint::black_box(schema.decode(&dc_options).expect("decode"));
    });
    measure_allocations("schema borrowed decode allocations", 2_000, || {
        std::hint::black_box(schema.decode_borrowed(&dc_options).expect("decode"));
    });

    let idle_start = process_cpu_seconds();
    let wall_start = Instant::now();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().expect("address");
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(());
        if let Ok((stream, _)) = listener.accept() {
            std::thread::sleep(Duration::from_millis(1_000));
            drop(stream);
        }
    });
    receiver.recv().expect("ready");
    let stream = std::net::TcpStream::connect(address).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    let mut probe = [0u8; 1];
    let mut stream = stream;
    let _ = std::io::Read::read(&mut stream, &mut probe);
    let idle_cpu = process_cpu_seconds() - idle_start;
    let idle_wall = wall_start.elapsed().as_secs_f64();
    println!(
        "{:<30} {:>9.2}% over {:.2}s blocked on a read",
        "idle CPU",
        100.0 * idle_cpu / idle_wall.max(1e-9),
        idle_wall
    );

    let busy_start = process_cpu_seconds();
    let busy_wall = Instant::now();
    while busy_wall.elapsed() < Duration::from_millis(1_000) {
        let mut session = Session::new(auth_key.clone(), 7, 11).expect("session");
        let (sealed, _) = session
            .encode_single(&body, true, 1_783_000_000, &mut random)
            .expect("encode");
        std::hint::black_box(sealed);
    }
    let busy_cpu = process_cpu_seconds() - busy_start;
    let busy_elapsed = busy_wall.elapsed().as_secs_f64();
    println!(
        "{:<30} {:>9.2}% over {:.2}s sealing messages",
        "busy CPU",
        100.0 * busy_cpu / busy_elapsed.max(1e-9),
        busy_elapsed
    );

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
