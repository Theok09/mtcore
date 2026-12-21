use mtcore_framing::{Decode, Decoder, Encoder, Transport};
use std::hint::black_box;
use std::time::Instant;

fn measure(name: &str, iterations: u32, mut run: impl FnMut()) {
    for _ in 0..1000 {
        run();
    }
    let start = Instant::now();
    for _ in 0..iterations {
        run();
    }
    let elapsed = start.elapsed();
    let ns_per_op = elapsed.as_nanos() as f64 / f64::from(iterations);
    println!("{name}: {ns_per_op:.2} ns/op ({iterations} iterations)");
}

fn main() {
    let payload_1024 = vec![0x5a; 1024];
    let mut full_encoder = Encoder::new(Transport::Full, 1 << 20);
    let full_frame = full_encoder.encode(&payload_1024, &[]).unwrap();
    let intermediate_frame = Encoder::new(Transport::Intermediate, 1 << 20)
        .encode(&payload_1024, &[])
        .unwrap();
    let abridged_frame = Encoder::new(Transport::Abridged, 1 << 20)
        .encode(&payload_1024, &[])
        .unwrap();
    measure("framing_full_encode_1024", 100_000, || {
        let mut encoder = Encoder::new(Transport::Full, 1 << 20);
        let wire = encoder.encode(black_box(&payload_1024), &[]).unwrap();
        black_box(wire.len());
    });
    measure("framing_full_decode_1024", 100_000, || {
        let mut decoder = Decoder::new(Transport::Full, 1 << 20);
        let decoded = decoder.decode(black_box(&full_frame)).unwrap();
        match decoded {
            Decode::Item { item, .. } => {
                black_box(item);
            }
            Decode::Incomplete => panic!("unexpected incomplete"),
        }
    });
    measure("framing_intermediate_encode_1024", 200_000, || {
        let mut encoder = Encoder::new(Transport::Intermediate, 1 << 20);
        let wire = encoder.encode(black_box(&payload_1024), &[]).unwrap();
        black_box(wire.len());
    });
    measure("framing_intermediate_decode_1024", 200_000, || {
        let mut decoder = Decoder::new(Transport::Intermediate, 1 << 20);
        let decoded = decoder.decode(black_box(&intermediate_frame)).unwrap();
        match decoded {
            Decode::Item { item, .. } => {
                black_box(item);
            }
            Decode::Incomplete => panic!("unexpected incomplete"),
        }
    });
    measure("framing_abridged_decode_1024", 200_000, || {
        let mut decoder = Decoder::new(Transport::Abridged, 1 << 20);
        let decoded = decoder.decode(black_box(&abridged_frame)).unwrap();
        match decoded {
            Decode::Item { item, .. } => {
                black_box(item);
            }
            Decode::Incomplete => panic!("unexpected incomplete"),
        }
    });
}
