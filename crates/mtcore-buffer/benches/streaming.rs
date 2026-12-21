use mtcore_buffer::LimitedBuffer;
use std::hint::black_box;
use std::time::Instant;

fn main() {
    for (size, chunk, iterations) in [(65_536, 1, 200_000u32), (65_536, 1024, 100_000u32)] {
        let mut buffer = LimitedBuffer::new(size);
        let data = vec![0x5a; size];
        buffer.extend(&data).unwrap();
        let start = Instant::now();
        for _ in 0..iterations {
            buffer.consume(chunk).unwrap();
            buffer.extend(black_box(&data[..chunk])).unwrap();
            black_box(buffer.len());
        }
        println!(
            "buffer_stream_{size}_{chunk}: {:.2} ns/op ({iterations} iterations)",
            start.elapsed().as_nanos() as f64 / f64::from(iterations)
        );
        black_box(buffer.as_slice());
    }
}
