use mtcore_tl::{TlReader, TlWriter};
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
    let payload_253 = vec![0x5a; 253];
    let mut writer = TlWriter::new(4096);
    writer.write_bytes(&payload_253).unwrap();
    let wire_253 = writer.into_vec();
    let payload_4096 = vec![0x5a; 4096];
    let mut writer = TlWriter::new(8192);
    writer.write_bytes(&payload_4096).unwrap();
    let wire_4096 = writer.into_vec();
    measure("tl_read_bytes_253", 2_000_000, || {
        let mut reader = TlReader::new(black_box(&wire_253), 253, 16);
        let value = reader.read_bytes().unwrap();
        black_box(value);
    });
    measure("tl_read_bytes_4096", 500_000, || {
        let mut reader = TlReader::new(black_box(&wire_4096), 4096, 16);
        let value = reader.read_bytes().unwrap();
        black_box(value);
    });
    measure("tl_write_bytes_253", 500_000, || {
        let mut writer = TlWriter::new(4096);
        writer.write_bytes(black_box(&payload_253)).unwrap();
        black_box(writer.as_slice().len());
    });
    let scalar_wire: Vec<u8> = (0..64).flat_map(|i| (i as i64).to_le_bytes()).collect();
    measure("tl_read_i64_64", 1_000_000, || {
        let mut reader = TlReader::new(black_box(&scalar_wire), 4096, 16);
        let mut sum = 0i64;
        for _ in 0..64 {
            sum = sum.wrapping_add(reader.read_i64().unwrap());
        }
        black_box(sum);
    });
    let vector_wire = [0x15u8, 0xc4, 0xb5, 0x1c, 0x00, 0x10, 0x00, 0x00];
    measure("tl_read_vector_len", 2_000_000, || {
        let mut reader = TlReader::new(black_box(&vector_wire), 4096, 4096);
        black_box(reader.read_vector_len(true).unwrap());
    });
}
