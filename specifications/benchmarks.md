# Benchmarks

These are single-machine indicative measurements, not performance promises or thresholds.

## Environment

- Date: 2026-12-21
- Platform: macOS Darwin 27.0.0 arm64, Apple M5
- Toolchain: stable rustc 1.100.1 (20ddd0171 2026-11-25), cargo 1.100.1
- Profile: default `cargo bench` release profile (opt-level 3)
- Command: `cargo bench --workspace --locked`

## Methodology

The custom harnesses in `crates/mtcore-tl/benches/tl.rs` and `crates/mtcore-framing/benches/framing.rs` run 1000 warm-up iterations, then time the listed iteration count with `std::time::Instant` around each operation. Inputs and iteration counts are printed by the harness. Results are wall-clock nanoseconds per operation on the machine above; they include allocation where the API returns an owned value (TL writer and framing encoder). Repeat on the target machine before comparing changes.

TL inputs: `read_bytes` on a 253-byte or 4096-byte encoded value, `write_bytes` on a 253-byte payload into a fresh bounded writer, 64 consecutive `read_i64` calls, and boxed `read_vector_len` on an 8-byte header.

Framing inputs: 1024-byte payloads framed with the selected transport; full transport includes CRC32 over the length, sequence, and payload; decode includes CRC validation and sequence checking. Each encode uses a fresh encoder and each decode a fresh decoder so sequence state starts at zero.

## Results

| Benchmark | ns/op | Iterations |
| --- | ---: | ---: |
| `tl_read_bytes_253` | 4.48 | 2,000,000 |
| `tl_read_bytes_4096` | 4.88 | 500,000 |
| `tl_write_bytes_253` | 29.82 | 500,000 |
| `tl_read_i64_64` | 31.25 | 1,000,000 |
| `tl_read_vector_len` | 3.24 | 2,000,000 |
| `framing_full_encode_1024` | 847.22 | 100,000 |
| `framing_full_decode_1024` | 741.94 | 100,000 |
| `framing_intermediate_encode_1024` | 53.38 | 200,000 |
| `framing_intermediate_decode_1024` | 8.63 | 200,000 |
| `framing_abridged_decode_1024` | 8.46 | 200,000 |

## CRC32 optimization comparison

The prior single-table CRC32 implementation was measured on the same machine with the same harness before switching to slicing-by-8 tables:

| Benchmark | Single-table CRC | Slicing-by-8 CRC | Ratio |
| --- | ---: | ---: | ---: |
| `framing_full_encode_1024` | 3474.64 ns/op | 847.22 ns/op | ~4.1x faster |
| `framing_full_decode_1024` | 3559.31 ns/op | 741.94 ns/op | ~4.8x faster |

Correctness of the slicing-by-8 implementation is checked against the standard `"123456789"` CRC32 value and a bitwise reference over all prefixes of a 512-byte deterministic fixture, plus the independent full-transport byte fixtures in the framing boundary tests.

## Streaming buffer compaction

A separate local run measures a 65,536-byte logical buffer held full while repeatedly consuming and appending the same number of bytes, using `cargo bench -p mtcore-buffer --bench streaming --locked`. This is a synthetic workload and includes the initial allocation only outside the timed interval.

| Chunk size | Before | After, two runs |
| --- | ---: | ---: |
| 1 byte | 1201.10 ns/op | 7.74 / 6.14 ns/op |
| 1024 bytes | 1153.86 ns/op | 44.96 / 44.25 ns/op |

The previous implementation compacted the live data whenever its tail ran out of capacity. The revised policy can allocate additional capacity when the consumed prefix is small, avoiding repeated copying at the cost of retaining more capacity. The logical byte limit remains unchanged; neither version bounds allocation capacity or RSS. Results are single-machine measurements and should not be extrapolated to all workloads.
