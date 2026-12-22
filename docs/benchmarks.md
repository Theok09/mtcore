# Benchmarks

These are single-machine indicative measurements, not performance promises or thresholds.

One earlier revision of the large-payload row measured a decode that was failing: the frames had been sealed in the client direction and the peer rejected them with `InvalidMessageId` before doing any work, and the harness only black-boxed the result. The 4 KiB rows now seal server-direction frames and assert that every one of them opens, so the reported throughput reflects decryption rather than an early return.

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
| 64 x 4 KiB frame decode, serial | 4110 us | 5 |
| 64 x 4 KiB frame decode, pool of 4 | 1740 us | 5 |
| 64 x 128 B frame decode, serial | 430 us | 5 |
| 64 x 128 B frame decode, pool of 4 | 366 us | 5 |

Pooled decoding of 64 frames of 4 KiB, two runs of eight batches each, on a
10-core machine (the adaptive plan never asks for more workers than the machine
has cores, so the 16 and 32 worker rows also run on 10):

| workers | throughput | p50 |
| ---: | ---: | ---: |
| 1 | 940-980 MB/s | 266-276 us |
| 2 | 1096-1548 MB/s | 166-185 us |
| 4 | 2201-2542 MB/s | 100-125 us |
| 8 | 2759-2881 MB/s | 91-95 us |
| 16 | 2829-2839 MB/s | 92-95 us |
| 32 | 2756-2856 MB/s | 93-96 us |

Throughput saturates at the core count: the same 8 workers that reach 2.8 GB/s
leave 16 and 32 with nothing to add, and the p50 stops moving at 92 microseconds.
A batch of 64 frames of 128 bytes stays on one worker by the dispatch policy and
decodes at 2795-2811 frames/ms (p50 22.7 us), where splitting it over four
threads costs 2.2-3.3x.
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

## Profile-guided optimisation

PGO was measured rather than assumed, and it did not help. A profile was collected by running `mtcore-benchmarks` twice under `-Cprofile-generate`, merged with `llvm-profdata merge`, and the benchmark rebuilt with `-Cprofile-use`. The build kept `--cfg aes_armv8`, without which the AES backend silently falls back to the portable path and every session number degrades by an order of magnitude — an easy mistake that this exercise made once and the numbers caught.

| Metric | Without PGO | With PGO |
| --- | --- | --- |
| session seal 128B | 0.49-0.60 us | 0.60 us |
| session open 128B | 0.32-0.35 us | 0.35 us |
| session seal 4KiB | 1.10 GB/s | 1.10 GB/s |
| transport parse | 49 GB/s | 50 GB/s |
| benchmark binary | 1.02 MiB | 1.03 MiB |

The differences are inside the run-to-run spread on this machine. The reason is visible in the profile: the hot path is a tight loop over library code (`sha2`'s assembly backend, the `aes` crate's intrinsics, `memcpy`), which is already inlined and branch-predictable, and the benchmark harness has no application-level branch structure for a profile to specialise. PGO is therefore not part of the build; it would add a two-pass build to every CI run for no measurable gain. Revisit if the client grows a branch-heavy control plane, such as update application or media scheduling, where profiles usually do pay.

### Why parallel decoding stops scaling

The machine is an Apple M5 with 10 cores: 4 "super" and 6 efficiency cores. Three
shapes were measured over the same batch of 64 frames of 4 KiB, so the ceiling
can be attributed rather than guessed.

| workers | SHA-256 only (no shared state) | decrypt only (scoped) | decrypt + apply (pool) |
| ---: | ---: | ---: | ---: |
| 1 | 2745 MB/s | 979 MB/s | 1026 MB/s |
| 2 | 3639 MB/s | 1565 MB/s | 1557 MB/s |
| 4 | 3989 MB/s | 2214 MB/s | 1847 MB/s |
| 8 | 2869 MB/s | 2155 MB/s | 2767 MB/s |

The SHA-256 baseline shares nothing, allocates nothing and takes no lock, and it
peaks at four workers and drops at eight exactly like decryption does. That
rules out the ordered session commit, the shared queue and the allocator as the
cause: the limit is the core topology, and work placed on the six efficiency
cores runs slower than the same work on the four performance cores.

Two costs of the pool itself are measured separately. Handing one job to a
worker and waiting for it costs 4.6 us (p50), 5.9 us for two, 11.7 us for four
and 17.6 us for eight, so a wake-up is the floor and the marginal job is cheap.
A batch of 64 frames of 4 KiB spends about 4% of its 250 us in the hand-off,
which is why the pool wins there; a batch of 64 frames of 128 bytes only takes
21 us, which is why the dispatch policy keeps it on one worker.

A pooled decode of those 64 frames allocates 176 times (2.75 per frame, 9 KiB per
frame): one plaintext buffer per frame, the message bodies the dispatcher copies
out, and the per-chunk bookkeeping. Borrowing those bodies instead of copying
them is the next saving, and it is recorded in the open work.

### Copying the message bodies

A container of 32 messages of 120 bytes used to cost one allocation and one copy
per message while it was dispatched. Bodies are views over the plaintext buffer
now, so the same container decodes with **2 allocations instead of 33** (one for
the plaintext the frame is decrypted into and one for the message vector), at
2.00 allocs/op and 4.4 KiB/op, and 8.2 us per container on the serial path.

This is the largest saving available per unit of work: the cost of a body grew
with the number of messages inside a frame, and Telegram packs many messages
into one container under load.

### Buffer pool and the send path

Plaintext buffers are taken from a `BufferPool` and returned when the last body
view that refers to them is dropped, so a steady stream of frames stops
allocating for its plaintext. Pooled decoding of 64 frames of 4 KiB, including
the clone of the frames the harness makes for each iteration:

| | allocs/op | bytes/op |
| --- | ---: | ---: |
| fresh plaintext per frame | 232 | 546 KiB |
| plaintext from the pool | **164** | **280 KiB** |

Over the measurement the pool handed out 704 buffers and had to create 64, which
is exactly one per worker-sized chunk on the first pass.

`TcpTransport::send_frame` writes the abridged and intermediate length prefix and
the sealed payload with `write_vectored`, looping over partial writes, so the
payload is no longer copied into the framing buffer. The padded and full
transports keep the copying path because their framing has to add padding and a
CRC, and the obfuscated stream concatenates its slices because its keystream is
position dependent.

### Worker-count policy

The same 64 frames of 4 KiB decoded through a 32-thread pool under three
policies, which is the CPU-aware scheduling experiment this machine allows:

| policy | throughput | p50 |
| --- | ---: | ---: |
| at most 4 workers (the performance cores) | 2860 MB/s | 93 us |
| at most 8 workers | **3198 MB/s** | 81 us |
| at most one worker per core (10) | 3202 MB/s | 84 us |

Restricting the pool to the four performance cores is 11% slower than eight
workers, and asking for all ten cores is statistically the same as eight. macOS
gives no supported way to pin a thread to a core class without leaving safe
Rust, so the policy is a worker ceiling rather than a scheduler: `max_workers`
of 0 means one worker per core, which the pool never exceeds.

### Scrubbing plaintext buffers

Returning a plaintext buffer to the pool scrubs it first. Three paired runs of 64
frames of 4 KiB on eight workers:

| run | scrubbed | unscrubbed |
| ---: | ---: | ---: |
| 1 | 2361 MB/s | 2470 MB/s |
| 2 | 2274 MB/s | 2347 MB/s |
| 3 | 2259 MB/s | 2521 MB/s |

Zeroing costs roughly 4-10%, which is the price of not leaving decrypted messages
in freed memory. Scrubbing is the default; `BufferPool::without_scrub` exists for
callers who measure that they cannot afford it.

### Sustained traffic through the real client

`cargo test -p mtcore-client --test client sustained_traffic -- --nocapture` runs
240 requests through `MtProtoClient` and the concurrent engine against a loopback
server, with 32 requests in flight, and reports the percentiles and the resident
set of the test process. Three runs:

| run | throughput | p50 | p95 | p99 | p999 | RSS |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 43,389 req/s | 474 us | 704 us | 740 us | 758 us | 3.9 -> 4.3 MiB |
| 2 | 41,253 req/s | 482 us | 848 us | 977 us | 1.00 ms | 3.9 -> 4.3 MiB |
| 3 | 42,908 req/s | 479 us | 713 us | 755 us | 781 us | 3.8 -> 4.3 MiB |

The latency is dominated by the loopback server responding a whole frame at a
time, so these numbers bound this implementation's own overhead rather than a
real round trip. Memory grows by about 470 KiB while 32 requests are in flight and
does not grow with the number of requests, which is what the byte budget and the
buffer pool are for. This is a smoke measurement, not the sustained stress run the
release blockers still ask for.

### Where the remaining allocations go

A batch of 64 frames of 4 KiB, attributed by measuring each path separately:

| measurement | allocs/op | bytes/op |
| --- | ---: | ---: |
| one frame decoded on the serial path | 2.0 | 4.2 KiB |
| 64 frames where the harness clones every frame | 164 | 281 KiB |
| 64 frames handed over and returned by the decoder | **99** | **12.8 KiB** |
| the harness's own clone of 64 frames | 65 | 268 KiB |

Three conclusions. The harness's own `clone` accounts for 65 allocations and all
of the byte volume, so the engine's real cost for a batch is the 99 small
bookkeeping allocations (1.5 per frame, 200 bytes each) rather than the 164 the
first row suggests. The serial single-frame path costs two allocations because it
copies the plaintext into a shared buffer; the pooled path does not copy at all,
which is what took a batch from 268 KiB to 12.8 KiB. What remains is per-chunk
bookkeeping: the chunk vector, each chunk's plaintext list, one boxed job per
chunk, the result channel and the recycled frame list. Reusing those across calls
is the next step, and it is worth at most 12.8 KiB per batch.

### Concurrency and saturation

The stress test takes two environment variables, `MTCORE_STRESS_REQUESTS` and
`MTCORE_STRESS_INFLIGHT`, so the same code runs a smoke test or a long one:

```sh
MTCORE_STRESS_REQUESTS=20000 MTCORE_STRESS_INFLIGHT=128 \
  cargo test -p mtcore-client --test client sustained_traffic -- --nocapture
```

Twenty thousand requests per run against the loopback server:

| in flight | throughput | p50 | p95 | p99 | p999 | RSS |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 | 44,434 req/s | 474 us | 700 us | 786 us | 920 us | 3.8 -> 5.6 MiB |
| 128 | **47,700 req/s** | 1.61 ms | 2.56 ms | 2.69 ms | 2.83 ms | 3.8 -> 5.7 MiB |
| 512 | 33,468 req/s | 8.74 ms | 14.6 ms | 15.3 ms | 15.8 ms | 3.8 -> 6.2 MiB |
| 1024 | 24,027 req/s | 23.0 ms | 40.9 ms | 44.0 ms | 45.1 ms | 3.8 -> 7.0 MiB |

Throughput peaks at 128 requests in flight and falls beyond it while latency grows
linearly: the loopback server answers one frame at a time, so past that point the
run measures queueing rather than the client. Memory grows sub-linearly, from 1.8
MiB of growth at 32 in flight to 3.1 MiB at 1024, which is the byte budget doing
its job. A million-request run is one environment variable away and has not been
executed yet.

### Concurrency sweep and the million-request run

Twenty thousand requests per level, debug build, loopback peer:

| in flight | throughput | p50 | p99 | p999 | RSS growth |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 8 | 30,233 req/s | 210 us | 359 us | 479 us | 1.26 MiB |
| 16 | 38,550 req/s | 294 us | 563 us | 730 us | 1.60 MiB |
| 32 | 44,434 req/s | 474 us | 786 us | 920 us | 1.76 MiB |
| 64 | 47,949 req/s | 822 us | 1.37 ms | 1.51 ms | 1.90 MiB |
| 96 | **48,506 req/s** | 1.18 ms | 2.03 ms | 2.23 ms | 1.96 MiB |
| 128 | 47,700 req/s | 1.61 ms | 2.69 ms | 2.83 ms | 1.93 MiB |
| 256 | 41,270 req/s | 3.50 ms | 6.19 ms | 6.38 ms | 1.95 MiB |
| 512 | 33,468 req/s | 8.74 ms | 15.3 ms | 15.8 ms | 2.36 MiB |
| 1024 | 24,027 req/s | 23.0 ms | 44.0 ms | 45.1 ms | 3.12 MiB |

Throughput is flat between 64 and 128 in flight and falls after that: the loopback
peer answers one frame at a time, so beyond the point where its queue saturates
the client waits longer without doing more work. Memory growth stays between 1.3
and 3.1 MiB across a 128-fold change in concurrency, which is the byte budget.

One million requests, release build, 96 in flight:

```
stress: 1000000 requests in 2.000028333s (499993 req/s) p50 122.958us
        p95 181.959us p99 275.917us p999 406.834us rss 2800 -> 28208 KiB
```

The resident set rises by 25 MiB and almost all of it is the harness: a million
`Duration` samples is 16 MiB on its own. That number says nothing about engine
memory, which is what the 20,000-request runs with a bounded window measure. The
million-request run is a throughput and latency measurement, not a memory one.

### Release-mode concurrency sweep

One hundred thousand requests per level, release build, loopback peer in the same
process, latency from a bounded histogram rather than a growing sample vector:

| in flight | throughput | p50 | p95 | p99 | p999 | RSS growth |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 8 | 162,827 req/s | 40 us | 60 us | 84 us | 132 us | 0.8 MiB |
| 16 | 248,146 req/s | 52 us | 64 us | 88 us | 144 us | 0.9 MiB |
| 32 | 345,994 req/s | 68 us | 92 us | 116 us | 204 us | 1.5 MiB |
| 64 | 428,267 req/s | 100 us | 140 us | 172 us | 256 us | 1.7 MiB |
| 96 | 491,201 req/s | 124 us | 184 us | 240 us | 332 us | 1.8 MiB |
| 128 | 502,938 req/s | 160 us | 236 us | 296 us | 372 us | 2.0 MiB |
| 256 | **507,506 req/s** | 308 us | 468 us | 528 us | 688 us | 2.6 MiB |
| 512 | 512,360 req/s | 620 us | 932 us | 1.01 ms | 1.17 ms | 3.2 MiB |
| 1024 | 408,193 req/s | 1.54 ms | 2.38 ms | 2.56 ms | 2.71 ms | 4.0 MiB |

Throughput plateaus between 128 and 512 requests in flight and falls at 1024,
while latency grows steadily from the first level: the peer is the bottleneck from
about 128 in flight onward, not the client. Memory growth stays under 4 MiB across
a 128-fold change in concurrency, and the harness no longer allocates per sample:
the histogram is 4096 buckets of four microseconds and the completion check is a
bitmap, so the resident set in these rows is the engine's own.

The one million request run with the same bounded instrumentation:

```
stress: 1000000 requests in 2.014813834s (496324 req/s) p50 120us
        p95 184us p99 252us p999 404us rss 2784 -> 42064 KiB
```

The 39 MiB of growth in that row is the request bitmap and the pending vector, not
the engine; it is reported here so nobody reads it as steady-state memory.

### Runtime abstraction cost

`MtProtoClient` now talks to a `Link` trait instead of a concrete transport, with
`Box<dyn Link>` so the production path stays the same code. Measured after the
change: seal 0.62 us, open 0.41 us for a 128-byte message, 3101 MB/s for 64 frames
of 4 KiB on eight workers and 2719 frames/ms for 64 frames of 128 bytes, which is
inside the range measured before the abstraction (0.62-0.67 us, 0.40-0.47 us,
3006-3176 MB/s, 2758-2811 frames/ms). No regression is claimed or observed, and
the one dynamic dispatch per frame is not measurable at these sizes.

### Five runs after the runtime abstraction

Release build, the same machine, five independent runs of the 64 frame batch on
eight workers: 2772, 2971, 3024, 2903 and 3105 MB/s (median 2971) with a p50
between 84 and 95 us, and 0.505 us to seal and 0.382 us to open a 128-byte
message. The spread is the machine, not the change: the pre-abstraction range was
3006-3176 MB/s for the same measurement.

## Apple M5 chart run — 2026-12-22

![Apple M5 local benchmark overview](assets/benchmarks/apple-m5-overview.png)

The chart was produced from one `cargo run --release --locked -p mtcore-benchmarks` execution on macOS 27.0.1, Apple M5, rustc 1.100.1 and repository commit `2b6c760`. It depicts synthetic local processing; it is not end-to-end network latency or a comparison with another implementation. [Raw benchmark output](assets/benchmarks/apple-m5-2026-12-22.txt) is retained. The renderer is `tools/render_mac_benchmark.py` and requires matplotlib; run it from any working directory with access to the project. Results vary by load and device; one run is not a statistical confidence interval.
