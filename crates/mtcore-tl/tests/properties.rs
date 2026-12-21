use mtcore_tl::{DecodeError, EncodeError, TlReader, TlWriter};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next() as usize) % bound
        }
    }
}

#[test]
fn random_bytes_roundtrip_and_limit_boundary() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for len in (0..=300).chain([1000, 4096]) {
        let data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let mut writer = TlWriter::new(usize::MAX);
        writer.write_bytes(&data).unwrap();
        let wire = writer.into_vec();
        assert_eq!(wire.len() % 4, 0);
        let mut reader = TlReader::new(&wire, len, 10);
        assert_eq!(reader.read_bytes().unwrap(), data.as_slice());
        assert_eq!(reader.remaining(), 0);
        if len > 0 {
            let mut reader = TlReader::new(&wire, len - 1, 10);
            assert_eq!(reader.read_bytes(), Err(DecodeError::LimitExceeded));
            assert_eq!(reader.position(), 0);
        }
    }
}

#[test]
fn random_inputs_preserve_cursor_on_failure() {
    let mut rng = Rng(0xfeed_face_cafe_beef);
    for _ in 0..4000 {
        let len = rng.below(64);
        let input: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        for kind in 0..8 {
            let mut reader = TlReader::new(&input, rng.below(32), rng.below(16));
            let result = match kind {
                0 => reader.read_u32().map(|_| ()),
                1 => reader.read_i32().map(|_| ()),
                2 => reader.read_i64().map(|_| ()),
                3 => reader.read_f64().map(|_| ()),
                4 => reader.read_bytes().map(|_| ()),
                5 => reader.read_str().map(|_| ()),
                6 => reader.read_vector_len(false).map(|_| ()),
                _ => reader.read_vector_len(true).map(|_| ()),
            };
            assert!(reader.position() <= input.len());
            if result.is_err() {
                assert_eq!(reader.position(), 0);
            } else {
                assert!(reader.position() > 0);
            }
        }
    }
}

#[test]
fn random_write_sequences_never_exceed_limit_or_mutate_on_error() {
    let mut rng = Rng(0x0bad_5eed_0bad_5eed);
    for _ in 0..2000 {
        let limit = rng.below(80);
        let mut writer = TlWriter::new(limit);
        for _ in 0..12 {
            let snapshot = writer.as_slice().to_vec();
            let op = rng.below(7);
            let result = match op {
                0 => writer.write_u32(rng.next() as u32),
                1 => writer.write_i32(rng.next() as i32),
                2 => writer.write_i64(rng.next() as i64),
                3 => writer.write_f64(f64::from_bits(rng.next())),
                4 => {
                    let len = rng.below(40);
                    let data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
                    writer.write_bytes(&data)
                }
                5 => {
                    let text = "a".repeat(rng.below(20));
                    writer.write_str(&text)
                }
                _ => writer.write_vector_len(rng.below(10), rng.below(2) == 0),
            };
            assert!(writer.as_slice().len() <= limit);
            if result.is_err() {
                assert_eq!(result, Err(EncodeError::LimitExceeded));
                assert_eq!(writer.as_slice(), snapshot.as_slice());
            }
        }
    }
}
