#![no_main]
use libfuzzer_sys::fuzz_target;
use mtcore_tl::TlReader;
fuzz_target!(|data: &[u8]| {
    for kind in 0..5 {
        let mut reader = TlReader::new(data, 4096, 1024);
        let failed = match kind {
            0 => reader.read_u32().is_err(),
            1 => reader.read_i64().is_err(),
            2 => reader.read_bytes().is_err(),
            3 => reader.read_str().is_err(),
            _ => reader.read_vector_len(true).is_err(),
        };
        if failed { assert_eq!(reader.position(), 0); }
        assert!(reader.position() <= data.len());
    }
});
