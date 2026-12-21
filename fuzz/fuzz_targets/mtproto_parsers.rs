#![no_main]
use libfuzzer_sys::fuzz_target;
use mtcore_mtproto::{decompress, parse_password, parse_sent_code, parse_state};

fuzz_target!(|data: &[u8]| {
    let _ = decompress(data, 4096);
    let _ = parse_sent_code(data);
    let _ = parse_password(data);
    let _ = parse_state(data);
});
