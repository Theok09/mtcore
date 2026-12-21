#![no_main]
use libfuzzer_sys::fuzz_target;
use mtcore_client::{
    parse_password, parse_sent_code, parse_state, summarize_difference,
};
use mtcore_protocol::decompress;
use mtcore_schema::Schema;

fuzz_target!(|data: &[u8]| {
    let _ = decompress(data, 4096);
    let _ = parse_sent_code(data);
    let _ = parse_password(data);
    let _ = parse_state(data);
    if let Ok(schema) = Schema::embedded() {
        let _ = schema.decode(data);
        let _ = summarize_difference(schema, data);
    }
});
