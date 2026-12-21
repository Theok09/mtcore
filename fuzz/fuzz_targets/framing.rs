#![no_main]
use libfuzzer_sys::fuzz_target;
use mtcore_framing::{Decode, Decoder, Transport};
fuzz_target!(|data: &[u8]| {
    for transport in [Transport::Abridged, Transport::Intermediate, Transport::PaddedIntermediate, Transport::Full] {
        let mut decoder = Decoder::new(transport, 4096);
        if let Ok(Decode::Item { consumed, .. }) = decoder.decode(data) {
            assert!(consumed > 0 && consumed <= data.len());
        }
    }
});
