#![no_main]
use libfuzzer_sys::fuzz_target;
use mtcore_framing::{Decode, Decoder, Encoder, Transport};
use mtcore_types::MemoryBudget;
fuzz_target!(|data: &[u8]| {
    for transport in [Transport::Abridged, Transport::Intermediate, Transport::PaddedIntermediate, Transport::Full] {
        let mut decoder = Decoder::new(transport, 4096);
        if let Ok(Decode::Item { consumed, .. }) = decoder.decode(data) {
            assert!(consumed > 0 && consumed <= data.len());
        }
        let budget = MemoryBudget::new(data.len().saturating_add(12));
        let expected = Encoder::new(transport, 4096).encode(data, &[]);
        let result = Encoder::new(transport, 4096).encode_budgeted(data, &[], false, &budget);
        match (expected, result) {
            (Ok(expected), Ok(frame)) => {
                assert_eq!(frame.as_slice(), expected);
                assert_eq!(budget.used(), expected.len());
                drop(frame);
            }
            (Err(expected), Err(actual)) => assert_eq!(expected, actual),
            _ => panic!("budgeted and ordinary encoding disagree"),
        }
        assert_eq!(budget.used(), 0);
    }
});
