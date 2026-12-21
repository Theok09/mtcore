use mtcore_framing::{Decode, Decoder, Encoder, FrameError, Item, Transport, client_preamble};

#[test]
fn published_envelopes_and_preambles() {
    assert_eq!(client_preamble(Transport::Abridged), &[0xef]);
    assert_eq!(client_preamble(Transport::Intermediate), &[0xee; 4]);
    assert_eq!(client_preamble(Transport::PaddedIntermediate), &[0xdd; 4]);
    assert!(client_preamble(Transport::Full).is_empty());
    assert_eq!(
        Encoder::new(Transport::Abridged, 32)
            .encode(&[1, 2, 3, 4], &[])
            .unwrap(),
        [1, 1, 2, 3, 4]
    );
    assert_eq!(
        Encoder::new(Transport::Intermediate, 32)
            .encode(&[1, 2, 3, 4], &[])
            .unwrap(),
        [4, 0, 0, 0, 1, 2, 3, 4]
    );
}
#[test]
fn successive_frames_and_limits() {
    let input = [4, 0, 0, 0, 1, 2, 3, 4, 4, 0, 0, 0, 5, 6, 7, 8];
    let mut d = Decoder::new(Transport::Intermediate, 4);
    let Decode::Item { consumed, item } = d.decode(&input).unwrap() else {
        panic!("missing frame")
    };
    assert_eq!(item, Item::Frame(&[1, 2, 3, 4]));
    assert_eq!(
        d.decode(&input[consumed..]).unwrap(),
        Decode::Item {
            consumed: 8,
            item: Item::Frame(&[5, 6, 7, 8])
        }
    );
    assert_eq!(
        Decoder::new(Transport::Intermediate, 3).decode(&input[..4]),
        Err(FrameError::LimitExceeded)
    );
}
#[test]
fn quick_ack_does_not_consume_following_frame() {
    let mut d = Decoder::new(Transport::Intermediate, 1024);
    assert_eq!(
        d.decode(&[1, 2, 3, 0x80, 4, 0, 0, 0]).unwrap(),
        Decode::Item {
            consumed: 4,
            item: Item::QuickAck(0x80030201)
        }
    );
}

#[test]
fn transport_errors_are_not_delivered_as_messages() {
    for transport in [
        Transport::Abridged,
        Transport::Intermediate,
        Transport::Full,
    ] {
        let error = (-404i32).to_le_bytes();
        let wire = Encoder::new(transport, 32).encode(&error, &[]).unwrap();
        assert_eq!(
            Decoder::new(transport, 32).decode(&wire).unwrap(),
            Decode::Item {
                consumed: wire.len(),
                item: Item::TransportError(-404)
            }
        );
    }
}

#[test]
fn exceeding_frame_limit_has_its_own_error() {
    assert_eq!(
        Encoder::new(Transport::Intermediate, 3).encode(&[0; 4], &[]),
        Err(FrameError::LimitExceeded)
    );
}

#[test]
fn arbitrary_short_inputs_do_not_panic() {
    let mut x = 0x1234_5678u32;
    for transport in [
        Transport::Abridged,
        Transport::Intermediate,
        Transport::PaddedIntermediate,
        Transport::Full,
    ] {
        for len in 0..64 {
            for _ in 0..100 {
                let mut input = vec![0; len];
                for b in &mut input {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    *b = x as u8;
                }
                let _ = Decoder::new(transport, 1024).decode(&input);
            }
        }
    }
}

#[test]
fn padded_transport_errors_with_all_padding_lengths() {
    for pad_len in 0..=15 {
        let error = (-404i32).to_le_bytes();
        let wire = Encoder::new(Transport::PaddedIntermediate, 64)
            .encode(&error, &vec![0x42; pad_len])
            .unwrap();
        assert_eq!(
            Decoder::new(Transport::PaddedIntermediate, 64)
                .decode(&wire)
                .unwrap(),
            Decode::Item {
                consumed: wire.len(),
                item: Item::TransportError(-404)
            }
        );
    }
}

#[test]
fn padded_ack_is_not_mistaken_for_error() {
    let input = [8, 0, 0, 0, 255, 255, 255, 255, 1, 2, 3, 0x80];
    assert_eq!(
        Decoder::new(Transport::PaddedIntermediate, 64)
            .decode(&input)
            .unwrap(),
        Decode::Item {
            consumed: 12,
            item: Item::QuickAck(0x80030201)
        }
    );
}

#[test]
fn outgoing_quick_ack_headers() {
    let payload = [0; 508];
    let mut abridged = Encoder::new(Transport::Abridged, 1024);
    assert_eq!(
        abridged
            .encode_with_quick_ack(&payload[..4], &[], true)
            .unwrap()[0],
        0x81
    );
    assert_eq!(
        &abridged.encode_with_quick_ack(&payload, &[], true).unwrap()[..4],
        &[0xff, 127, 0, 0]
    );
    let mut intermediate = Encoder::new(Transport::Intermediate, 1024);
    assert_eq!(
        &intermediate
            .encode_with_quick_ack(&payload[..4], &[], true)
            .unwrap()[..4],
        &[4, 0, 0, 0x80]
    );
    let mut padded = Encoder::new(Transport::PaddedIntermediate, 1024);
    assert_eq!(
        &padded
            .encode_with_quick_ack(&payload[..4], &[9, 8, 7], true)
            .unwrap()[..4],
        &[7, 0, 0, 0x80]
    );
    let mut full = Encoder::new(Transport::Full, 1024);
    assert_eq!(
        full.encode_with_quick_ack(&payload[..4], &[], true),
        Err(FrameError::UnsupportedQuickAck)
    );
}
