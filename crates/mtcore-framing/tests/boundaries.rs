use mtcore_framing::{Decode, Decoder, Encoder, FrameError, Item, Transport};

fn frame_item<'a>(decoded: Decode<'a>) -> (usize, Item<'a>) {
    match decoded {
        Decode::Item { consumed, item } => (consumed, item),
        Decode::Incomplete => panic!("unexpected incomplete"),
    }
}

#[test]
fn abridged_transition_quick_ack_and_noncanonical_lengths() {
    let mut encoder = Encoder::new(Transport::Abridged, 1024);
    let small = encoder.encode(&[0; 504], &[]).unwrap();
    assert_eq!(small, [vec![126], vec![0; 504]].concat());
    let large = encoder.encode(&[0; 508], &[]).unwrap();
    assert_eq!(&large[..4], &[127, 127, 0, 0]);
    let mut decoder = Decoder::new(Transport::Abridged, 1024);
    let (consumed, item) = frame_item(decoder.decode(&small).unwrap());
    assert_eq!(consumed, small.len());
    assert_eq!(item, Item::Frame(&[0; 504]));
    let (consumed, item) = frame_item(decoder.decode(&large).unwrap());
    assert_eq!(consumed, large.len());
    assert_eq!(item, Item::Frame(&[0; 508]));
    assert_eq!(
        Decoder::new(Transport::Abridged, 1024).decode(&[127, 0, 0, 0]),
        Err(FrameError::InvalidLength)
    );
    assert_eq!(
        Decoder::new(Transport::Abridged, 64).decode(&[127, 255, 255, 255]),
        Err(FrameError::LimitExceeded)
    );
    assert_eq!(
        Decoder::new(Transport::Abridged, usize::MAX).decode(&[127, 255, 255, 255]),
        Ok(Decode::Incomplete)
    );
    let mut decoder = Decoder::new(Transport::Abridged, 1024);
    let ack = [0x80, 3, 2, 1];
    for len in 0..4 {
        assert_eq!(decoder.decode(&ack[..len]).unwrap(), Decode::Incomplete);
    }
    let ack_and_frame = [0x80, 3, 2, 1, 1, 9, 8, 7, 6];
    let (consumed, item) = frame_item(decoder.decode(&ack_and_frame).unwrap());
    assert_eq!(consumed, 4);
    assert_eq!(item, Item::QuickAck(0x8003_0201));
    let (consumed, item) = frame_item(decoder.decode(&ack_and_frame[consumed..]).unwrap());
    assert_eq!(consumed, 5);
    assert_eq!(item, Item::Frame(&[9, 8, 7, 6]));
}

#[test]
fn intermediate_quick_ack_and_alignment() {
    let mut encoder = Encoder::new(Transport::Intermediate, 1024);
    let wire = encoder
        .encode_with_quick_ack(&[1, 2, 3, 4], &[], true)
        .unwrap();
    assert_eq!(wire, [4, 0, 0, 0x80, 1, 2, 3, 4]);
    let mut decoder = Decoder::new(Transport::Intermediate, 1024);
    let (consumed, item) = frame_item(decoder.decode(&wire).unwrap());
    assert_eq!(consumed, 4);
    assert_eq!(item, Item::QuickAck(0x8000_0004));
    assert_eq!(
        Decoder::new(Transport::Intermediate, 1024).decode(&[3, 0, 0, 0, 1, 2, 3, 0]),
        Err(FrameError::InvalidLength)
    );
    for len in 0..4 {
        assert_eq!(
            Decoder::new(Transport::Intermediate, 1024)
                .decode(&[4, 0, 0, 0][..len])
                .unwrap(),
            Decode::Incomplete
        );
    }
    assert_eq!(
        Decoder::new(Transport::Intermediate, 4).decode(&[8, 0, 0, 0]),
        Err(FrameError::LimitExceeded)
    );
}

#[test]
fn padded_intermediate_all_padding_lengths() {
    let payload = [1, 2, 3, 4];
    for pad_len in 0..=15usize {
        let padding: Vec<u8> = (0..pad_len).map(|i| 0x40 + i as u8).collect();
        let wire = Encoder::new(Transport::PaddedIntermediate, 64)
            .encode(&payload, &padding)
            .unwrap();
        assert_eq!(&wire[..4], &(4 + pad_len as u32).to_le_bytes());
        let mut expected = payload.to_vec();
        expected.extend_from_slice(&padding);
        let (consumed, item) = frame_item(
            Decoder::new(Transport::PaddedIntermediate, 64)
                .decode(&wire)
                .unwrap(),
        );
        assert_eq!(consumed, wire.len());
        assert_eq!(item, Item::Frame(&expected));
    }
    let padding = [0x55; 15];
    assert_eq!(
        Encoder::new(Transport::PaddedIntermediate, 18).encode(&payload, &padding),
        Err(FrameError::LimitExceeded)
    );
    let wire = Encoder::new(Transport::PaddedIntermediate, 19)
        .encode(&payload, &padding)
        .unwrap();
    assert_eq!(wire.len(), 23);
    assert_eq!(
        Decoder::new(Transport::PaddedIntermediate, 18).decode(&wire[..4]),
        Err(FrameError::LimitExceeded)
    );
    assert_eq!(
        Decoder::new(Transport::PaddedIntermediate, 19)
            .decode(&wire[..4])
            .unwrap(),
        Decode::Incomplete
    );
}

#[test]
fn padded_intermediate_quick_acks_and_ambiguous_marker() {
    let token = [1, 2, 3, 0x80];
    for pad_len in 0..=8usize {
        let body_len = 8 + pad_len;
        let mut input = (body_len as u32).to_le_bytes().to_vec();
        input.extend_from_slice(&[255, 255, 255, 255]);
        input.extend_from_slice(&token);
        input.extend(std::iter::repeat_n(0x77, pad_len));
        let (consumed, item) = frame_item(
            Decoder::new(Transport::PaddedIntermediate, 64)
                .decode(&input)
                .unwrap(),
        );
        assert_eq!(consumed, input.len());
        assert_eq!(item, Item::QuickAck(0x8003_0201));
    }
    let too_short = [4, 0, 0, 0, 255, 255, 255, 255];
    let (consumed, item) = frame_item(
        Decoder::new(Transport::PaddedIntermediate, 64)
            .decode(&too_short)
            .unwrap(),
    );
    assert_eq!(consumed, 8);
    assert_eq!(item, Item::Frame(&[255, 255, 255, 255]));
    assert_eq!(
        Decoder::new(Transport::PaddedIntermediate, 64).decode(&[4, 0, 0, 0x80]),
        Err(FrameError::InvalidLength)
    );
    for pad_len in 0..=15usize {
        let error = i32::MIN.to_le_bytes();
        let padding = vec![0x33; pad_len];
        let wire = Encoder::new(Transport::PaddedIntermediate, 64)
            .encode(&error, &padding)
            .unwrap();
        let (consumed, item) = frame_item(
            Decoder::new(Transport::PaddedIntermediate, 64)
                .decode(&wire)
                .unwrap(),
        );
        assert_eq!(consumed, wire.len());
        assert_eq!(item, Item::TransportError(i32::MIN));
    }
}

#[test]
fn full_transport_independent_crc_fixtures() {
    let expected_first = [16, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 0x42, 0x0f, 0xb5, 0xe0];
    let expected_second = [16, 0, 0, 0, 1, 0, 0, 0, 5, 6, 7, 8, 0x78, 0xb9, 0xae, 0xc9];
    let mut encoder = Encoder::new(Transport::Full, 1024);
    let first = encoder.encode(&[1, 2, 3, 4], &[]).unwrap();
    let second = encoder.encode(&[5, 6, 7, 8], &[]).unwrap();
    assert_eq!(first, expected_first);
    assert_eq!(second, expected_second);
    let mut decoder = Decoder::new(Transport::Full, 1024);
    let (consumed, item) = frame_item(decoder.decode(&first).unwrap());
    assert_eq!(consumed, 16);
    assert_eq!(item, Item::Frame(&[1, 2, 3, 4]));
    let (consumed, item) = frame_item(decoder.decode(&second).unwrap());
    assert_eq!(consumed, 16);
    assert_eq!(item, Item::Frame(&[5, 6, 7, 8]));
    let zero = Encoder::new(Transport::Full, 1024)
        .encode(&[], &[])
        .unwrap();
    assert_eq!(zero, [12, 0, 0, 0, 0, 0, 0, 0, 38, 202, 141, 50]);
    let mut decoder = Decoder::new(Transport::Full, 1024);
    let (consumed, item) = frame_item(decoder.decode(&zero).unwrap());
    assert_eq!(consumed, 12);
    assert_eq!(item, Item::Frame(&[]));
}

#[test]
fn full_errors_do_not_advance_sequence() {
    let mut encoder = Encoder::new(Transport::Full, 64);
    let mut first = encoder.encode(&[1, 2, 3, 4], &[]).unwrap();
    let mut decoder = Decoder::new(Transport::Full, 64);
    first[8] ^= 1;
    assert_eq!(decoder.decode(&first), Err(FrameError::InvalidChecksum));
    assert_eq!(decoder.decode(&first[..15]).unwrap(), Decode::Incomplete);
    first[8] ^= 1;
    assert_eq!(
        frame_item(decoder.decode(&first).unwrap()).1,
        Item::Frame(&[1, 2, 3, 4])
    );
    assert_eq!(decoder.decode(&first), Err(FrameError::InvalidSequence));
    let second = encoder.encode(&[5, 6, 7, 8], &[]).unwrap();
    let mut wrong = second.clone();
    wrong[4] = 5;
    assert_eq!(decoder.decode(&wrong), Err(FrameError::InvalidSequence));
    assert_eq!(
        frame_item(decoder.decode(&second).unwrap()).1,
        Item::Frame(&[5, 6, 7, 8])
    );
}

#[test]
fn zero_length_frames_and_short_lengths() {
    let abridged = Encoder::new(Transport::Abridged, 64)
        .encode(&[], &[])
        .unwrap();
    assert_eq!(abridged, [0]);
    assert_eq!(
        frame_item(
            Decoder::new(Transport::Abridged, 64)
                .decode(&abridged)
                .unwrap()
        ),
        (1, Item::Frame(&[]))
    );
    let intermediate = Encoder::new(Transport::Intermediate, 64)
        .encode(&[], &[])
        .unwrap();
    assert_eq!(intermediate, [0, 0, 0, 0]);
    assert_eq!(
        frame_item(
            Decoder::new(Transport::Intermediate, 64)
                .decode(&intermediate)
                .unwrap()
        ),
        (4, Item::Frame(&[]))
    );
    let padded = Encoder::new(Transport::PaddedIntermediate, 64)
        .encode(&[], &[])
        .unwrap();
    assert_eq!(padded, [0, 0, 0, 0]);
    assert_eq!(
        frame_item(
            Decoder::new(Transport::PaddedIntermediate, 64)
                .decode(&padded)
                .unwrap()
        ),
        (4, Item::Frame(&[]))
    );
    assert_eq!(
        Decoder::new(Transport::Intermediate, 64).decode(&[1, 0, 0, 0, 0]),
        Err(FrameError::InvalidLength)
    );
    assert_eq!(
        Decoder::new(Transport::Full, 64).decode(&[11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        Err(FrameError::InvalidLength)
    );
}

#[test]
fn encoder_validation_and_error_codes() {
    for transport in [
        Transport::Abridged,
        Transport::Intermediate,
        Transport::PaddedIntermediate,
        Transport::Full,
    ] {
        assert_eq!(
            Encoder::new(transport, 64).encode(&[1, 2, 3], &[]),
            Err(FrameError::InvalidLength)
        );
        if transport != Transport::PaddedIntermediate {
            assert_eq!(
                Encoder::new(transport, 64).encode(&[1, 2, 3, 4], &[0]),
                Err(FrameError::InvalidLength)
            );
        }
        let error = i32::MIN.to_le_bytes();
        let wire = Encoder::new(transport, 64).encode(&error, &[]).unwrap();
        assert_eq!(
            frame_item(Decoder::new(transport, 64).decode(&wire).unwrap()).1,
            Item::TransportError(i32::MIN)
        );
    }
    assert_eq!(
        Encoder::new(Transport::PaddedIntermediate, 64).encode(&[1, 2, 3, 4], &[0; 16]),
        Err(FrameError::InvalidLength)
    );
    assert_eq!(
        Encoder::new(Transport::Full, 64).encode_with_quick_ack(&[1, 2, 3, 4], &[], true),
        Err(FrameError::UnsupportedQuickAck)
    );
    assert_eq!(
        Encoder::new(Transport::Intermediate, 64)
            .encode(&[1, 2, 3, 4], &[])
            .map(|v| v.len()),
        Ok(8)
    );
    assert_eq!(
        Encoder::new(Transport::Intermediate, 3).encode(&[1, 2, 3, 4], &[]),
        Err(FrameError::LimitExceeded)
    );
    assert_eq!(
        Encoder::new(Transport::Full, 4)
            .encode(&[1, 2, 3, 4], &[])
            .map(|v| v.len()),
        Ok(16)
    );
    assert_eq!(
        Encoder::new(Transport::Full, 3).encode(&[1, 2, 3, 4], &[]),
        Err(FrameError::LimitExceeded)
    );
    let mut decoder = Decoder::new(Transport::Full, 4);
    assert_eq!(
        decoder.decode(&[20, 0, 0, 0, 0, 0, 0, 0]),
        Err(FrameError::LimitExceeded)
    );
    let mut padded_encoder = Encoder::new(Transport::PaddedIntermediate, 1024);
    let padded = padded_encoder
        .encode_with_quick_ack(&[1, 2, 3, 4], &[9, 8, 7], true)
        .unwrap();
    assert_eq!(&padded[..4], &[7, 0, 0, 0x80]);
}
