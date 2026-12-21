use mtcore_buffer::{BufferError, LimitedBuffer};
use mtcore_framing::{Decode, Decoder, Encoder, Item, Transport};

fn drain_items(decoder: &mut Decoder, buffer: &mut LimitedBuffer, items: &mut Vec<Vec<u8>>) {
    loop {
        match decoder.decode(buffer.as_slice()) {
            Ok(Decode::Incomplete) => break,
            Ok(Decode::Item { consumed, item }) => {
                if let Item::Frame(frame) = item {
                    items.push(frame.to_vec());
                }
                buffer.consume(consumed).unwrap();
            }
            Err(error) => panic!("decode failed: {error:?}"),
        }
    }
}

#[test]
fn fragmented_and_coalesced_frames_through_bounded_buffer() {
    for transport in [
        Transport::Abridged,
        Transport::Intermediate,
        Transport::PaddedIntermediate,
        Transport::Full,
    ] {
        let mut encoder = Encoder::new(transport, 1024);
        let mut stream = Vec::new();
        let mut expected = Vec::new();
        for index in 0..5u8 {
            let payload: Vec<u8> = vec![index, 1, 2, 3, 4, 5, 6, 7];
            let padding = if transport == Transport::PaddedIntermediate {
                vec![index; usize::from(index % 4)]
            } else {
                Vec::new()
            };
            stream.extend_from_slice(&encoder.encode(&payload, &padding).unwrap());
            let mut framed = payload;
            framed.extend_from_slice(&padding);
            expected.push(framed);
        }
        for chunk_size in [1usize, 2, 3, 7, 64, 4096] {
            let mut buffer = LimitedBuffer::new(stream.len());
            let mut decoder = Decoder::new(transport, 1024);
            let mut items = Vec::new();
            for chunk in stream.chunks(chunk_size) {
                buffer.extend(chunk).unwrap();
                drain_items(&mut decoder, &mut buffer, &mut items);
            }
            assert_eq!(items, expected);
            assert!(buffer.is_empty());
        }
        let mut buffer = LimitedBuffer::new(stream.len() - 1);
        assert_eq!(buffer.extend(&stream), Err(BufferError::LimitExceeded));
        assert!(buffer.is_empty());
    }
}

#[test]
fn incomplete_frame_stays_buffered_until_completed() {
    let wire = Encoder::new(Transport::Intermediate, 64)
        .encode(&[1, 2, 3, 4], &[])
        .unwrap();
    let mut buffer = LimitedBuffer::new(64);
    let mut decoder = Decoder::new(Transport::Intermediate, 64);
    buffer.extend(&wire[..5]).unwrap();
    let mut items = Vec::new();
    drain_items(&mut decoder, &mut buffer, &mut items);
    assert!(items.is_empty());
    assert_eq!(buffer.as_slice(), &wire[..5]);
    buffer.extend(&wire[5..]).unwrap();
    drain_items(&mut decoder, &mut buffer, &mut items);
    assert_eq!(items, vec![vec![1, 2, 3, 4]]);
    assert!(buffer.is_empty());
}
