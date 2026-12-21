use mtcore_framing::{Decode, Decoder, Encoder, Item, Transport};

fn from_hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks_exact(2)
        .map(|p| {
            let digit = |b: u8| (b as char).to_digit(16).unwrap() as u8;
            digit(p[0]) << 4 | digit(p[1])
        })
        .collect()
}

#[test]
fn matches_telethon_transport_envelopes() {
    let fixtures = include_str!("../../../specifications/fixtures/telethon-framing-1.46.0.txt");
    for line in fixtures.lines() {
        let mut fields = line.split_whitespace();
        let transport = match fields.next().unwrap() {
            "abridged" => Transport::Abridged,
            "intermediate" => Transport::Intermediate,
            "full" => Transport::Full,
            _ => panic!("unknown fixture"),
        };
        let payload = vec![0x5a; fields.next().unwrap().parse::<usize>().unwrap()];
        let expected = from_hex(fields.next().unwrap());
        let actual = Encoder::new(transport, 2048).encode(&payload, &[]).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(
            Decoder::new(transport, 2048).decode(&expected).unwrap(),
            Decode::Item {
                consumed: expected.len(),
                item: Item::Frame(&payload),
            }
        );
    }
}

#[test]
fn full_sequence_matches_telethon_across_multiple_frames() {
    let fixtures =
        include_str!("../../../specifications/fixtures/telethon-full-sequence-1.46.0.txt");
    let mut encoder = Encoder::new(Transport::Full, 1024);
    let mut decoder = Decoder::new(Transport::Full, 1024);
    for (index, line) in fixtures.lines().enumerate() {
        let payload = vec![(index + 1) as u8; 4];
        let expected = from_hex(line);
        assert_eq!(encoder.encode(&payload, &[]).unwrap(), expected);
        assert_eq!(
            decoder.decode(&expected).unwrap(),
            Decode::Item {
                consumed: expected.len(),
                item: Item::Frame(&payload),
            }
        );
    }
}
