use mtcore_tl::{TlReader, TlWriter};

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
fn matches_telethon_tl_bytes() {
    let fixtures = include_str!("../../../specifications/fixtures/telethon-tl-1.46.0.txt");
    for line in fixtures.lines() {
        let (size, hex) = line.split_once(' ').unwrap();
        let payload = vec![0x5a; size.parse::<usize>().unwrap()];
        let expected = from_hex(hex);
        let mut writer = TlWriter::new(2048);
        writer.write_bytes(&payload).unwrap();
        assert_eq!(writer.as_slice(), expected);
        assert_eq!(
            TlReader::new(&expected, 2048, 10).read_bytes().unwrap(),
            payload
        );
    }
}
