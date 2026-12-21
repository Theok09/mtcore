use mtcore_tl::{DecodeError, TlReader, TlWriter};
#[test]
fn exact_string_fixtures() {
    for (input, expected) in [
        (b"".as_slice(), &[0, 0, 0, 0][..]),
        (b"abc".as_slice(), &[3, 97, 98, 99][..]),
        (b"abcd".as_slice(), &[4, 97, 98, 99, 100, 0, 0, 0][..]),
    ] {
        let mut w = TlWriter::new(64);
        w.write_bytes(input).unwrap();
        assert_eq!(w.as_slice(), expected);
        assert_eq!(TlReader::new(expected, 64, 10).read_bytes().unwrap(), input);
    }
}
#[test]
fn all_truncations_preserve_cursor() {
    let mut w = TlWriter::new(1000);
    w.write_bytes(&[7; 254]).unwrap();
    for i in 0..w.as_slice().len() {
        let mut r = TlReader::new(&w.as_slice()[..i], 1000, 10);
        assert_eq!(r.read_bytes(), Err(DecodeError::Incomplete));
        assert_eq!(r.position(), 0);
    }
}

#[test]
fn noncanonical_extended_length_is_invalid_and_transactional() {
    for len in [0u8, 1, 253] {
        let data = [254, len, 0, 0];
        let mut reader = TlReader::new(&data, 1000, 100);
        assert_eq!(reader.read_bytes(), Err(DecodeError::Invalid));
        assert_eq!(reader.position(), 0);
    }
}

#[test]
fn signed_and_floating_point_values_match_wire_bytes() {
    use mtcore_tl::{TlDecode, TlEncode};
    let mut writer = TlWriter::new(32);
    (-2i32).encode(&mut writer).unwrap();
    (-3i64).encode(&mut writer).unwrap();
    1.5f64.encode(&mut writer).unwrap();
    assert_eq!(
        writer.as_slice(),
        &[
            254, 255, 255, 255, 253, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 248, 63
        ]
    );
    let mut reader = TlReader::new(writer.as_slice(), 32, 10);
    assert_eq!(i32::decode(&mut reader).unwrap(), -2);
    assert_eq!(i64::decode(&mut reader).unwrap(), -3);
    assert_eq!(f64::decode(&mut reader).unwrap(), 1.5);
}

#[test]
fn primitive_failure_is_atomic_and_strings_are_borrowed() {
    use mtcore_tl::{EncodeError, TlDecode, TlEncode};
    let mut writer = TlWriter::new(4);
    "hello".encode(&mut writer).unwrap_err();
    assert!(writer.as_slice().is_empty());
    assert_eq!(writer.write_i64(2), Err(EncodeError::LimitExceeded));
    let mut reader = TlReader::new(&[2, 0xff, 0xff, 0], 4, 2);
    assert_eq!(<&str>::decode(&mut reader), Err(DecodeError::Invalid));
    assert_eq!(reader.position(), 0);
    let source = [3, b'c', b'a', b't'];
    let mut reader = TlReader::new(&source, 4, 2);
    let decoded = <&str>::decode(&mut reader).unwrap();
    assert_eq!(decoded.as_ptr(), source[1..].as_ptr());
}
