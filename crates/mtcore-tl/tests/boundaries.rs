use mtcore_tl::{
    DecodeError, EncodeError, TlDecode, TlEncode, TlReader, TlWriter, VECTOR_CONSTRUCTOR,
};

#[test]
fn length_boundaries_and_max_representable_headers() {
    for (len, expected_prefix) in [
        (0usize, vec![0u8]),
        (1, vec![1]),
        (252, vec![252]),
        (253, vec![253]),
        (254, vec![254, 254, 0, 0]),
        (255, vec![254, 255, 0, 0]),
        (65535, vec![254, 255, 255, 0]),
    ] {
        let data = vec![0x5a; len];
        let mut writer = TlWriter::new(len + 8);
        writer.write_bytes(&data).unwrap();
        assert_eq!(
            &writer.as_slice()[..expected_prefix.len()],
            &expected_prefix[..]
        );
        assert_eq!(writer.as_slice().len() % 4, 0);
        let mut reader = TlReader::new(writer.as_slice(), len, 10);
        assert_eq!(reader.read_bytes().unwrap(), data.as_slice());
        assert_eq!(reader.remaining(), 0);
    }
    let max_header = [254, 255, 255, 255];
    let mut reader = TlReader::new(&max_header, 0xff_ffff, 10);
    assert_eq!(reader.read_bytes(), Err(DecodeError::Incomplete));
    assert_eq!(reader.position(), 0);
    let mut reader = TlReader::new(&max_header, 0xff_fffe, 10);
    assert_eq!(reader.read_bytes(), Err(DecodeError::LimitExceeded));
    assert_eq!(reader.position(), 0);
    let mut writer = TlWriter::new(8);
    assert_eq!(
        writer.write_bytes(&[0; 254]),
        Err(EncodeError::LimitExceeded)
    );
    assert!(writer.as_slice().is_empty());
}

#[test]
fn invalid_markers_padding_and_utf8_are_rejected_transactionally() {
    for data in [
        &[255u8][..],
        &[254, 1, 0, 0][..],
        &[1, 65, 0, 1][..],
        &[0, 0, 0, 1][..],
        &[2, 65, 66, 1][..],
    ] {
        let mut reader = TlReader::new(data, 100, 10);
        assert_eq!(reader.read_bytes(), Err(DecodeError::Invalid));
        assert_eq!(reader.position(), 0);
    }
    for data in [
        &[1, 0xff, 0, 0][..],
        &[2, 0xc3, 0x28, 0][..],
        &[2, 0xed, 0xa0, 0x80][..],
    ] {
        let mut reader = TlReader::new(data, 100, 10);
        assert_eq!(reader.read_str(), Err(DecodeError::Invalid));
        assert_eq!(reader.position(), 0);
    }
}

#[test]
fn numeric_and_float_bit_boundaries() {
    let mut writer = TlWriter::new(256);
    for value in [i32::MIN, -1, 0, 1, i32::MAX] {
        writer.write_i32(value).unwrap();
    }
    for value in [i64::MIN, -1, 0, 1, i64::MAX] {
        writer.write_i64(value).unwrap();
    }
    let bits = [
        0u64,
        0x8000_0000_0000_0000,
        0x7ff0_0000_0000_0000,
        0xfff0_0000_0000_0000,
        0x7ff8_0000_0000_0000,
        0xfff8_0000_0000_0001,
        0x7ff0_0000_0000_0001,
        0x7ff4_0000_0000_0001,
    ];
    for value in bits {
        writer.write_f64(f64::from_bits(value)).unwrap();
    }
    let mut reader = TlReader::new(writer.as_slice(), 256, 10);
    for value in [i32::MIN, -1, 0, 1, i32::MAX] {
        assert_eq!(reader.read_i32().unwrap(), value);
    }
    for value in [i64::MIN, -1, 0, 1, i64::MAX] {
        assert_eq!(reader.read_i64().unwrap(), value);
    }
    for value in bits {
        assert_eq!(reader.read_f64().unwrap().to_bits(), value);
    }
    assert_eq!(reader.remaining(), 0);
}

#[test]
fn vector_boxed_bare_and_count_limits() {
    let mut writer = TlWriter::new(32);
    writer.write_vector_len(0, false).unwrap();
    assert_eq!(writer.as_slice(), &[0, 0, 0, 0]);
    let mut writer = TlWriter::new(32);
    writer.write_vector_len(5, true).unwrap();
    assert_eq!(writer.as_slice(), &[0x15, 0xc4, 0xb5, 0x1c, 5, 0, 0, 0]);
    assert_eq!(&writer.as_slice()[..4], &VECTOR_CONSTRUCTOR.to_le_bytes());
    let mut reader = TlReader::new(writer.as_slice(), 100, 5);
    assert_eq!(reader.read_vector_len(true).unwrap(), 5);
    assert_eq!(reader.position(), 8);
    let mut reader = TlReader::new(&[0, 0, 0, 0, 5, 0, 0, 0], 100, 5);
    assert_eq!(reader.read_vector_len(true), Err(DecodeError::Invalid));
    assert_eq!(reader.position(), 0);
    let mut reader = TlReader::new(&[0xff, 0xff, 0xff, 0xff], 100, 5);
    assert_eq!(reader.read_vector_len(false), Err(DecodeError::Invalid));
    assert_eq!(reader.position(), 0);
    let mut reader = TlReader::new(&[2, 0, 0, 0], 100, 2);
    assert_eq!(reader.read_vector_len(false).unwrap(), 2);
    let mut reader = TlReader::new(&[2, 0, 0, 0], 100, 1);
    assert_eq!(
        reader.read_vector_len(false),
        Err(DecodeError::LimitExceeded)
    );
    assert_eq!(reader.position(), 0);
    let boxed = writer.as_slice();
    for end in 0..boxed.len() {
        let mut reader = TlReader::new(&boxed[..end], 100, 5);
        assert_eq!(reader.read_vector_len(true), Err(DecodeError::Incomplete));
        assert_eq!(reader.position(), 0);
    }
    let mut writer = TlWriter::new(8);
    assert_eq!(
        writer.write_vector_len(1 << 31, false),
        Err(EncodeError::LimitExceeded)
    );
    assert!(writer.as_slice().is_empty());
}

#[test]
fn truncation_at_each_byte_for_primitives() {
    let mut writer = TlWriter::new(64);
    writer.write_i32(-7).unwrap();
    for end in 0..4 {
        let mut reader = TlReader::new(&writer.as_slice()[..end], 100, 10);
        assert_eq!(reader.read_i32(), Err(DecodeError::Incomplete));
        assert_eq!(reader.position(), 0);
    }
    let mut writer = TlWriter::new(64);
    writer.write_i64(i64::MIN).unwrap();
    for end in 0..8 {
        let mut reader = TlReader::new(&writer.as_slice()[..end], 100, 10);
        assert_eq!(reader.read_i64(), Err(DecodeError::Incomplete));
        assert_eq!(reader.position(), 0);
        let mut reader = TlReader::new(&writer.as_slice()[..end], 100, 10);
        assert_eq!(reader.read_f64(), Err(DecodeError::Incomplete));
        assert_eq!(reader.position(), 0);
    }
    let mut writer = TlWriter::new(64);
    writer.write_str("hello world").unwrap();
    for end in 0..writer.as_slice().len() {
        let mut reader = TlReader::new(&writer.as_slice()[..end], 100, 10);
        assert_eq!(reader.read_str(), Err(DecodeError::Incomplete));
        assert_eq!(reader.position(), 0);
    }
    let mut writer = TlWriter::new(1024);
    writer.write_bytes(&[9; 254]).unwrap();
    for end in 0..writer.as_slice().len() {
        let mut reader = TlReader::new(&writer.as_slice()[..end], 1000, 10);
        assert_eq!(reader.read_bytes(), Err(DecodeError::Incomplete));
        assert_eq!(reader.position(), 0);
    }
}

#[test]
fn writer_limits_are_exact_and_atomic() {
    let mut writer = TlWriter::new(4);
    writer.write_u32(0x0102_0304).unwrap();
    assert_eq!(writer.as_slice(), &[4, 3, 2, 1]);
    assert_eq!(writer.write_u32(1), Err(EncodeError::LimitExceeded));
    assert_eq!(writer.as_slice(), &[4, 3, 2, 1]);
    let mut writer = TlWriter::new(0);
    assert_eq!(writer.write_u32(1), Err(EncodeError::LimitExceeded));
    assert_eq!(writer.write_i64(1), Err(EncodeError::LimitExceeded));
    assert_eq!(writer.write_f64(1.0), Err(EncodeError::LimitExceeded));
    assert_eq!(writer.write_bytes(&[]), Err(EncodeError::LimitExceeded));
    assert_eq!(
        writer.write_vector_len(0, false),
        Err(EncodeError::LimitExceeded)
    );
    assert_eq!(
        writer.write_vector_len(0, true),
        Err(EncodeError::LimitExceeded)
    );
    assert!(writer.as_slice().is_empty());
    let mut writer = TlWriter::new(255);
    assert_eq!(
        writer.write_bytes(&[1; 253]),
        Err(EncodeError::LimitExceeded)
    );
    assert!(writer.as_slice().is_empty());
    let mut writer = TlWriter::new(256);
    writer.write_bytes(&[1; 253]).unwrap();
    assert_eq!(writer.as_slice().len(), 256);
    let mut writer = TlWriter::new(259);
    assert_eq!(
        writer.write_bytes(&[1; 254]),
        Err(EncodeError::LimitExceeded)
    );
    assert!(writer.as_slice().is_empty());
    let mut writer = TlWriter::new(260);
    writer.write_bytes(&[1; 254]).unwrap();
    assert_eq!(writer.as_slice().len(), 260);
    let mut writer = TlWriter::new(8);
    (-2i32).encode(&mut writer).unwrap();
    assert_eq!(writer.write_i64(5), Err(EncodeError::LimitExceeded));
    assert_eq!(writer.as_slice(), &[254, 255, 255, 255]);
    assert_eq!(writer.into_vec(), vec![254, 255, 255, 255]);
}

#[test]
fn trait_decode_matches_primitive_readers() {
    let mut writer = TlWriter::new(64);
    "ok".encode(&mut writer).unwrap();
    [1u8, 2, 3, 4].as_slice().encode(&mut writer).unwrap();
    let mut reader = TlReader::new(writer.as_slice(), 64, 10);
    assert_eq!(<&str>::decode(&mut reader).unwrap(), "ok");
    assert_eq!(<&[u8]>::decode(&mut reader).unwrap(), &[1, 2, 3, 4]);
    assert_eq!(reader.remaining(), 0);
}
