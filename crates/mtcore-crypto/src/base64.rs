use crate::CryptoError;

fn sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub fn decode(input: &str) -> Result<Vec<u8>, CryptoError> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if bytes.len() % 4 != 0 {
        return Err(CryptoError::InvalidPem);
    }
    let mut output = Vec::with_capacity(bytes.len() / 4 * 3);
    for quad in bytes.chunks(4) {
        let padding = quad.iter().rev().take_while(|byte| **byte == b'=').count();
        if padding > 2 {
            return Err(CryptoError::InvalidPem);
        }
        let mut accumulator = 0u32;
        for (index, byte) in quad.iter().enumerate() {
            let value = if *byte == b'=' {
                if index + padding < 4 {
                    return Err(CryptoError::InvalidPem);
                }
                0
            } else {
                sextet(*byte).ok_or(CryptoError::InvalidPem)?
            };
            accumulator = accumulator << 6 | u32::from(value);
        }
        let decoded = [
            (accumulator >> 16) as u8,
            (accumulator >> 8) as u8,
            accumulator as u8,
        ];
        output.extend_from_slice(&decoded[..3 - padding]);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_reference_strings() {
        assert_eq!(decode("").unwrap(), b"");
        assert_eq!(decode("Zg==").unwrap(), b"f");
        assert_eq!(decode("Zm8=").unwrap(), b"fo");
        assert_eq!(decode("Zm9v").unwrap(), b"foo");
        assert_eq!(decode("Zm9vYg==").unwrap(), b"foob");
        assert_eq!(decode("Zm9vYmE=").unwrap(), b"fooba");
        assert_eq!(decode("Zm9vYmFy").unwrap(), b"foobar");
        assert_eq!(decode("Zm9vYmFy\n").unwrap(), b"foobar");
        assert_eq!(decode("Zm9v YmFy").unwrap(), b"foobar");
    }

    #[test]
    fn decodes_all_remainder_lengths() {
        for (encoded, expected) in [
            ("QQ==", &b"A"[..]),
            ("QUI=", &b"AB"[..]),
            ("QUJD", &b"ABC"[..]),
            ("QUJDRA==", &b"ABCD"[..]),
        ] {
            assert_eq!(decode(encoded).unwrap(), expected);
        }
    }

    #[test]
    fn rejects_malformed_input() {
        assert!(decode("Zg=").is_err());
        assert!(decode("Z===").is_err());
        assert!(decode("Zg==Zg==").is_ok());
        assert!(decode("Z!==").is_err());
        assert!(decode("Zg=a").is_err());
    }
}
