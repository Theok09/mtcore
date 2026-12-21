use crate::hash::{sha256, sha512};

const BLOCK_BYTES: usize = 64;

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut normalized = [0u8; BLOCK_BYTES];
    if key.len() > BLOCK_BYTES {
        normalized[..32].copy_from_slice(&sha256(key));
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(BLOCK_BYTES + message.len());
    let mut outer = Vec::with_capacity(BLOCK_BYTES + 32);
    for byte in normalized {
        inner.push(byte ^ 0x36);
        outer.push(byte ^ 0x5c);
    }
    inner.extend_from_slice(message);
    outer.extend_from_slice(&sha256(&inner));
    sha256(&outer)
}

pub fn pbkdf2_sha512(password: &[u8], salt: &[u8], iterations: u32, length: usize) -> Vec<u8> {
    if iterations == 0 || length == 0 {
        return Vec::new();
    }
    let mut output = Vec::with_capacity(length);
    let mut block_index = 1u32;
    while output.len() < length {
        let mut initial = Vec::with_capacity(salt.len() + 4);
        initial.extend_from_slice(salt);
        initial.extend_from_slice(&block_index.to_be_bytes());
        let mut current = hmac_sha512(password, &initial);
        let mut accumulated = current;
        for _ in 1..iterations {
            current = hmac_sha512(password, &current);
            for index in 0..64 {
                accumulated[index] ^= current[index];
            }
        }
        output.extend_from_slice(&accumulated);
        block_index = block_index.wrapping_add(1);
        if block_index == 0 {
            break;
        }
    }
    output.truncate(length);
    output
}

pub fn hmac_sha512(key: &[u8], message: &[u8]) -> [u8; 64] {
    const BLOCK: usize = 128;
    let mut normalized = [0u8; BLOCK];
    if key.len() > BLOCK {
        normalized[..64].copy_from_slice(&sha512(key));
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(BLOCK + message.len());
    let mut outer = Vec::with_capacity(BLOCK + 64);
    for byte in normalized {
        inner.push(byte ^ 0x36);
        outer.push(byte ^ 0x5c);
    }
    inner.extend_from_slice(message);
    outer.extend_from_slice(&sha512(&inner));
    sha512(&outer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(input: &str) -> Vec<u8> {
        let bytes: Vec<u8> = input
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect();
        let mut output = Vec::with_capacity(bytes.len() / 2);
        for pair in bytes.chunks(2) {
            let high = (pair[0] as char).to_digit(16).unwrap();
            let low = (pair[1] as char).to_digit(16).unwrap();
            output.push((high << 4 | low) as u8);
        }
        output
    }

    #[test]
    fn hmac_sha256_matches_rfc4231() {
        assert_eq!(
            hmac_sha256(&[0x0b; 20], b"Hi There").as_slice(),
            &hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")[..]
        );
        assert_eq!(
            hmac_sha256(b"Jefe", b"what do ya want for nothing?").as_slice(),
            &hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")[..]
        );
        assert_eq!(
            hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )
            .as_slice(),
            &hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")[..]
        );
    }

    #[test]
    fn hmac_sha512_matches_rfc4231() {
        assert_eq!(
            hmac_sha512(&[0x0b; 20], b"Hi There").as_slice(),
            &hex(
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
            )[..]
        );
        assert_eq!(
            hmac_sha512(b"Jefe", b"what do ya want for nothing?").as_slice(),
            &hex(
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
            )[..]
        );
    }

    #[test]
    fn pbkdf2_sha512_matches_rfc6070_shape() {
        let first = pbkdf2_sha512(b"password", b"salt", 1, 64);
        assert_eq!(
            first.as_slice(),
            &hex(
                "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce"
            )[..]
        );
        let second = pbkdf2_sha512(b"password", b"salt", 2, 64);
        assert_eq!(
            second.as_slice(),
            &hex(
                "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53cf76cab2868a39b9f7840edce4fef5a82be67335c77a6068e04112754f27ccf4e"
            )[..]
        );
        assert_eq!(pbkdf2_sha512(b"password", b"salt", 4096, 20).len(), 20);
    }
}
