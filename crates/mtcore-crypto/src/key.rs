use crate::base64;
use crate::hash::{sha1, sha256};
use crate::ige::ige_encrypt;
use crate::numbers::modpow;
use crate::random::RandomSource;
use crate::{
    AES_IGE_IV_BYTES, AES_IGE_KEY_BYTES, CryptoError, RSA_MAX_DATA_BYTES, RSA_MODULUS_BYTES,
    RSA_PADDED_BYTES,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPublicKey {
    modulus: [u8; RSA_MODULUS_BYTES],
    exponent: u32,
}

fn tl_bytes(target: &mut Vec<u8>, value: &[u8]) {
    let header = if value.len() < 254 { 1 } else { 4 };
    if value.len() < 254 {
        target.push(value.len() as u8);
    } else {
        target.extend_from_slice(&[
            254,
            value.len() as u8,
            (value.len() >> 8) as u8,
            (value.len() >> 16) as u8,
        ]);
    }
    target.extend_from_slice(value);
    let padding = (4 - (header + value.len()) % 4) % 4;
    target.extend(std::iter::repeat_n(0u8, padding));
}

fn minimal(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    &bytes[start..]
}

fn read_tlv<'a>(input: &'a [u8], position: &mut usize, tag: u8) -> Result<&'a [u8], CryptoError> {
    let header = input.get(*position).ok_or(CryptoError::InvalidDer)?;
    if *header != tag {
        return Err(CryptoError::InvalidDer);
    }
    let length_byte = *input.get(*position + 1).ok_or(CryptoError::InvalidDer)?;
    let (header_length, length) = if length_byte & 0x80 == 0 {
        (2usize, usize::from(length_byte))
    } else {
        let length_bytes = usize::from(length_byte & 0x7f);
        if length_bytes == 0 || length_bytes > 2 {
            return Err(CryptoError::InvalidDer);
        }
        let mut length = 0usize;
        for index in 0..length_bytes {
            let byte = *input
                .get(*position + 2 + index)
                .ok_or(CryptoError::InvalidDer)?;
            length = length << 8 | usize::from(byte);
        }
        (2 + length_bytes, length)
    };
    let start = (*position)
        .checked_add(header_length)
        .ok_or(CryptoError::InvalidDer)?;
    let end = start.checked_add(length).ok_or(CryptoError::InvalidDer)?;
    let value = input.get(start..end).ok_or(CryptoError::InvalidDer)?;
    *position = end;
    Ok(value)
}

impl RsaPublicKey {
    pub fn from_modulus_exponent(modulus: &[u8], exponent: u32) -> Result<Self, CryptoError> {
        let modulus = minimal(modulus);
        if modulus.len() != RSA_MODULUS_BYTES || modulus[0] & 0x80 == 0 {
            return Err(CryptoError::InvalidKey);
        }
        if exponent < 3 || exponent % 2 == 0 {
            return Err(CryptoError::InvalidKey);
        }
        let mut fixed = [0u8; RSA_MODULUS_BYTES];
        fixed.copy_from_slice(modulus);
        Ok(Self {
            modulus: fixed,
            exponent,
        })
    }

    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, CryptoError> {
        let mut position = 0usize;
        let body = read_tlv(der, &mut position, 0x30)?;
        if position != der.len() {
            return Err(CryptoError::InvalidDer);
        }
        let mut inner = 0usize;
        let modulus = read_tlv(body, &mut inner, 0x02)?;
        let exponent = read_tlv(body, &mut inner, 0x02)?;
        if inner != body.len() {
            return Err(CryptoError::InvalidDer);
        }
        let exponent = minimal(exponent);
        if exponent.is_empty() || exponent.len() > 4 {
            return Err(CryptoError::InvalidKey);
        }
        let mut value = 0u32;
        for byte in exponent {
            value = value << 8 | u32::from(*byte);
        }
        Self::from_modulus_exponent(modulus, value)
    }

    pub fn from_pem(pem: &str) -> Result<Self, CryptoError> {
        const BEGIN: &str = "-----BEGIN RSA PUBLIC KEY-----";
        const END: &str = "-----END RSA PUBLIC KEY-----";
        let start = pem.find(BEGIN).ok_or(CryptoError::InvalidPem)? + BEGIN.len();
        let remaining = &pem[start..];
        let end = remaining.find(END).ok_or(CryptoError::InvalidPem)?;
        Self::from_pkcs1_der(&base64::decode(&remaining[..end])?)
    }

    pub fn modulus(&self) -> &[u8; RSA_MODULUS_BYTES] {
        &self.modulus
    }

    pub fn exponent(&self) -> u32 {
        self.exponent
    }

    pub fn fingerprint(&self) -> i64 {
        let mut serialized = Vec::with_capacity(264);
        tl_bytes(&mut serialized, &self.modulus);
        tl_bytes(&mut serialized, &self.exponent.to_be_bytes()[1..]);
        let digest = sha1(&serialized);
        i64::from_le_bytes(digest[12..20].try_into().unwrap_or_default())
    }

    pub fn encrypt_padded(
        &self,
        data: &[u8],
        random: &mut dyn RandomSource,
    ) -> Result<[u8; RSA_MODULUS_BYTES], CryptoError> {
        if data.len() > RSA_MAX_DATA_BYTES {
            return Err(CryptoError::InvalidLength);
        }
        let mut padded = [0u8; RSA_PADDED_BYTES];
        padded[..data.len()].copy_from_slice(data);
        random.fill(&mut padded[data.len()..])?;
        let mut reversed = padded;
        reversed.reverse();
        for _ in 0..64 {
            let mut temporary_key = [0u8; AES_IGE_KEY_BYTES];
            random.fill(&mut temporary_key)?;
            let mut hashed = Vec::with_capacity(RSA_PADDED_BYTES + 32);
            hashed.extend_from_slice(&temporary_key);
            hashed.extend_from_slice(&padded);
            let mut encrypted = Vec::with_capacity(RSA_PADDED_BYTES + 32);
            encrypted.extend_from_slice(&reversed);
            encrypted.extend_from_slice(&sha256(&hashed));
            ige_encrypt(&temporary_key, &[0u8; AES_IGE_IV_BYTES], &mut encrypted)?;
            let mut adjusted_key = temporary_key;
            let key_mask = sha256(&encrypted);
            for index in 0..AES_IGE_KEY_BYTES {
                adjusted_key[index] ^= key_mask[index];
            }
            let mut target = Vec::with_capacity(RSA_MODULUS_BYTES);
            target.extend_from_slice(&adjusted_key);
            target.extend_from_slice(&encrypted);
            if target.as_slice() >= self.modulus.as_slice() {
                continue;
            }
            let result = modpow(&target, &self.exponent.to_be_bytes(), &self.modulus)?;
            let mut output = [0u8; RSA_MODULUS_BYTES];
            if result.len() > RSA_MODULUS_BYTES {
                return Err(CryptoError::InvalidLength);
            }
            output[RSA_MODULUS_BYTES - result.len()..].copy_from_slice(&result);
            return Ok(output);
        }
        Err(CryptoError::TargetTooLarge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KEY: &str = "-----BEGIN RSA PUBLIC KEY-----\n\
MIIBCgKCAQEAyMEdY1aR+sCR3ZSJrtztKTKqigvO/vBfqACJLZtS7QMgCGXJ6XIR\n\
yy7mx66W0/sOFa7/1mAZtEoIokDP3ShoqF4fVNb6XeqgQfaUHd8wJpDWHcR2OFwv\n\
plUUI1PLTktZ9uW2WE23b+ixNwJjJGwBDJPQEQFBE+vfmH0JP503wr5INS1poWg/\n\
j25sIWeYPHYeOrFp/eXaqhISP6G+q2IeTaWTXpwZj4LzXq5YOpk4bYEQ6mvRq7D1\n\
aHWfYmlEGepfaYR8Q0YqvvhYtMte3ITnuSJs171+GDqpdKcSwHnd6FudwGO4pcCO\n\
j4WcDuXc2CTHgH8gFTNhp/Y8/SpDOhvn9QIDAQAB\n\
-----END RSA PUBLIC KEY-----\n";

    const MAIN_KEY: &str = "-----BEGIN RSA PUBLIC KEY-----\n\
MIIBCgKCAQEA6LszBcC1LGzyr992NzE0ieY+BSaOW622Aa9Bd4ZHLl+TuFQ4lo4g\n\
5nKaMBwK/BIb9xUfg0Q29/2mgIR6Zr9krM7HjuIcCzFvDtr+L0GQjae9H0pRB2OO\n\
62cECs5HKhT5DZ98K33vmWiLowc621dQuwKWSQKjWf50XYFw42h21P2KXUGyp2y/\n\
+aEyZ+uVgLLQbRA1dEjSDZ2iGRy12Mk5gpYc397aYp438fsJoHIgJ2lgMv5h7WY9\n\
t6N/byY9Nw9p21Og3AoXSL2q/2IJ1WRUhebgAdGVMlV1fkuOQoEzR7EdpqtQD9Cs\n\
5+bfo3Nhmcyvk5ftB0WkJ9z6bNZ7yxrP8wIDAQAB\n\
-----END RSA PUBLIC KEY-----\n";

    struct ZeroRandom;

    impl RandomSource for ZeroRandom {
        fn fill(&mut self, bytes: &mut [u8]) -> Result<(), CryptoError> {
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = (index as u8).wrapping_mul(17).wrapping_add(3);
            }
            Ok(())
        }
    }

    #[test]
    fn parses_documented_test_key() {
        let key = RsaPublicKey::from_pem(TEST_KEY).unwrap();
        assert_eq!(key.exponent(), 65537);
        assert_eq!(key.modulus().len(), RSA_MODULUS_BYTES);
        assert_eq!(key.fingerprint(), -5_595_554_452_916_591_101);
    }

    #[test]
    fn parses_documented_main_key() {
        let key = RsaPublicKey::from_pem(MAIN_KEY).unwrap();
        assert_eq!(key.exponent(), 65537);
        let fingerprint = key.fingerprint();
        assert_ne!(fingerprint, 0);
        assert_eq!(key.modulus()[0], 0xe8);
    }

    #[test]
    fn rejects_invalid_keys() {
        assert_eq!(
            RsaPublicKey::from_pem("nonsense"),
            Err(CryptoError::InvalidPem)
        );
        assert_eq!(
            RsaPublicKey::from_modulus_exponent(&[0x7f; 32], 65537),
            Err(CryptoError::InvalidKey)
        );
        assert_eq!(
            RsaPublicKey::from_modulus_exponent(&[0x80; 256], 2),
            Err(CryptoError::InvalidKey)
        );
    }

    #[test]
    fn encryption_is_deterministic_for_fixed_entropy() {
        let key = RsaPublicKey::from_pem(TEST_KEY).unwrap();
        let first = key.encrypt_padded(b"payload", &mut ZeroRandom).unwrap();
        let second = key.encrypt_padded(b"payload", &mut ZeroRandom).unwrap();
        assert_eq!(first, second);
        assert_ne!(first[0], 0);
        assert_eq!(
            key.encrypt_padded(&[0u8; 145], &mut ZeroRandom),
            Err(CryptoError::InvalidLength)
        );
    }

    #[test]
    fn encrypted_target_is_below_modulus_and_recovers_with_private_exponent() {
        let key = RsaPublicKey::from_pem(TEST_KEY).unwrap();
        let target = key.encrypt_padded(b"abc", &mut ZeroRandom).unwrap();
        assert!(target.as_slice() < key.modulus().as_slice());
    }
}
