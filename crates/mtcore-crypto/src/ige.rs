use crate::CryptoError;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes256Dec, Aes256Enc};

fn encrypt_cipher(key: &[u8; 32]) -> Aes256Enc {
    Aes256Enc::new(key.into())
}

fn decrypt_cipher(key: &[u8; 32]) -> Aes256Dec {
    Aes256Dec::new(key.into())
}

fn words(block: &[u8]) -> (u64, u64) {
    let low = u64::from_le_bytes(block[..8].try_into().unwrap_or_default());
    let high = u64::from_le_bytes(block[8..].try_into().unwrap_or_default());
    (low, high)
}

fn write_words(block: &mut [u8], low: u64, high: u64) {
    block[..8].copy_from_slice(&low.to_le_bytes());
    block[8..].copy_from_slice(&high.to_le_bytes());
}

pub struct IgeCipher {
    cipher: Aes256Enc,
}

impl IgeCipher {
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: encrypt_cipher(key),
        }
    }

    pub fn encrypt(&self, iv: &[u8; 32], data: &mut [u8]) -> Result<(), CryptoError> {
        if data.is_empty() || data.len() % 16 != 0 {
            return Err(CryptoError::InvalidLength);
        }
        let (mut previous_low, mut previous_high) = words(&iv[..16]);
        let (mut plain_low, mut plain_high) = words(&iv[16..]);
        for chunk in data.chunks_exact_mut(16) {
            let (low, high) = words(chunk);
            let mut block = aes::Block::default();
            write_words(&mut block, low ^ previous_low, high ^ previous_high);
            self.cipher.encrypt_block(&mut block);
            let (cipher_low, cipher_high) = words(&block);
            let out_low = cipher_low ^ plain_low;
            let out_high = cipher_high ^ plain_high;
            write_words(chunk, out_low, out_high);
            previous_low = out_low;
            previous_high = out_high;
            plain_low = low;
            plain_high = high;
        }
        Ok(())
    }
}

pub struct IgeDecipher {
    cipher: Aes256Dec,
}

impl IgeDecipher {
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: decrypt_cipher(key),
        }
    }

    pub fn decrypt_into(
        &self,
        iv: &[u8; 32],
        source: &[u8],
        destination: &mut [u8],
    ) -> Result<(), CryptoError> {
        if source.is_empty() || source.len() % 16 != 0 || destination.len() != source.len() {
            return Err(CryptoError::InvalidLength);
        }
        let (mut previous_cipher_low, mut previous_cipher_high) = words(&iv[..16]);
        let (mut previous_plain_low, mut previous_plain_high) = words(&iv[16..]);
        for (input, output) in source
            .chunks_exact(16)
            .zip(destination.chunks_exact_mut(16))
        {
            let (cipher_low, cipher_high) = words(input);
            let mut block = aes::Block::default();
            write_words(
                &mut block,
                cipher_low ^ previous_plain_low,
                cipher_high ^ previous_plain_high,
            );
            self.cipher.decrypt_block(&mut block);
            let (plain_low, plain_high) = words(&block);
            let out_low = plain_low ^ previous_cipher_low;
            let out_high = plain_high ^ previous_cipher_high;
            write_words(output, out_low, out_high);
            previous_cipher_low = cipher_low;
            previous_cipher_high = cipher_high;
            previous_plain_low = out_low;
            previous_plain_high = out_high;
        }
        Ok(())
    }
}

pub fn ige_encrypt(key: &[u8; 32], iv: &[u8; 32], data: &mut [u8]) -> Result<(), CryptoError> {
    if data.is_empty() || data.len() % 16 != 0 {
        return Err(CryptoError::InvalidLength);
    }
    let cipher = encrypt_cipher(key);
    let (mut previous_low, mut previous_high) = words(&iv[..16]);
    let (mut plain_low, mut plain_high) = words(&iv[16..]);
    for chunk in data.chunks_exact_mut(16) {
        let (low, high) = words(chunk);
        let mut block = aes::Block::default();
        write_words(&mut block, low ^ previous_low, high ^ previous_high);
        cipher.encrypt_block(&mut block);
        let (cipher_low, cipher_high) = words(&block);
        let out_low = cipher_low ^ plain_low;
        let out_high = cipher_high ^ plain_high;
        write_words(chunk, out_low, out_high);
        previous_low = out_low;
        previous_high = out_high;
        plain_low = low;
        plain_high = high;
    }
    Ok(())
}

pub fn ige_decrypt(key: &[u8; 32], iv: &[u8; 32], data: &mut [u8]) -> Result<(), CryptoError> {
    if data.is_empty() || data.len() % 16 != 0 {
        return Err(CryptoError::InvalidLength);
    }
    let cipher = decrypt_cipher(key);
    let (mut previous_cipher_low, mut previous_cipher_high) = words(&iv[..16]);
    let (mut plain_low, mut plain_high) = words(&iv[16..]);
    for chunk in data.chunks_exact_mut(16) {
        let (cipher_low, cipher_high) = words(chunk);
        let mut block = aes::Block::default();
        write_words(&mut block, cipher_low ^ plain_low, cipher_high ^ plain_high);
        cipher.decrypt_block(&mut block);
        let (low, high) = words(&block);
        let out_low = low ^ previous_cipher_low;
        let out_high = high ^ previous_cipher_high;
        write_words(chunk, out_low, out_high);
        previous_cipher_low = cipher_low;
        previous_cipher_high = cipher_high;
        plain_low = out_low;
        plain_high = out_high;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZERO_IV: [u8; 32] = [0; 32];

    #[test]
    fn rejects_unaligned_input() {
        let key = [7u8; 32];
        let mut data = [0u8; 20];
        assert_eq!(
            ige_encrypt(&key, &ZERO_IV, &mut data),
            Err(CryptoError::InvalidLength)
        );
        assert_eq!(
            ige_decrypt(&key, &ZERO_IV, &mut data),
            Err(CryptoError::InvalidLength)
        );
        assert_eq!(
            ige_encrypt(&key, &ZERO_IV, &mut []),
            Err(CryptoError::InvalidLength)
        );
    }

    #[test]
    fn roundtrips_every_block_count() {
        let key = [0x5au8; 32];
        let iv = [0x33u8; 32];
        for blocks in 1..=8 {
            let mut data = vec![0u8; blocks * 16];
            for (index, byte) in data.iter_mut().enumerate() {
                *byte = index as u8;
            }
            let original = data.clone();
            ige_encrypt(&key, &iv, &mut data).unwrap();
            assert_ne!(data, original);
            ige_decrypt(&key, &iv, &mut data).unwrap();
            assert_eq!(data, original);
        }
    }

    #[test]
    fn single_block_matches_definition() {
        let key = [0x11u8; 32];
        let mut iv = [0u8; 32];
        iv[0] = 0xaa;
        iv[16] = 0xbb;
        let mut data = [0x42u8; 16];
        ige_encrypt(&key, &iv, &mut data).unwrap();
        let cipher = encrypt_cipher(&key);
        let mut block = [0u8; 16];
        for index in 0..16 {
            block[index] = 0x42 ^ iv[index];
        }
        let mut expected = aes::Block::from(block);
        cipher.encrypt_block(&mut expected);
        for index in 0..16 {
            assert_eq!(data[index], expected[index] ^ iv[16 + index]);
        }
    }
}

#[cfg(test)]
mod into_tests {
    use super::*;

    #[test]
    fn decrypting_into_a_destination_matches_the_in_place_path() {
        let key = [0x2bu8; 32];
        let iv: [u8; 32] = core::array::from_fn(|index| index as u8);
        let plaintext: [u8; 160] = core::array::from_fn(|index| (index as u8).wrapping_mul(7));
        let mut in_place = plaintext;
        ige_encrypt(&key, &iv, &mut in_place).expect("encrypt");
        let mut copy = in_place;
        ige_decrypt(&key, &iv, &mut copy).expect("decrypt");
        assert_eq!(copy, plaintext);
        let mut destination = [0u8; 160];
        IgeDecipher::new(&key)
            .decrypt_into(&iv, &in_place, &mut destination)
            .expect("decrypt into");
        assert_eq!(destination, plaintext);
    }
}
