use crate::CryptoError;
use aes::Aes256;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};

fn cipher(key: &[u8; 32]) -> Aes256 {
    Aes256::new(key.into())
}

pub fn ige_encrypt(key: &[u8; 32], iv: &[u8; 32], data: &mut [u8]) -> Result<(), CryptoError> {
    if data.is_empty() || data.len() % 16 != 0 {
        return Err(CryptoError::InvalidLength);
    }
    let cipher = cipher(key);
    let mut previous_ciphertext = [0u8; 16];
    previous_ciphertext.copy_from_slice(&iv[..16]);
    let mut previous_plaintext = [0u8; 16];
    previous_plaintext.copy_from_slice(&iv[16..]);
    for chunk in data.chunks_exact_mut(16) {
        let mut plaintext = [0u8; 16];
        plaintext.copy_from_slice(chunk);
        let mut block = [0u8; 16];
        for index in 0..16 {
            block[index] = plaintext[index] ^ previous_ciphertext[index];
        }
        let mut encrypted = aes::Block::from(block);
        cipher.encrypt_block(&mut encrypted);
        for index in 0..16 {
            chunk[index] = encrypted[index] ^ previous_plaintext[index];
        }
        previous_ciphertext.copy_from_slice(chunk);
        previous_plaintext = plaintext;
    }
    Ok(())
}

pub fn ige_decrypt(key: &[u8; 32], iv: &[u8; 32], data: &mut [u8]) -> Result<(), CryptoError> {
    if data.is_empty() || data.len() % 16 != 0 {
        return Err(CryptoError::InvalidLength);
    }
    let cipher = cipher(key);
    let mut previous_ciphertext = [0u8; 16];
    previous_ciphertext.copy_from_slice(&iv[..16]);
    let mut previous_plaintext = [0u8; 16];
    previous_plaintext.copy_from_slice(&iv[16..]);
    for chunk in data.chunks_exact_mut(16) {
        let mut ciphertext = [0u8; 16];
        ciphertext.copy_from_slice(chunk);
        let mut block = [0u8; 16];
        for index in 0..16 {
            block[index] = ciphertext[index] ^ previous_plaintext[index];
        }
        let mut decrypted = aes::Block::from(block);
        cipher.decrypt_block(&mut decrypted);
        for index in 0..16 {
            chunk[index] = decrypted[index] ^ previous_ciphertext[index];
        }
        previous_ciphertext = ciphertext;
        previous_plaintext.copy_from_slice(chunk);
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
        let cipher = cipher(&key);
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
