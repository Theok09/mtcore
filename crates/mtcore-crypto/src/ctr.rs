use aes::Aes256;
use aes::cipher::{BlockEncrypt, KeyInit};

#[derive(Debug)]
pub struct AesCtr {
    cipher: Aes256,
    counter: [u8; 16],
    keystream: [u8; 16],
    position: usize,
}

impl AesCtr {
    pub fn new(key: &[u8; 32], iv: &[u8; 16]) -> Self {
        Self {
            cipher: Aes256::new(key.into()),
            counter: *iv,
            keystream: [0u8; 16],
            position: 16,
        }
    }

    fn increment(counter: &mut [u8; 16]) {
        for index in (0..16).rev() {
            counter[index] = counter[index].wrapping_add(1);
            if counter[index] != 0 {
                break;
            }
        }
    }

    fn refill(&mut self) {
        let mut block = aes::Block::from(self.counter);
        self.cipher.encrypt_block(&mut block);
        self.keystream.copy_from_slice(&block);
        Self::increment(&mut self.counter);
        self.position = 0;
    }

    pub fn apply(&mut self, data: &mut [u8]) {
        let mut offset = 0;
        while offset < data.len() {
            if self.position == 16 {
                self.refill();
            }
            let take = (16 - self.position).min(data.len() - offset);
            let keystream = &self.keystream[self.position..self.position + take];
            for (byte, mask) in data[offset..offset + take].iter_mut().zip(keystream) {
                *byte ^= *mask;
            }
            self.position += take;
            offset += take;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_nist_ctr_vectors() {
        let key: [u8; 32] = *b"0123456789abcdef0123456789abcdef";
        let mut iv = [0u8; 16];
        iv[15] = 1;
        let mut cipher = AesCtr::new(&key, &iv);
        let mut data = [0u8; 16];
        cipher.apply(&mut data);
        assert_eq!(
            data,
            [
                0x04, 0xeb, 0x02, 0x19, 0x95, 0x47, 0xfc, 0xab, 0xda, 0x08, 0x1d, 0x2b, 0x2a, 0x6d,
                0x76, 0x92
            ]
        );
    }

    #[test]
    fn stream_roundtrips_across_calls() {
        let key = [0x23u8; 32];
        let iv = [0x45u8; 16];
        let original: Vec<u8> = (0..70).map(|index| index as u8).collect();
        let mut encryptor = AesCtr::new(&key, &iv);
        let mut encrypted = original.clone();
        encryptor.apply(&mut encrypted[..13]);
        encryptor.apply(&mut encrypted[13..]);
        assert_ne!(encrypted, original);
        let mut decryptor = AesCtr::new(&key, &iv);
        let mut decrypted = encrypted.clone();
        decryptor.apply(&mut decrypted);
        assert_eq!(decrypted, original);
    }

    #[test]
    fn counter_carries_across_limbs() {
        let mut counter = [0xffu8; 16];
        AesCtr::increment(&mut counter);
        assert_eq!(counter, [0u8; 16]);
        let mut counter = [0u8; 16];
        counter[15] = 0xff;
        AesCtr::increment(&mut counter);
        assert_eq!(counter[14], 1);
        assert_eq!(counter[15], 0);
    }
}
