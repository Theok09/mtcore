use crate::CryptoError;
use crate::random::{RandomSource, SystemRandom};

const KEY_BYTES: usize = 32;
const BLOCK_BYTES: usize = 64;

#[derive(Debug)]
pub struct SeededRandom {
    key: [u8; KEY_BYTES],
    counter: u32,
    block: [u8; BLOCK_BYTES],
    offset: usize,
}

fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(7);
}

fn block(key: &[u8; KEY_BYTES], counter: u32, nonce: [u8; 12]) -> [u8; BLOCK_BYTES] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for index in 0..8 {
        let start = index * 4;
        state[index + 4] = u32::from_le_bytes(key[start..start + 4].try_into().unwrap_or_default());
    }
    state[12] = counter;
    for index in 0..3 {
        let start = index * 4;
        state[13 + index] =
            u32::from_le_bytes(nonce[start..start + 4].try_into().unwrap_or_default());
    }
    let mut working = state;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }
    let mut output = [0u8; BLOCK_BYTES];
    for (index, word) in working.iter().enumerate() {
        let mixed = word.wrapping_add(state[index]);
        output[index * 4..index * 4 + 4].copy_from_slice(&mixed.to_le_bytes());
    }
    output
}

impl SeededRandom {
    pub fn from_seed(seed: [u8; KEY_BYTES]) -> Self {
        Self {
            key: seed,
            counter: 0,
            block: [0u8; BLOCK_BYTES],
            offset: BLOCK_BYTES,
        }
    }

    pub fn from_system() -> Result<Self, CryptoError> {
        let mut seed = [0u8; KEY_BYTES];
        SystemRandom::new().fill(&mut seed)?;
        Ok(Self::from_seed(seed))
    }

    fn refill(&mut self) {
        if self.counter == u32::MAX {
            let mut input = [0u8; KEY_BYTES + 4];
            input[..KEY_BYTES].copy_from_slice(&self.key);
            input[KEY_BYTES..].copy_from_slice(&self.counter.to_le_bytes());
            self.key = crate::sha256(&input);
            self.counter = 0;
        } else {
            self.counter += 1;
        }
        self.block = block(&self.key, self.counter, [0u8; 12]);
        self.offset = 0;
    }
}

impl RandomSource for SeededRandom {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), CryptoError> {
        let mut written = 0;
        while written < bytes.len() {
            if self.offset == BLOCK_BYTES {
                self.refill();
            }
            let available = BLOCK_BYTES - self.offset;
            let take = available.min(bytes.len() - written);
            bytes[written..written + take]
                .copy_from_slice(&self.block[self.offset..self.offset + take]);
            self.offset += take;
            written += take;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_rfc_8439_block_vector() {
        let mut key = [0u8; KEY_BYTES];
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = index as u8;
        }
        let nonce = [0, 0, 0, 0x09, 0, 0, 0, 0x4a, 0, 0, 0, 0];
        let expected: [u8; BLOCK_BYTES] = [
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20,
            0x71, 0xc4, 0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a,
            0xc3, 0xd4, 0x6c, 0x4e, 0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2,
            0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2, 0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9,
            0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e,
        ];
        assert_eq!(block(&key, 1, nonce), expected);
    }

    #[test]
    fn streams_deterministically_and_rekeys_on_overflow() {
        let mut first = SeededRandom::from_seed([5u8; KEY_BYTES]);
        let mut second = SeededRandom::from_seed([5u8; KEY_BYTES]);
        let mut left = [0u8; 200];
        let mut right = [0u8; 200];
        first.fill(&mut left).expect("fill");
        second.fill(&mut right).expect("fill");
        assert_eq!(left, right);
        assert_ne!(left, [0u8; 200]);
        let mut other = SeededRandom::from_seed([6u8; KEY_BYTES]);
        let mut different = [0u8; 200];
        other.fill(&mut different).expect("fill");
        assert_ne!(left, different);
        let mut tail = [0u8; 8];
        first.fill(&mut tail).expect("fill");
        assert_eq!(tail, right_after(&mut second, 8));
        let key_before = first.key;
        first.counter = u32::MAX;
        first.offset = BLOCK_BYTES;
        first.fill(&mut left).expect("fill");
        assert!(first.counter <= 4);
        assert_ne!(first.key, key_before);
        assert_ne!(left, [0u8; 200]);
    }

    fn right_after(random: &mut SeededRandom, count: usize) -> [u8; 8] {
        let mut tail = [0u8; 8];
        random.fill(&mut tail[..count]).expect("fill");
        tail
    }
}
