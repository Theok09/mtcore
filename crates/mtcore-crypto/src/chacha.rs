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

macro_rules! quarter {
    ($a:ident, $b:ident, $c:ident, $d:ident) => {
        $a = $a.wrapping_add($b);
        $d = ($d ^ $a).rotate_left(16);
        $c = $c.wrapping_add($d);
        $b = ($b ^ $c).rotate_left(12);
        $a = $a.wrapping_add($b);
        $d = ($d ^ $a).rotate_left(8);
        $c = $c.wrapping_add($d);
        $b = ($b ^ $c).rotate_left(7);
    };
}

fn block(key: &[u8; KEY_BYTES], counter: u32, nonce: [u8; 12]) -> [u8; BLOCK_BYTES] {
    let mut initial = [0u32; 16];
    initial[0] = 0x6170_7865;
    initial[1] = 0x3320_646e;
    initial[2] = 0x7962_2d32;
    initial[3] = 0x6b20_6574;
    for index in 0..8 {
        let start = index * 4;
        initial[index + 4] =
            u32::from_le_bytes(key[start..start + 4].try_into().unwrap_or_default());
    }
    initial[12] = counter;
    for index in 0..3 {
        let start = index * 4;
        initial[13 + index] =
            u32::from_le_bytes(nonce[start..start + 4].try_into().unwrap_or_default());
    }
    let mut x0 = initial[0];
    let mut x1 = initial[1];
    let mut x2 = initial[2];
    let mut x3 = initial[3];
    let mut x4 = initial[4];
    let mut x5 = initial[5];
    let mut x6 = initial[6];
    let mut x7 = initial[7];
    let mut x8 = initial[8];
    let mut x9 = initial[9];
    let mut x10 = initial[10];
    let mut x11 = initial[11];
    let mut x12 = initial[12];
    let mut x13 = initial[13];
    let mut x14 = initial[14];
    let mut x15 = initial[15];
    for _ in 0..10 {
        quarter!(x0, x4, x8, x12);
        quarter!(x1, x5, x9, x13);
        quarter!(x2, x6, x10, x14);
        quarter!(x3, x7, x11, x15);
        quarter!(x0, x5, x10, x15);
        quarter!(x1, x6, x11, x12);
        quarter!(x2, x7, x8, x13);
        quarter!(x3, x4, x9, x14);
    }
    let words = [
        x0.wrapping_add(initial[0]),
        x1.wrapping_add(initial[1]),
        x2.wrapping_add(initial[2]),
        x3.wrapping_add(initial[3]),
        x4.wrapping_add(initial[4]),
        x5.wrapping_add(initial[5]),
        x6.wrapping_add(initial[6]),
        x7.wrapping_add(initial[7]),
        x8.wrapping_add(initial[8]),
        x9.wrapping_add(initial[9]),
        x10.wrapping_add(initial[10]),
        x11.wrapping_add(initial[11]),
        x12.wrapping_add(initial[12]),
        x13.wrapping_add(initial[13]),
        x14.wrapping_add(initial[14]),
        x15.wrapping_add(initial[15]),
    ];
    let mut output = [0u8; BLOCK_BYTES];
    for (index, word) in words.iter().enumerate() {
        output[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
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
