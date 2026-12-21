use crate::CryptoError;
use crate::ctr::AesCtr;
use crate::random::{RandomSource, SystemRandom};

#[derive(Debug)]
pub struct SeededRandom {
    stream: AesCtr,
}

impl SeededRandom {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            stream: AesCtr::new(&seed, &[0u8; 16]),
        }
    }

    pub fn from_material(key: [u8; 32], iv: [u8; 16]) -> Self {
        Self {
            stream: AesCtr::new(&key, &iv),
        }
    }

    pub fn from_system() -> Result<Self, CryptoError> {
        let mut material = [0u8; 48];
        SystemRandom::new().fill(&mut material)?;
        let mut key = [0u8; 32];
        key.copy_from_slice(&material[..32]);
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&material[32..]);
        Ok(Self::from_material(key, iv))
    }
}

impl RandomSource for SeededRandom {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), CryptoError> {
        self.stream.apply(bytes);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_seed_produces_the_same_stream() {
        let mut first = SeededRandom::from_seed([7u8; 32]);
        let mut second = SeededRandom::from_seed([7u8; 32]);
        let mut a = [0u8; 96];
        let mut b = [0u8; 96];
        first.fill(&mut a).expect("fill");
        second.fill(&mut b).expect("fill");
        assert_eq!(a, b);
    }

    #[test]
    fn different_seeds_diverge_and_the_stream_continues() {
        let mut first = SeededRandom::from_seed([1u8; 32]);
        let mut second = SeededRandom::from_seed([2u8; 32]);
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        first.fill(&mut a).expect("fill");
        second.fill(&mut b).expect("fill");
        assert_ne!(a, b);
        let mut tail = [0u8; 32];
        second.fill(&mut tail).expect("fill");
        let mut combined = Vec::new();
        combined.extend_from_slice(&b);
        combined.extend_from_slice(&tail);
        let mut once = SeededRandom::from_seed([2u8; 32]);
        let mut expected = [0u8; 64];
        once.fill(&mut expected).expect("fill");
        assert_eq!(combined, expected.to_vec());
    }

    #[test]
    fn a_system_seeded_stream_is_not_zero() {
        let mut stream = SeededRandom::from_system().expect("stream");
        let mut bytes = [0u8; 64];
        stream.fill(&mut bytes).expect("fill");
        assert!(bytes.iter().any(|byte| *byte != 0));
    }
}
