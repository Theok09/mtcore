use crate::CryptoError;

pub trait RandomSource {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), CryptoError>;
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SystemRandom;

impl SystemRandom {
    pub fn new() -> Self {
        Self
    }
}

impl RandomSource for SystemRandom {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), CryptoError> {
        getrandom::fill(bytes).map_err(|_| CryptoError::Entropy)
    }
}
