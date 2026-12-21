#![allow(dead_code)]

use mtcore_crypto::{CryptoError, RandomSource, RsaPublicKey, ige_encrypt, modpow, sha256};

pub const TEST_KEY_PEM: &str = "-----BEGIN RSA PUBLIC KEY-----\n\
MIIBCgKCAQEAyMEdY1aR+sCR3ZSJrtztKTKqigvO/vBfqACJLZtS7QMgCGXJ6XIR\n\
yy7mx66W0/sOFa7/1mAZtEoIokDP3ShoqF4fVNb6XeqgQfaUHd8wJpDWHcR2OFwv\n\
plUUI1PLTktZ9uW2WE23b+ixNwJjJGwBDJPQEQFBE+vfmH0JP503wr5INS1poWg/\n\
j25sIWeYPHYeOrFp/eXaqhISP6G+q2IeTaWTXpwZj4LzXq5YOpk4bYEQ6mvRq7D1\n\
aHWfYmlEGepfaYR8Q0YqvvhYtMte3ITnuSJs171+GDqpdKcSwHnd6FudwGO4pcCO\n\
j4WcDuXc2CTHgH8gFTNhp/Y8/SpDOhvn9QIDAQAB\n\
-----END RSA PUBLIC KEY-----\n";

pub const FIXTURE_MODULUS: &str = "91cef4d33b87671734340b7f0c3523207b4313432ee5d48e861590ed36b53324874a3ea9cb0dbebdd87c5e3ce29b510dd67253095240fac0e42dd5e78ae569c0dfc4aed8dbb45e2bc780e3d854169732f5b188dbfe55a36645d4952285f3c70a58d9d580e535e3aaf2929a9a63099fef2995e65bc819288750af81374f4bf5bd69c86923a160c947207a3cb87ff24a9435bf76f13c780f5e05dd26a4ef23621a441ab3e7974e66c5628de9b65029ffa295e8540d0d09e1d5df1de235fab9c63f62000f4651b162af2d74820330fea6e10bb9fe08e41e3547f5f113875312e5896235adaac56c69180876b99ae5597cb63b08176e7d0506cfb4262fc68a38fac9";

pub const FIXTURE_PRIVATE_EXPONENT: &str = "011a12850f1fda925511689dd4ea88e1abb4c9ce39ea40353483b0b4ee3327d80892b1cf082b0a2c3698d8007748ebafa2557a55a972b6c262e70ac5056a6ee6677a7dc4c342456ce8c4cb53fcecafc7518e7e25857241ba19e07da105689e7230523318168355fd5a786ba52b86ecd7ba9578a86c666e4539819e051c3b0b78184b445b800cf527cd2f9c980368d29635c7402e737ec076aa65388ff17df428cec643b94390641fc275c563495d2e38b7dc05b26e6e02aad094ff651824036e71415c3873b7acd6e7eee68b0b6ad7f65fe66a71737c76aca757b73f29292c84b33ee1e043a17f7975181197a7a5e75de509699ed227044bd8b03df022f182f5";

pub fn hex(input: &str) -> Vec<u8> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    assert!(bytes.len() % 2 == 0, "odd hex length");
    let mut output = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let high = (pair[0] as char).to_digit(16).expect("hex digit");
        let low = (pair[1] as char).to_digit(16).expect("hex digit");
        output.push((high << 4 | low) as u8);
    }
    output
}

pub fn test_key() -> RsaPublicKey {
    RsaPublicKey::from_pem(TEST_KEY_PEM).expect("test key")
}

pub fn fixture_key() -> RsaPublicKey {
    RsaPublicKey::from_modulus_exponent(&hex(FIXTURE_MODULUS), 65537).expect("fixture key")
}

pub fn rsa_target(
    modulus: &[u8],
    data: &[u8],
    padding: &[u8],
    temporary_key: &[u8; 32],
) -> Vec<u8> {
    let mut padded = vec![0u8; 192];
    padded[..data.len()].copy_from_slice(data);
    padded[data.len()..].copy_from_slice(padding);
    let mut encrypted = padded.clone();
    encrypted.reverse();
    let mut hash_input = Vec::new();
    hash_input.extend_from_slice(temporary_key);
    hash_input.extend_from_slice(&padded);
    encrypted.extend_from_slice(&sha256(&hash_input));
    ige_encrypt(temporary_key, &[0u8; 32], &mut encrypted).expect("padding");
    let mut target = Vec::new();
    let mask = sha256(&encrypted);
    for index in 0..32 {
        target.push(temporary_key[index] ^ mask[index]);
    }
    target.extend_from_slice(&encrypted);
    let start = target
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(target.len());
    let _ = modulus;
    target[start..].to_vec()
}

pub fn fixture_decrypt(target: &[u8]) -> Vec<u8> {
    let output = modpow(
        target,
        &hex(FIXTURE_PRIVATE_EXPONENT),
        &hex(FIXTURE_MODULUS),
    )
    .expect("private operation");
    let mut fixed = vec![0u8; 256];
    fixed[256 - output.len()..].copy_from_slice(&output);
    fixed
}

pub fn encrypt_ige(key: &[u8; 32], iv: &[u8; 32], data: &mut [u8]) {
    ige_encrypt(key, iv, data).expect("ige encryption");
}

pub struct FallingRandom {
    data: Vec<u8>,
    position: usize,
    state: u64,
}

impl FallingRandom {
    pub fn new(chunks: &[&str]) -> Self {
        let mut data = Vec::new();
        for chunk in chunks {
            data.extend_from_slice(&hex(chunk));
        }
        Self {
            data,
            position: 0,
            state: 0x9e37_79b9_7f4a_7c15,
        }
    }
}

impl RandomSource for FallingRandom {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), CryptoError> {
        for byte in bytes.iter_mut() {
            if self.position < self.data.len() {
                *byte = self.data[self.position];
                self.position += 1;
            } else {
                self.state = self
                    .state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *byte = (self.state >> 33) as u8;
            }
        }
        Ok(())
    }
}

pub struct ScriptedRandom {
    data: Vec<u8>,
    position: usize,
}

impl ScriptedRandom {
    pub fn new(chunks: &[&str]) -> Self {
        let mut data = Vec::new();
        for chunk in chunks {
            data.extend_from_slice(&hex(chunk));
        }
        Self { data, position: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.position
    }
}

impl RandomSource for ScriptedRandom {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), CryptoError> {
        if self.position + bytes.len() > self.data.len() {
            return Err(CryptoError::Entropy);
        }
        bytes.copy_from_slice(&self.data[self.position..self.position + bytes.len()]);
        self.position += bytes.len();
        Ok(())
    }
}

pub struct ZeroRandom;

impl RandomSource for ZeroRandom {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), CryptoError> {
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(31).wrapping_add(7);
        }
        Ok(())
    }
}
