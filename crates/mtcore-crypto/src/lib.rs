#![forbid(unsafe_code)]

mod base64;
mod ctr;
mod hash;
mod hmac;
mod ige;
mod key;
mod numbers;
mod random;
mod srp;
mod stream;

pub use ctr::AesCtr;
pub use hash::{sha1, sha256, sha256_pair, sha512};
pub use hmac::{hmac_sha256, hmac_sha512, pbkdf2_sha512};
pub use ige::{IgeCipher, IgeDecipher, ige_decrypt, ige_encrypt};
pub use key::RsaPublicKey;
pub use numbers::{factorize, generator_is_quadratic_residue, is_prime, is_safe_prime, modpow};
pub use random::{RandomSource, SystemRandom};
pub use srp::{
    SRP_MODULUS_BYTES, SrpParameters, SrpProof, fixed, generator_padded, multiplier, password_hash,
    srp_client,
};
pub use stream::SeededRandom;

pub const AES_BLOCK_BYTES: usize = 16;
pub const AES_IGE_KEY_BYTES: usize = 32;
pub const AES_IGE_IV_BYTES: usize = 32;
pub const RSA_MODULUS_BYTES: usize = 256;
pub const RSA_PADDED_BYTES: usize = 192;
pub const RSA_MAX_DATA_BYTES: usize = 144;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    InvalidLength,
    InvalidKey,
    InvalidPem,
    InvalidDer,
    Entropy,
    TargetTooLarge,
    NotPrime,
    NotSafePrime,
    NoFactorization,
    InvalidParameters,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidLength => formatter.write_str("invalid input length"),
            Self::InvalidKey => formatter.write_str("invalid key"),
            Self::InvalidPem => formatter.write_str("invalid PEM encoding"),
            Self::InvalidDer => formatter.write_str("invalid DER encoding"),
            Self::Entropy => formatter.write_str("random source unavailable"),
            Self::TargetTooLarge => formatter.write_str("padded target is not below the modulus"),
            Self::NotPrime => formatter.write_str("value is not prime"),
            Self::NotSafePrime => formatter.write_str("value is not a safe prime"),
            Self::NoFactorization => formatter.write_str("no prime factorization found"),
            Self::InvalidParameters => formatter.write_str("invalid protocol parameters"),
        }
    }
}

impl std::error::Error for CryptoError {}
