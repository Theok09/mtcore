use crate::CryptoError;
use crate::hash::sha256;
use crate::hmac::pbkdf2_sha512;
use crate::numbers::{generator_is_quadratic_residue, is_safe_prime, modpow};
use num_bigint::BigUint;
use num_traits::Zero;
use zeroize::Zeroize;

pub const SRP_MODULUS_BYTES: usize = 256;

#[derive(Debug, Clone, Copy)]
pub struct SrpParameters<'a> {
    pub generator: u32,
    pub prime: &'a [u8],
    pub salt1: &'a [u8],
    pub salt2: &'a [u8],
    pub server_public: &'a [u8],
    pub iterations: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrpProof {
    pub public: [u8; SRP_MODULUS_BYTES],
    pub proof: [u8; 32],
    pub shared_hash: [u8; 32],
}

fn salted(data: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(salt.len() * 2 + data.len());
    input.extend_from_slice(salt);
    input.extend_from_slice(data);
    input.extend_from_slice(salt);
    sha256(&input)
}

pub fn fixed(value: &BigUint) -> [u8; SRP_MODULUS_BYTES] {
    let bytes = value.to_bytes_be();
    let mut output = [0u8; SRP_MODULUS_BYTES];
    if bytes.len() >= SRP_MODULUS_BYTES {
        output.copy_from_slice(&bytes[bytes.len() - SRP_MODULUS_BYTES..]);
    } else {
        output[SRP_MODULUS_BYTES - bytes.len()..].copy_from_slice(&bytes);
    }
    output
}

pub fn password_hash(password: &[u8], salt1: &[u8], salt2: &[u8], iterations: u32) -> [u8; 32] {
    let first = salted(password, salt1);
    let second = salted(&first, salt2);
    let stretched = pbkdf2_sha512(&second, salt1, iterations.max(1), 64);
    salted(&stretched, salt2)
}

pub fn generator_padded(generator: u32) -> [u8; SRP_MODULUS_BYTES] {
    let mut padded = [0u8; SRP_MODULUS_BYTES];
    padded[SRP_MODULUS_BYTES - 4..].copy_from_slice(&generator.to_be_bytes());
    padded
}

pub fn multiplier(prime: &[u8], generator: u32) -> BigUint {
    let mut input = Vec::with_capacity(SRP_MODULUS_BYTES * 2);
    input.extend_from_slice(prime);
    input.extend_from_slice(&generator_padded(generator));
    BigUint::from_bytes_be(&sha256(&input))
}

pub fn srp_client(
    parameters: &SrpParameters<'_>,
    password: &[u8],
    private: &[u8],
) -> Result<SrpProof, CryptoError> {
    if parameters.prime.len() != SRP_MODULUS_BYTES
        || parameters.server_public.is_empty()
        || parameters.server_public.len() > SRP_MODULUS_BYTES
        || private.is_empty()
    {
        return Err(CryptoError::InvalidParameters);
    }
    if !(2..=7).contains(&parameters.generator) {
        return Err(CryptoError::InvalidParameters);
    }
    if !is_safe_prime(parameters.prime) {
        return Err(CryptoError::NotSafePrime);
    }
    if !generator_is_quadratic_residue(parameters.generator, parameters.prime) {
        return Err(CryptoError::InvalidParameters);
    }
    let prime = BigUint::from_bytes_be(parameters.prime);
    let generator = BigUint::from(parameters.generator);
    let server_public = BigUint::from_bytes_be(parameters.server_public);
    if (&server_public % &prime).is_zero() {
        return Err(CryptoError::InvalidParameters);
    }
    let exponent = BigUint::from_bytes_be(private);
    let mut exponent_bytes = private.to_vec();
    let public_value = fixed(&BigUint::from_bytes_be(&modpow(
        &generator.to_bytes_be(),
        private,
        parameters.prime,
    )?));
    let mut hashed = password_hash(
        password,
        parameters.salt1,
        parameters.salt2,
        parameters.iterations,
    );
    let password_value = BigUint::from_bytes_be(&hashed);
    hashed.zeroize();
    let verifier = generator.modpow(&password_value, &prime);
    let shared = (multiplier(parameters.prime, parameters.generator) * &verifier) % &prime;
    let base = if server_public >= shared {
        (&server_public - &shared) % &prime
    } else {
        (&server_public + &prime - &shared) % &prime
    };
    if base.is_zero() {
        return Err(CryptoError::InvalidParameters);
    }
    let mut scramble_input = Vec::with_capacity(SRP_MODULUS_BYTES * 2);
    scramble_input.extend_from_slice(&public_value);
    scramble_input.extend_from_slice(&fixed(&server_public));
    let scramble = BigUint::from_bytes_be(&sha256(&scramble_input));
    let secret_exponent = scramble * &password_value + &exponent;
    let secret = base.modpow(&secret_exponent, &prime);
    let shared_hash = sha256(&fixed(&secret));
    let mut proof_input = Vec::with_capacity(32 * 4 + SRP_MODULUS_BYTES * 2 + 32);
    let mut prime_hash = sha256(parameters.prime);
    let generator_hash = sha256(&generator_padded(parameters.generator));
    for index in 0..32 {
        prime_hash[index] ^= generator_hash[index];
    }
    proof_input.extend_from_slice(&prime_hash);
    proof_input.extend_from_slice(&sha256(parameters.salt1));
    proof_input.extend_from_slice(&sha256(parameters.salt2));
    proof_input.extend_from_slice(&public_value);
    proof_input.extend_from_slice(&fixed(&server_public));
    proof_input.extend_from_slice(&shared_hash);
    exponent_bytes.zeroize();
    Ok(SrpProof {
        public: public_value,
        proof: sha256(&proof_input),
        shared_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_is_deterministic() {
        let first = password_hash(b"secret", b"salt-one", b"salt-two", 1000);
        let second = password_hash(b"secret", b"salt-one", b"salt-two", 1000);
        assert_eq!(first, second);
        assert_ne!(
            first,
            password_hash(b"secret", b"salt-one", b"salt-three", 1000)
        );
        assert_ne!(
            first,
            password_hash(b"secret2", b"salt-one", b"salt-two", 1000)
        );
    }

    const PRIME: &str = "c71caeb9c6b1c9048e6c522f70f13f73980d40238e3e21c14934d037563d930f48198a0aa7c14058229493d22530f4dbfa336f6e0ac925139543aed44cce7c3720fd51f69458705ac68cd4fe6b6b13abdc9746512969328454f18faf8c595f642477fe96bb2a941d5bcd1d4ac8cc49880708fa9b378e3c4f3a9060bee67cf9a4a4a695811051907e162753b56b0f6b410dba74d8a84b2a14b3144e0ef1284754fd17ed950d5965b4b9dd46582db1178d169c6bc465b0d6ff9ca3928fef5b9ae4e418fc15e83ebea0f87fa9ff5eed70050ded2849f47bf959d956850ce929851f0d8115f635b105ee2e4e15d04b2454bf6f4fadf034b10403119cd8e3b92fcc5b";

    fn big(hex: &str) -> BigUint {
        BigUint::from_bytes_be(
            &hex.as_bytes()
                .chunks(2)
                .map(|pair| {
                    let text = std::str::from_utf8(pair).unwrap();
                    u8::from_str_radix(text, 16).unwrap()
                })
                .collect::<Vec<u8>>(),
        )
    }

    #[test]
    fn client_proof_matches_server_computation() {
        let prime = big(PRIME);
        let prime_bytes = fixed(&prime);
        let generator = 3u32;
        let salt1 = [0x11u8; 16];
        let salt2 = [0x22u8; 16];
        let password = b"correct horse";
        let iterations = 1000;
        let server_private = big("0123456789abcdef0123456789abcdef0123456789abcdef");
        let password_value =
            BigUint::from_bytes_be(&password_hash(password, &salt1, &salt2, iterations));
        let verifier = BigUint::from(generator).modpow(&password_value, &prime);
        let multiplier = multiplier(&prime_bytes, generator);
        let server_public = (multiplier.clone() * &verifier % &prime
            + BigUint::from(generator).modpow(&server_private, &prime))
            % &prime;
        let public_bytes = fixed(&server_public);
        let client_private = big("00fedcba9876543210fedcba9876543210");
        let proof = srp_client(
            &SrpParameters {
                generator,
                prime: &prime_bytes,
                salt1: &salt1,
                salt2: &salt2,
                server_public: &public_bytes,
                iterations,
            },
            password,
            &client_private.to_bytes_be(),
        )
        .expect("client proof");
        let client_public = BigUint::from_bytes_be(&proof.public);
        let mut scramble_input = Vec::new();
        scramble_input.extend_from_slice(&proof.public);
        scramble_input.extend_from_slice(&public_bytes);
        let scramble = BigUint::from_bytes_be(&sha256(&scramble_input));
        let base = (client_public * verifier.modpow(&scramble, &prime)) % &prime;
        let server_secret = base.modpow(&server_private, &prime);
        let server_shared_hash = sha256(&fixed(&server_secret));
        assert_eq!(server_shared_hash, proof.shared_hash);
        let mut prime_hash = sha256(&prime_bytes);
        let generator_hash = sha256(&generator_padded(generator));
        for index in 0..32 {
            prime_hash[index] ^= generator_hash[index];
        }
        let mut verification = Vec::new();
        verification.extend_from_slice(&prime_hash);
        verification.extend_from_slice(&sha256(&salt1));
        verification.extend_from_slice(&sha256(&salt2));
        verification.extend_from_slice(&proof.public);
        verification.extend_from_slice(&public_bytes);
        verification.extend_from_slice(&server_shared_hash);
        assert_eq!(sha256(&verification), proof.proof);
    }

    #[test]
    fn rejects_invalid_parameters() {
        assert!(matches!(
            srp_client(
                &SrpParameters {
                    generator: 1,
                    prime: &[0xff; 256],
                    salt1: b"a",
                    salt2: b"b",
                    server_public: &[1, 2, 3],
                    iterations: 1,
                },
                b"password",
                &[1; 32]
            ),
            Err(CryptoError::InvalidParameters)
        ));
        assert!(matches!(
            srp_client(
                &SrpParameters {
                    generator: 3,
                    prime: &[0; 256],
                    salt1: b"a",
                    salt2: b"b",
                    server_public: &[1, 2, 3],
                    iterations: 1,
                },
                b"password",
                &[1; 32]
            ),
            Err(CryptoError::NotSafePrime)
        ));
    }
}
