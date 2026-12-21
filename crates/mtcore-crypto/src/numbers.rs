use crate::CryptoError;
use num_bigint::BigUint;
use num_traits::{One, Zero};

const MILLER_RABIN_BASES: [u32; 16] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53];
const U64_MILLER_RABIN_BASES: [u64; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
const SMALL_PRIMES: [u32; 16] = MILLER_RABIN_BASES;

fn to_big(bytes: &[u8]) -> BigUint {
    BigUint::from_bytes_be(bytes)
}

pub fn modpow(base: &[u8], exponent: &[u8], modulus: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let modulus_big = to_big(modulus);
    if modulus_big.is_zero() || modulus_big.is_one() {
        return Err(CryptoError::InvalidKey);
    }
    Ok(to_big(base)
        .modpow(&to_big(exponent), &modulus_big)
        .to_bytes_be())
}

pub fn is_prime(value: &[u8]) -> bool {
    let candidate = to_big(value);
    if candidate < BigUint::from(2u32) {
        return false;
    }
    for prime in SMALL_PRIMES {
        let prime = BigUint::from(prime);
        if candidate == prime {
            return true;
        }
        if (&candidate % &prime).is_zero() {
            return false;
        }
    }
    let one = BigUint::one();
    let candidate_minus_one = &candidate - &one;
    let mut odd_part = candidate_minus_one.clone();
    let mut power_of_two = 0u32;
    while !odd_part.bit(0) {
        odd_part >>= 1u32;
        power_of_two += 1;
    }
    let two = BigUint::from(2u32);
    for base in MILLER_RABIN_BASES {
        let base = BigUint::from(base);
        let mut power = base.modpow(&odd_part, &candidate);
        if power.is_one() || power == candidate_minus_one {
            continue;
        }
        let mut witnessed_composite = true;
        for _ in 1..power_of_two {
            power = power.modpow(&two, &candidate);
            if power == candidate_minus_one {
                witnessed_composite = false;
                break;
            }
        }
        if witnessed_composite {
            return false;
        }
    }
    true
}

pub fn is_safe_prime(value: &[u8]) -> bool {
    let candidate = to_big(value);
    if candidate.bits() != 2048 || !candidate.bit(0) {
        return false;
    }
    if !is_prime(value) {
        return false;
    }
    let half = (&candidate - BigUint::one()) >> 1u32;
    is_prime(&half.to_bytes_be())
}

pub fn generator_is_quadratic_residue(generator: u32, modulus: &[u8]) -> bool {
    if generator < 2 {
        return false;
    }
    let modulus_big = to_big(modulus);
    let half = (&modulus_big - BigUint::one()) >> 1u32;
    let residue = BigUint::from(generator).modpow(&half, &modulus_big);
    residue.is_one()
}

fn gcd(mut left: u64, mut right: u64) -> u64 {
    while right != 0 {
        let remainder = left % right;
        left = right;
        right = remainder;
    }
    left
}

fn mul_mod(left: u64, right: u64, modulus: u64) -> u64 {
    ((left as u128 * right as u128) % modulus as u128) as u64
}

fn pow_mod(mut base: u64, mut exponent: u64, modulus: u64) -> u64 {
    let mut result = 1u64;
    base %= modulus;
    while exponent > 0 {
        if exponent & 1 == 1 {
            result = mul_mod(result, base, modulus);
        }
        base = mul_mod(base, base, modulus);
        exponent >>= 1;
    }
    result
}

fn is_prime_u64(value: u64) -> bool {
    if value < 2 {
        return false;
    }
    for prime in SMALL_PRIMES {
        let prime = u64::from(prime);
        if value == prime {
            return true;
        }
        if value % prime == 0 {
            return false;
        }
    }
    let value_minus_one = value - 1;
    let mut odd_part = value_minus_one;
    let mut power_of_two = 0u32;
    while odd_part & 1 == 0 {
        odd_part >>= 1;
        power_of_two += 1;
    }
    for base in U64_MILLER_RABIN_BASES {
        if base >= value {
            continue;
        }
        let mut power = pow_mod(base, odd_part, value);
        if power == 1 || power == value_minus_one {
            continue;
        }
        let mut witnessed_composite = true;
        for _ in 1..power_of_two {
            power = mul_mod(power, power, value);
            if power == value_minus_one {
                witnessed_composite = false;
                break;
            }
        }
        if witnessed_composite {
            return false;
        }
    }
    true
}

fn pollard_rho(value: u64) -> Option<u64> {
    if value % 2 == 0 {
        return Some(2);
    }
    let mut constant = 1u64;
    while constant <= 64 {
        let step = |input: u64| (mul_mod(input, input, value) + constant) % value;
        let mut tortoise = 2u64;
        let mut hare = 2u64;
        let mut divisor = 1u64;
        while divisor == 1 {
            tortoise = step(tortoise);
            hare = step(step(hare));
            divisor = gcd(tortoise.abs_diff(hare), value);
        }
        if divisor != value {
            return Some(divisor);
        }
        constant += 1;
    }
    None
}

pub fn factorize(value: u64) -> Option<(u64, u64)> {
    if value < 9 || value % 2 == 0 {
        return None;
    }
    let mut divisor = 3u64;
    while divisor <= 65_536 && divisor * divisor <= value {
        if value % divisor == 0 {
            let cofactor = value / divisor;
            return finish_factorization(divisor, cofactor);
        }
        divisor += 2;
    }
    let factor = pollard_rho(value)?;
    finish_factorization(factor, value / factor)
}

fn finish_factorization(left: u64, right: u64) -> Option<(u64, u64)> {
    if left == right || !is_prime_u64(left) || !is_prime_u64(right) {
        return None;
    }
    Some(if left < right {
        (left, right)
    } else {
        (right, left)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modular_exponentiation_matches_known_values() {
        assert_eq!(modpow(&[3], &[5], &[23]).unwrap(), vec![13]);
        assert_eq!(modpow(&[0x02], &[0x0a], &[0x13]).unwrap(), vec![0x11]);
        assert_eq!(modpow(&[0], &[7], &[11]).unwrap(), vec![0]);
        assert_eq!(modpow(&[7], &[0], &[11]).unwrap(), vec![1]);
        assert_eq!(modpow(&[2], &[3], &[0]), Err(CryptoError::InvalidKey));
    }

    #[test]
    fn primality_detects_composites() {
        assert!(is_prime(&[2]));
        assert!(is_prime(&[0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]));
        assert!(!is_prime(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]));
        assert!(!is_prime(&[0]));
        assert!(!is_prime(&[1]));
        assert!(!is_prime(&[0x00, 0x00, 0x00, 0x00, 0x07, 0xff, 0xff, 0xff]));
        let carmichael = 561u32;
        assert!(!is_prime(&carmichael.to_be_bytes()[2..]));
        assert!(!is_prime(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x15]));
    }

    #[test]
    fn factorizes_documented_product() {
        assert_eq!(
            factorize(3_358_800_871_349_344_843),
            Some((1_786_331_737, 1_880_278_339))
        );
        assert_eq!(factorize(15), Some((3, 5)));
        assert_eq!(factorize(9), None);
        assert_eq!(factorize(10), None);
        assert_eq!(factorize(2u64.pow(62)), None);
    }

    #[test]
    fn factorizes_hard_semiprime() {
        let left = 2_147_483_629u64;
        let right = 2_147_483_647u64;
        assert_eq!(factorize(left * right), Some((left, right)));
    }

    #[test]
    fn quadratic_residue_follows_generator_table() {
        assert!(generator_is_quadratic_residue(2, &[7]));
        assert!(generator_is_quadratic_residue(3, &[23]));
        assert!(generator_is_quadratic_residue(3, &[11]));
        assert!(!generator_is_quadratic_residue(3, &[17]));
        assert!(!generator_is_quadratic_residue(1, &[23]));
    }
}
