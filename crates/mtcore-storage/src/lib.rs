use mtcore_crypto::{CryptoError, RandomSource, hmac_sha256, ige_decrypt, ige_encrypt, sha256};
use mtcore_protocol::{AuthKey, SessionState};

const VERSION: u8 = 1;
const AUTH_KEY_BYTES: usize = 256;
const STATE_BYTES: usize = 28;
const PLAINTEXT_BYTES: usize = 8 + AUTH_KEY_BYTES + STATE_BYTES;
const PADDED_BYTES: usize = PLAINTEXT_BYTES.div_ceil(16) * 16;
const MAC_BYTES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSession {
    pub auth_key: AuthKey,
    pub session: SessionState,
    pub dc: i32,
    pub server_time: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    UnsupportedVersion,
    Truncated,
    WrongKey,
    Corrupt,
    Crypto(CryptoError),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion => formatter.write_str("unsupported stored session version"),
            Self::Truncated => formatter.write_str("truncated stored session"),
            Self::WrongKey => {
                formatter.write_str("stored session does not authenticate with this key")
            }
            Self::Corrupt => formatter.write_str("corrupt stored session"),
            Self::Crypto(error) => write!(formatter, "cryptographic failure: {error}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<CryptoError> for StoreError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

fn keys(secret: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut encryption = Vec::with_capacity(secret.len() + 16);
    encryption.extend_from_slice(b"mtcore-session-v1");
    encryption.extend_from_slice(secret);
    let mut integrity = Vec::with_capacity(secret.len() + 16);
    integrity.extend_from_slice(b"mtcore-session-mac");
    integrity.extend_from_slice(secret);
    (sha256(&encryption), sha256(&integrity))
}

pub fn seal(
    secret: &[u8],
    stored: &StoredSession,
    random: &mut dyn RandomSource,
) -> Result<Vec<u8>, StoreError> {
    if secret.is_empty() {
        return Err(StoreError::WrongKey);
    }
    let (encryption_key, integrity_key) = keys(secret);
    let mut iv = [0u8; 32];
    random.fill(&mut iv)?;
    let mut plaintext = Vec::with_capacity(PLAINTEXT_BYTES);
    plaintext.extend_from_slice(&stored.dc.to_le_bytes());
    plaintext.extend_from_slice(&stored.server_time.to_le_bytes());
    plaintext.extend_from_slice(stored.auth_key.as_bytes());
    plaintext.extend_from_slice(&stored.session.to_bytes());
    plaintext.resize(PADDED_BYTES, 0);
    ige_encrypt(&encryption_key, &iv, &mut plaintext)?;
    let mut output = Vec::with_capacity(1 + 32 + plaintext.len() + MAC_BYTES);
    output.push(VERSION);
    output.extend_from_slice(&iv);
    output.extend_from_slice(&plaintext);
    let mut authenticated = Vec::with_capacity(output.len());
    authenticated.extend_from_slice(&output);
    output.extend_from_slice(&hmac_sha256(&integrity_key, &authenticated));
    Ok(output)
}

pub fn open(secret: &[u8], bytes: &[u8]) -> Result<StoredSession, StoreError> {
    if secret.is_empty() {
        return Err(StoreError::WrongKey);
    }
    if bytes.len() < 1 + 32 + MAC_BYTES {
        return Err(StoreError::Truncated);
    }
    if bytes[0] != VERSION {
        return Err(StoreError::UnsupportedVersion);
    }
    let (encryption_key, integrity_key) = keys(secret);
    let (ciphertext, mac) = bytes.split_at(bytes.len() - MAC_BYTES);
    if hmac_sha256(&integrity_key, ciphertext).as_slice() != mac {
        return Err(StoreError::WrongKey);
    }
    if ciphertext.len() != 1 + 32 + PADDED_BYTES {
        return Err(StoreError::Corrupt);
    }
    let mut iv = [0u8; 32];
    iv.copy_from_slice(&ciphertext[1..33]);
    let mut plaintext = ciphertext[33..].to_vec();
    ige_decrypt(&encryption_key, &iv, &mut plaintext)?;
    let dc = i32::from_le_bytes(plaintext[..4].try_into().unwrap_or_default());
    let server_time = i32::from_le_bytes(plaintext[4..8].try_into().unwrap_or_default());
    let auth_key =
        AuthKey::from_slice(&plaintext[8..8 + AUTH_KEY_BYTES]).map_err(|_| StoreError::Corrupt)?;
    let session = SessionState::from_bytes(&plaintext[8 + AUTH_KEY_BYTES..PLAINTEXT_BYTES])
        .map_err(|_| StoreError::Corrupt)?;
    Ok(StoredSession {
        auth_key,
        session,
        dc,
        server_time,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mtcore_crypto::SystemRandom;

    fn stored() -> StoredSession {
        StoredSession {
            auth_key: AuthKey::new([0x37; 256]),
            session: SessionState {
                session_id: 1234,
                salt: -99,
                seq_no: 7,
                last_msg_id: 1_783_001_185_000_000_004,
            },
            dc: 2,
            server_time: 1_783_001_185,
        }
    }

    #[test]
    fn roundtrips_with_a_secret() {
        let mut random = SystemRandom::new();
        let sealed = seal(b"correct horse battery", &stored(), &mut random).expect("seal");
        assert_eq!(open(b"correct horse battery", &sealed).unwrap(), stored());
    }

    #[test]
    fn rejects_wrong_secret_and_tampering() {
        let mut random = SystemRandom::new();
        let sealed = seal(b"one", &stored(), &mut random).expect("seal");
        assert_eq!(open(b"two", &sealed), Err(StoreError::WrongKey));
        let mut tampered = sealed.clone();
        let position = tampered.len() - 1;
        tampered[position] ^= 0x01;
        assert_eq!(open(b"one", &tampered), Err(StoreError::WrongKey));
        let mut version = sealed.clone();
        version[0] = 9;
        assert_eq!(open(b"one", &version), Err(StoreError::UnsupportedVersion));
        assert_eq!(open(b"one", &sealed[..8]), Err(StoreError::Truncated));
        let mut body = sealed.clone();
        body.truncate(body.len() - 5);
        assert_eq!(open(b"one", &body), Err(StoreError::WrongKey));
    }

    #[test]
    fn rejects_empty_secrets() {
        let mut random = SystemRandom::new();
        assert!(matches!(
            seal(b"", &stored(), &mut random),
            Err(StoreError::WrongKey)
        ));
        assert!(matches!(open(b"", &[0u8; 64]), Err(StoreError::WrongKey)));
    }
}
