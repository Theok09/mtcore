use crate::rpc::InitConnection;
use mtcore_crypto::CryptoError;
use mtcore_crypto::RandomSource;
use mtcore_protocol::{
    AuthKey, HandshakeError, bind_auth_key_inner, encrypt_bind_message,
    generated::ids::AUTH_BIND_TEMP_AUTH_KEY,
};
use mtcore_tl::{EncodeError, TlWriter};

#[derive(Debug)]
pub enum BindError {
    Encoding(EncodeError),
    Handshake(HandshakeError),
    Crypto(CryptoError),
}

impl std::fmt::Display for BindError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Encoding(error) => write!(formatter, "TL encoding failure: {error:?}"),
            Self::Crypto(error) => write!(formatter, "cryptographic failure: {error}"),
            Self::Handshake(error) => write!(formatter, "binding failure: {error:?}"),
        }
    }
}

impl std::error::Error for BindError {}

impl From<CryptoError> for BindError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl From<EncodeError> for BindError {
    fn from(error: EncodeError) -> Self {
        Self::Encoding(error)
    }
}

impl From<HandshakeError> for BindError {
    fn from(error: HandshakeError) -> Self {
        Self::Handshake(error)
    }
}

#[derive(Debug, Clone)]
pub struct BindRequest {
    pub body: Vec<u8>,
    pub nonce: i64,
    pub expires_at: i32,
}

pub fn build_bind_request(
    temporary_key: &AuthKey,
    permanent_key: &AuthKey,
    temporary_session_id: i64,
    expires_at: i32,
    plain_msg_id: i64,
    random: &mut dyn RandomSource,
) -> Result<BindRequest, BindError> {
    let mut nonce_bytes = [0u8; 8];
    random.fill(&mut nonce_bytes)?;
    let nonce = i64::from_le_bytes(nonce_bytes);
    let inner = bind_auth_key_inner(
        nonce,
        temporary_key.id(),
        permanent_key.id(),
        temporary_session_id,
        expires_at,
    );
    let encrypted = encrypt_bind_message(permanent_key, &inner, plain_msg_id, random)?;
    let mut writer = TlWriter::new(32 + encrypted.len());
    writer
        .write_u32(AUTH_BIND_TEMP_AUTH_KEY)
        .and_then(|()| writer.write_i32(0))
        .and_then(|()| writer.write_i64(permanent_key.id()))
        .and_then(|()| writer.write_i64(nonce))
        .and_then(|()| writer.write_i32(expires_at))
        .and_then(|()| writer.write_bytes(&encrypted))?;
    Ok(BindRequest {
        body: writer.into_vec(),
        nonce,
        expires_at,
    })
}

pub fn wrap_bind_query(
    init: &InitConnection<'_>,
    request: &BindRequest,
) -> Result<Vec<u8>, BindError> {
    let body = crate::rpc::wrap_query(init, &request.body).map_err(|error| match error {
        mtcore_protocol::SessionError::Encoding(error) => BindError::Encoding(error),
        _ => BindError::Encoding(mtcore_tl::EncodeError::LimitExceeded),
    })?;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mtcore_crypto::SeededRandom;
    use mtcore_protocol::decrypt_bind_message;

    #[test]
    fn builds_a_bind_query_that_decrypts_back() {
        let temporary = AuthKey::new([0x11; 256]);
        let permanent = AuthKey::new([0x22; 256]);
        let mut random = SeededRandom::from_seed([3u8; 32]);
        let request = build_bind_request(
            &temporary,
            &permanent,
            77,
            1_783_003_600,
            1_783_000_000_000_000_001,
            &mut random,
        )
        .expect("bind request");
        assert_eq!(
            u32::from_le_bytes(request.body[..4].try_into().unwrap()),
            AUTH_BIND_TEMP_AUTH_KEY
        );
        assert_eq!(request.body[4..8], [0, 0, 0, 0]);
        assert_eq!(
            i64::from_le_bytes(request.body[8..16].try_into().unwrap()),
            permanent.id()
        );
        assert_eq!(
            i64::from_le_bytes(request.body[16..24].try_into().unwrap()),
            request.nonce
        );
        assert_eq!(
            i32::from_le_bytes(request.body[24..28].try_into().unwrap()),
            request.expires_at
        );
        let length = usize::from(request.body[28]);
        let encrypted = &request.body[29..29 + length];
        let (msg_id, inner) = decrypt_bind_message(&permanent, encrypted).expect("decrypt");
        assert_eq!(msg_id, 1_783_000_000_000_000_001);
        assert_eq!(inner.len() % 4, 0);
        let inner_nonce = i64::from_le_bytes(inner[4..12].try_into().unwrap());
        assert_eq!(inner_nonce, request.nonce);
        let temporary_id = i64::from_le_bytes(inner[12..20].try_into().unwrap());
        assert_eq!(temporary_id, temporary.id());
        let permanent_id = i64::from_le_bytes(inner[20..28].try_into().unwrap());
        assert_eq!(permanent_id, permanent.id());
        let session_id = i64::from_le_bytes(inner[28..36].try_into().unwrap());
        assert_eq!(session_id, 77);
        let expires = i32::from_le_bytes(inner[36..40].try_into().unwrap());
        assert_eq!(expires, 1_783_003_600);
    }
}
