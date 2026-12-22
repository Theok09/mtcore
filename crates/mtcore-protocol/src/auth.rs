use crate::AUTH_KEY_BYTES;
use crate::AUTH_KEY_ID_BYTES;
use crate::service_messages::{
    BIND_AUTH_KEY_INNER, CLIENT_DH_INNER_DATA, DH_GEN_FAIL, DH_GEN_OK, DH_GEN_RETRY,
    P_Q_INNER_DATA_DC, P_Q_INNER_DATA_TEMP_DC, REQ_DH_PARAMS, REQ_PQ_MULTI, RES_PQ,
    SERVER_DH_INNER_DATA, SERVER_DH_PARAMS_FAIL, SERVER_DH_PARAMS_OK, SET_CLIENT_DH_PARAMS, VECTOR,
};
use mtcore_crypto::{
    CryptoError, RandomSource, RsaPublicKey, factorize, generator_is_quadratic_residue,
    ige_decrypt, ige_encrypt, is_safe_prime, modpow, sha1,
};
use mtcore_tl::{DecodeError, EncodeError, TlReader, TlWriter};
use zeroize::Zeroize;

pub const KNOWN_DH_PRIME_HEX: &str = "\
c71caeb9c6b1c9048e6c522f70f13f73980d40238e3e21c14934d037563d930f\
48198a0aa7c14058229493d22530f4dbfa336f6e0ac925139543aed44cce7c37\
20fd51f69458705ac68cd4fe6b6b13abdc9746512969328454f18faf8c595f64\
2477fe96bb2a941d5bcd1d4ac8cc49880708fa9b378e3c4f3a9060bee67cf9a4\
a4a695811051907e162753b56b0f6b410dba74d8a84b2a14b3144e0ef1284754\
fd17ed950d5965b4b9dd46582db1178d169c6bc465b0d6ff9ca3928fef5b9ae4\
e418fc15e83ebea0f87fa9ff5eed70050ded2849f47bf959d956850ce929851f\
0d8115f635b105ee2e4e15d04b2454bf6f4fadf034b10403119cd8e3b92fcc5b";

const TEMPORARY_KEY_DC_OFFSET: i32 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeError {
    InvalidConfiguration,
    UnexpectedMessage,
    NonceMismatch,
    UnknownServerKey,
    ServerRejected,
    InvalidResponse,
    UnsafeParameters,
    TruncatedDeferred,
    Cryptography(CryptoError),
    Decoding(DecodeError),
    Encoding(EncodeError),
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfiguration => formatter.write_str("invalid handshake configuration"),
            Self::UnexpectedMessage => formatter.write_str("unexpected handshake message"),
            Self::NonceMismatch => formatter.write_str("handshake nonce mismatch"),
            Self::UnknownServerKey => {
                formatter.write_str("no configured server key matches the responder")
            }
            Self::ServerRejected => formatter.write_str("server rejected the authorization key"),
            Self::InvalidResponse => formatter.write_str("malformed handshake response"),
            Self::UnsafeParameters => {
                formatter.write_str("server Diffie-Hellman parameters were rejected")
            }
            Self::TruncatedDeferred => {
                formatter.write_str("deferred handshake material is missing")
            }
            Self::Cryptography(error) => write!(formatter, "cryptographic failure: {error}"),
            Self::Decoding(error) => write!(formatter, "TL decoding failure: {error:?}"),
            Self::Encoding(error) => write!(formatter, "TL encoding failure: {error:?}"),
        }
    }
}

impl std::error::Error for HandshakeError {}

impl From<CryptoError> for HandshakeError {
    fn from(error: CryptoError) -> Self {
        Self::Cryptography(error)
    }
}

impl From<DecodeError> for HandshakeError {
    fn from(error: DecodeError) -> Self {
        Self::Decoding(error)
    }
}

impl From<EncodeError> for HandshakeError {
    fn from(error: EncodeError) -> Self {
        Self::Encoding(error)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct AuthKey {
    bytes: [u8; AUTH_KEY_BYTES],
    id: i64,
    aux_hash: i64,
}

impl Drop for AuthKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl std::fmt::Debug for AuthKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthKey")
            .field("id", &self.id)
            .field("aux_hash", &self.aux_hash)
            .finish_non_exhaustive()
    }
}

impl AuthKey {
    pub fn new(bytes: [u8; AUTH_KEY_BYTES]) -> Self {
        let digest = sha1(&bytes);
        Self {
            bytes,
            id: i64::from_le_bytes(digest[12..20].try_into().unwrap_or_default()),
            aux_hash: i64::from_le_bytes(digest[0..8].try_into().unwrap_or_default()),
        }
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, HandshakeError> {
        if bytes.len() != AUTH_KEY_BYTES {
            return Err(HandshakeError::InvalidResponse);
        }
        let mut fixed = [0u8; AUTH_KEY_BYTES];
        fixed.copy_from_slice(bytes);
        Ok(Self::new(fixed))
    }

    pub fn as_bytes(&self) -> &[u8; AUTH_KEY_BYTES] {
        &self.bytes
    }

    pub fn id(&self) -> i64 {
        self.id
    }

    pub fn aux_hash(&self) -> i64 {
        self.aux_hash
    }

    pub fn nonce_hash(&self, new_nonce: &[u8; 32], tag: u8) -> [u8; 16] {
        let mut input = Vec::with_capacity(41);
        input.extend_from_slice(new_nonce);
        input.push(tag);
        input.extend_from_slice(&self.aux_hash().to_le_bytes());
        let digest = sha1(&input);
        digest[4..20].try_into().unwrap_or_default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeMode {
    Permanent,
    Temporary { expires_in: i32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeState {
    AwaitingResPq,
    AwaitingServerDhParams,
    AwaitingDhGenOk,
    Complete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Reply(Vec<u8>),
    Complete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResPq {
    server_nonce: [u8; 16],
    pq: [u8; 8],
    fingerprints: Vec<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DhParameters {
    g: i32,
    prime: [u8; AUTH_KEY_BYTES],
    server_public: [u8; AUTH_KEY_BYTES],
}

#[derive(Debug)]
pub struct Handshake {
    keys: Vec<RsaPublicKey>,
    dc: i32,
    mode: HandshakeMode,
    state: HandshakeState,
    nonce: [u8; 16],
    server_nonce: [u8; 16],
    new_nonce: [u8; 32],
    parameters: Option<DhParameters>,
    auth_key: Option<AuthKey>,
    server_time: Option<i32>,
    message_counter: i64,
    retry_id: i64,
}

fn decode_hex(input: &str) -> Option<Vec<u8>> {
    if input.len() % 2 != 0 {
        return None;
    }
    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(input.len() / 2);
    for pair in bytes.chunks(2) {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        output.push((high << 4 | low) as u8);
    }
    Some(output)
}

fn known_dh_prime() -> Option<[u8; AUTH_KEY_BYTES]> {
    let bytes = decode_hex(KNOWN_DH_PRIME_HEX)?;
    let mut fixed = [0u8; AUTH_KEY_BYTES];
    if bytes.len() != AUTH_KEY_BYTES {
        return None;
    }
    fixed.copy_from_slice(&bytes);
    Some(fixed)
}

fn write_int128(writer: &mut TlWriter, value: &[u8; 16]) -> Result<(), EncodeError> {
    writer.write_raw(value)
}

fn read_int128(reader: &mut TlReader<'_>) -> Result<[u8; 16], DecodeError> {
    let mut value = [0u8; 16];
    value.copy_from_slice(reader.read_raw(16)?);
    Ok(value)
}

fn big_endian(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(7);
    bytes[start..].to_vec()
}

fn compare(left: &[u8], right: &[u8]) -> std::cmp::Ordering {
    match left.len().cmp(&right.len()) {
        std::cmp::Ordering::Equal => left.cmp(right),
        ordering => ordering,
    }
}

fn subtract(
    left: &[u8; AUTH_KEY_BYTES],
    right: &[u8; AUTH_KEY_BYTES],
) -> Option<[u8; AUTH_KEY_BYTES]> {
    if compare(left, right) == std::cmp::Ordering::Less {
        return None;
    }
    let mut output = [0u8; AUTH_KEY_BYTES];
    let mut borrow = 0i16;
    for index in (0..AUTH_KEY_BYTES).rev() {
        let difference = i16::from(left[index]) - i16::from(right[index]) - borrow;
        if difference < 0 {
            output[index] = (difference + 256) as u8;
            borrow = 1;
        } else {
            output[index] = difference as u8;
            borrow = 0;
        }
    }
    Some(output)
}

fn exceeds_power_of_two(value: &[u8; AUTH_KEY_BYTES], bits: usize) -> bool {
    let leading = (AUTH_KEY_BYTES * 8).saturating_sub(bits);
    value[..leading].iter().any(|byte| *byte != 0)
}

fn pad_to_block(input: &mut Vec<u8>, random: &mut dyn RandomSource) -> Result<(), HandshakeError> {
    let remainder = input.len() % 16;
    if remainder == 0 {
        return Ok(());
    }
    let padding = 16 - remainder;
    let start = input.len();
    input.resize(start + padding, 0);
    random.fill(&mut input[start..])?;
    Ok(())
}

impl Handshake {
    pub fn start(
        keys: Vec<RsaPublicKey>,
        dc: i32,
        test: bool,
        random: &mut dyn RandomSource,
    ) -> Result<(Self, Vec<u8>), HandshakeError> {
        Self::start_with_mode(keys, dc, test, HandshakeMode::Permanent, random)
    }

    pub fn start_temporary(
        keys: Vec<RsaPublicKey>,
        dc: i32,
        test: bool,
        expires_in: i32,
        random: &mut dyn RandomSource,
    ) -> Result<(Self, Vec<u8>), HandshakeError> {
        if !(300..=86_400).contains(&expires_in) {
            return Err(HandshakeError::InvalidConfiguration);
        }
        Self::start_with_mode(
            keys,
            dc,
            test,
            HandshakeMode::Temporary { expires_in },
            random,
        )
    }

    pub fn start_with_mode(
        keys: Vec<RsaPublicKey>,
        dc: i32,
        test: bool,
        mode: HandshakeMode,
        random: &mut dyn RandomSource,
    ) -> Result<(Self, Vec<u8>), HandshakeError> {
        if keys.is_empty() || dc == 0 || !(-1000..=1000).contains(&dc) {
            return Err(HandshakeError::InvalidConfiguration);
        }
        let dc = if test {
            dc + TEMPORARY_KEY_DC_OFFSET
        } else {
            dc
        };
        let mut nonce = [0u8; 16];
        random.fill(&mut nonce)?;
        let mut writer = TlWriter::new(64);
        writer.write_u32(REQ_PQ_MULTI)?;
        write_int128(&mut writer, &nonce)?;
        Ok((
            Self {
                keys,
                dc,
                mode,
                state: HandshakeState::AwaitingResPq,
                nonce,
                server_nonce: [0; 16],
                new_nonce: [0; 32],
                parameters: None,
                auth_key: None,
                server_time: None,
                message_counter: 0,
                retry_id: 0,
            },
            writer.into_vec(),
        ))
    }

    pub fn state(&self) -> HandshakeState {
        self.state
    }

    pub fn mode(&self) -> HandshakeMode {
        self.mode
    }

    pub fn dc(&self) -> i32 {
        self.dc
    }

    pub fn nonce(&self) -> &[u8; 16] {
        &self.nonce
    }

    pub fn server_time(&self) -> Option<i32> {
        self.server_time
    }

    pub fn auth_key(&self) -> Option<&AuthKey> {
        self.auth_key.as_ref()
    }

    pub fn server_salt(&self) -> Option<i64> {
        let mut salt = [0u8; 8];
        for index in 0..8 {
            salt[index] = self.new_nonce[index] ^ self.server_nonce[index];
        }
        Some(i64::from_le_bytes(salt))
    }

    pub fn next_message_id(&mut self, unix_time: i64) -> i64 {
        self.message_counter = self.message_counter.wrapping_add(1);
        (unix_time << 32).wrapping_add(self.message_counter.wrapping_mul(4))
    }

    pub fn accept(
        &mut self,
        body: &[u8],
        random: &mut dyn RandomSource,
    ) -> Result<Outcome, HandshakeError> {
        match self.state {
            HandshakeState::AwaitingResPq => self.accept_res_pq(body, random),
            HandshakeState::AwaitingServerDhParams => self.accept_server_dh_params(body, random),
            HandshakeState::AwaitingDhGenOk => self.accept_dh_gen(body, random),
            HandshakeState::Complete => Err(HandshakeError::UnexpectedMessage),
        }
    }

    fn accept_res_pq(
        &mut self,
        body: &[u8],
        random: &mut dyn RandomSource,
    ) -> Result<Outcome, HandshakeError> {
        let reply = self.respond_to_res_pq(body, random)?;
        self.state = HandshakeState::AwaitingServerDhParams;
        Ok(Outcome::Reply(reply))
    }

    fn respond_to_res_pq(
        &mut self,
        body: &[u8],
        random: &mut dyn RandomSource,
    ) -> Result<Vec<u8>, HandshakeError> {
        let response = self.parse_res_pq(body)?;
        let key = self
            .keys
            .iter()
            .find(|key| response.fingerprints.contains(&key.fingerprint()))
            .ok_or(HandshakeError::UnknownServerKey)?;
        let (p, q) =
            factorize(u64::from_be_bytes(response.pq)).ok_or(HandshakeError::InvalidResponse)?;
        random.fill(&mut self.new_nonce)?;
        let mut inner = TlWriter::new(256);
        match self.mode {
            HandshakeMode::Permanent => inner.write_u32(P_Q_INNER_DATA_DC)?,
            HandshakeMode::Temporary { .. } => inner.write_u32(P_Q_INNER_DATA_TEMP_DC)?,
        }
        inner.write_bytes(&big_endian(u64::from_be_bytes(response.pq)))?;
        inner.write_bytes(&big_endian(p))?;
        inner.write_bytes(&big_endian(q))?;
        write_int128(&mut inner, &self.nonce)?;
        write_int128(&mut inner, &response.server_nonce)?;
        inner.write_raw(&self.new_nonce)?;
        inner.write_i32(self.dc)?;
        if let HandshakeMode::Temporary { expires_in } = self.mode {
            inner.write_i32(expires_in)?;
        }
        let encrypted = key.encrypt_padded(inner.as_slice(), random)?;
        let mut reply = TlWriter::new(1024);
        reply.write_u32(REQ_DH_PARAMS)?;
        write_int128(&mut reply, &self.nonce)?;
        write_int128(&mut reply, &response.server_nonce)?;
        reply.write_bytes(&big_endian(p))?;
        reply.write_bytes(&big_endian(q))?;
        reply.write_i64(key.fingerprint())?;
        reply.write_bytes(&encrypted)?;
        self.server_nonce = response.server_nonce;
        self.retry_id = 0;
        Ok(reply.into_vec())
    }

    fn parse_res_pq(&self, body: &[u8]) -> Result<ResPq, HandshakeError> {
        let mut reader = TlReader::new(body, 4096, 64);
        if reader.read_u32()? != RES_PQ {
            return Err(HandshakeError::UnexpectedMessage);
        }
        if read_int128(&mut reader)? != self.nonce {
            return Err(HandshakeError::NonceMismatch);
        }
        let server_nonce = read_int128(&mut reader)?;
        let pq = reader.read_bytes()?;
        if pq.len() != 8 {
            return Err(HandshakeError::InvalidResponse);
        }
        let mut pq_bytes = [0u8; 8];
        pq_bytes.copy_from_slice(pq);
        if reader.read_u32()? != VECTOR {
            return Err(HandshakeError::InvalidResponse);
        }
        let count = reader.read_vector_len(false)?;
        let mut fingerprints = Vec::with_capacity(count.min(8));
        for _ in 0..count {
            fingerprints.push(reader.read_i64()?);
        }
        Ok(ResPq {
            server_nonce,
            pq: pq_bytes,
            fingerprints,
        })
    }

    fn accept_server_dh_params(
        &mut self,
        body: &[u8],
        random: &mut dyn RandomSource,
    ) -> Result<Outcome, HandshakeError> {
        let mut reader = TlReader::new(body, 4096, 64);
        let constructor = reader.read_u32()?;
        if constructor == SERVER_DH_PARAMS_FAIL {
            return Err(HandshakeError::ServerRejected);
        }
        if constructor != SERVER_DH_PARAMS_OK {
            return Err(HandshakeError::UnexpectedMessage);
        }
        if read_int128(&mut reader)? != self.nonce {
            return Err(HandshakeError::NonceMismatch);
        }
        if read_int128(&mut reader)? != self.server_nonce {
            return Err(HandshakeError::NonceMismatch);
        }
        let encrypted_answer = reader.read_bytes()?;
        let parameters = self.decrypt_server_dh_params(encrypted_answer)?;
        self.parameters = Some(parameters);
        let reply = self.build_set_client_dh_params(random)?;
        self.state = HandshakeState::AwaitingDhGenOk;
        Ok(Outcome::Reply(reply))
    }

    fn decrypt_server_dh_params(
        &mut self,
        encrypted: &[u8],
    ) -> Result<DhParameters, HandshakeError> {
        let (key, iv) = self.temporary_key();
        let mut answer = encrypted.to_vec();
        ige_decrypt(&key, &iv, &mut answer)?;
        if answer.len() < 20 {
            return Err(HandshakeError::InvalidResponse);
        }
        let mut reader = TlReader::new(&answer[20..], 4096, 64);
        if reader.read_u32()? != SERVER_DH_INNER_DATA {
            return Err(HandshakeError::UnexpectedMessage);
        }
        if read_int128(&mut reader)? != self.nonce {
            return Err(HandshakeError::NonceMismatch);
        }
        if read_int128(&mut reader)? != self.server_nonce {
            return Err(HandshakeError::NonceMismatch);
        }
        let g = reader.read_i32()?;
        let prime = reader.read_bytes()?;
        let server_public = reader.read_bytes()?;
        let server_time = reader.read_i32()?;
        let consumed = reader.position();
        let digest = sha1(&answer[20..20 + consumed]);
        if digest.as_slice() != &answer[..20] {
            return Err(HandshakeError::InvalidResponse);
        }
        if prime.len() != AUTH_KEY_BYTES || server_public.len() != AUTH_KEY_BYTES {
            return Err(HandshakeError::UnsafeParameters);
        }
        let mut prime_fixed = [0u8; AUTH_KEY_BYTES];
        prime_fixed.copy_from_slice(prime);
        let mut public_fixed = [0u8; AUTH_KEY_BYTES];
        public_fixed.copy_from_slice(server_public);
        let parameters = DhParameters {
            g,
            prime: prime_fixed,
            server_public: public_fixed,
        };
        Self::validate_parameters(&parameters)?;
        self.server_time = Some(server_time);
        Ok(parameters)
    }

    fn validate_parameters(parameters: &DhParameters) -> Result<(), HandshakeError> {
        if !(2..=7).contains(&parameters.g) {
            return Err(HandshakeError::UnsafeParameters);
        }
        let prime = parameters.prime;
        let trusted = known_dh_prime().is_some_and(|value| value == prime);
        if !trusted && !is_safe_prime(&prime) {
            return Err(HandshakeError::UnsafeParameters);
        }
        if !generator_is_quadratic_residue(parameters.g as u32, &prime) {
            return Err(HandshakeError::UnsafeParameters);
        }
        let public = parameters.server_public;
        let mut two = [0u8; AUTH_KEY_BYTES];
        two[AUTH_KEY_BYTES - 1] = 2;
        if compare(&public, &two) != std::cmp::Ordering::Greater {
            return Err(HandshakeError::UnsafeParameters);
        }
        let upper = subtract(&prime, &two).ok_or(HandshakeError::UnsafeParameters)?;
        if compare(&public, &upper) != std::cmp::Ordering::Less {
            return Err(HandshakeError::UnsafeParameters);
        }
        if !exceeds_power_of_two(&public, AUTH_KEY_BYTES * 8 - 64) {
            return Err(HandshakeError::UnsafeParameters);
        }
        let complement = subtract(&prime, &public).ok_or(HandshakeError::UnsafeParameters)?;
        if !exceeds_power_of_two(&complement, AUTH_KEY_BYTES * 8 - 64) {
            return Err(HandshakeError::UnsafeParameters);
        }
        Ok(())
    }

    fn temporary_key(&self) -> ([u8; 32], [u8; 32]) {
        let mut forward = Vec::with_capacity(64);
        forward.extend_from_slice(&self.new_nonce);
        forward.extend_from_slice(&self.server_nonce);
        let mut backward = Vec::with_capacity(64);
        backward.extend_from_slice(&self.server_nonce);
        backward.extend_from_slice(&self.new_nonce);
        let forward_hash = sha1(&forward);
        let backward_hash = sha1(&backward);
        let mut key = [0u8; 32];
        key[..20].copy_from_slice(&forward_hash);
        key[20..].copy_from_slice(&backward_hash[..12]);
        let mut double_hash = Vec::with_capacity(32);
        double_hash.extend_from_slice(&self.new_nonce);
        double_hash.extend_from_slice(&self.new_nonce);
        let double = sha1(&double_hash);
        let mut iv = [0u8; 32];
        iv[..8].copy_from_slice(&backward_hash[12..20]);
        iv[8..28].copy_from_slice(&double);
        iv[28..].copy_from_slice(&self.new_nonce[..4]);
        (key, iv)
    }

    fn build_set_client_dh_params(
        &mut self,
        random: &mut dyn RandomSource,
    ) -> Result<Vec<u8>, HandshakeError> {
        let parameters = self
            .parameters
            .as_ref()
            .ok_or(HandshakeError::TruncatedDeferred)?;
        let mut exponent = [0u8; AUTH_KEY_BYTES];
        let mut two = [0u8; AUTH_KEY_BYTES];
        two[AUTH_KEY_BYTES - 1] = 2;
        let upper = subtract(&parameters.prime, &two).ok_or(HandshakeError::UnsafeParameters)?;
        let mut selected = false;
        for _ in 0..64 {
            random.fill(&mut exponent)?;
            if compare(&exponent, &upper) == std::cmp::Ordering::Less
                && compare(&exponent, &two) == std::cmp::Ordering::Greater
            {
                selected = true;
                break;
            }
        }
        if !selected {
            return Err(HandshakeError::TruncatedDeferred);
        }
        let public = modpow(&parameters.g.to_be_bytes(), &exponent, &parameters.prime)?;
        if public.len() > AUTH_KEY_BYTES {
            return Err(HandshakeError::UnsafeParameters);
        }
        let mut g_b = [0u8; AUTH_KEY_BYTES];
        g_b[AUTH_KEY_BYTES - public.len()..].copy_from_slice(&public);
        let shared = modpow(&parameters.server_public, &exponent, &parameters.prime)?;
        if shared.len() > AUTH_KEY_BYTES {
            return Err(HandshakeError::UnsafeParameters);
        }
        let mut shared_key = [0u8; AUTH_KEY_BYTES];
        shared_key[AUTH_KEY_BYTES - shared.len()..].copy_from_slice(&shared);
        let mut inner = TlWriter::new(512);
        inner.write_u32(CLIENT_DH_INNER_DATA)?;
        write_int128(&mut inner, &self.nonce)?;
        write_int128(&mut inner, &self.server_nonce)?;
        inner.write_i64(self.retry_id)?;
        inner.write_bytes(&g_b)?;
        let mut payload = Vec::with_capacity(inner.as_slice().len() + 32);
        payload.extend_from_slice(&sha1(inner.as_slice()));
        payload.extend_from_slice(inner.as_slice());
        pad_to_block(&mut payload, random)?;
        let (key, iv) = self.temporary_key();
        ige_encrypt(&key, &iv, &mut payload)?;
        let mut reply = TlWriter::new(1024);
        reply.write_u32(SET_CLIENT_DH_PARAMS)?;
        write_int128(&mut reply, &self.nonce)?;
        write_int128(&mut reply, &self.server_nonce)?;
        reply.write_bytes(&payload)?;
        self.auth_key = Some(AuthKey::new(shared_key));
        Ok(reply.into_vec())
    }

    fn accept_dh_gen(
        &mut self,
        body: &[u8],
        random: &mut dyn RandomSource,
    ) -> Result<Outcome, HandshakeError> {
        let mut reader = TlReader::new(body, 1024, 8);
        let constructor = reader.read_u32()?;
        if read_int128(&mut reader)? != self.nonce {
            return Err(HandshakeError::NonceMismatch);
        }
        if read_int128(&mut reader)? != self.server_nonce {
            return Err(HandshakeError::NonceMismatch);
        }
        let hash = read_int128(&mut reader)?;
        let auth_key = self
            .auth_key
            .as_ref()
            .ok_or(HandshakeError::TruncatedDeferred)?;
        match constructor {
            DH_GEN_OK => {
                if auth_key.nonce_hash(&self.new_nonce, 1) != hash {
                    return Err(HandshakeError::NonceMismatch);
                }
                self.state = HandshakeState::Complete;
                Ok(Outcome::Complete)
            }
            DH_GEN_RETRY => {
                if auth_key.nonce_hash(&self.new_nonce, 2) != hash {
                    return Err(HandshakeError::NonceMismatch);
                }
                let retry_id = auth_key.aux_hash();
                self.retry_id = retry_id;
                let reply = self.build_set_client_dh_params(random)?;
                Ok(Outcome::Reply(reply))
            }
            DH_GEN_FAIL => {
                if auth_key.nonce_hash(&self.new_nonce, 3) != hash {
                    return Err(HandshakeError::NonceMismatch);
                }
                Err(HandshakeError::ServerRejected)
            }
            _ => Err(HandshakeError::UnexpectedMessage),
        }
    }
}

pub fn bind_auth_key_inner(
    nonce: i64,
    temporary_key_id: i64,
    permanent_key_id: i64,
    temporary_session_id: i64,
    expires_at: i32,
) -> Vec<u8> {
    let mut writer = TlWriter::new(64);
    writer.write_u32(BIND_AUTH_KEY_INNER).ok();
    writer.write_i64(nonce).ok();
    writer.write_i64(temporary_key_id).ok();
    writer.write_i64(permanent_key_id).ok();
    writer.write_i64(temporary_session_id).ok();
    writer.write_i32(expires_at).ok();
    writer.into_vec()
}

pub fn legacy_message_keys(
    permanent_key: &AuthKey,
    msg_key: &[u8; 16],
    offset: usize,
) -> ([u8; 32], [u8; 32]) {
    legacy_keys(permanent_key, msg_key, offset)
}

fn legacy_keys(permanent_key: &AuthKey, msg_key: &[u8; 16], offset: usize) -> ([u8; 32], [u8; 32]) {
    let key = permanent_key.as_bytes();
    let mut first = Vec::with_capacity(48);
    first.extend_from_slice(msg_key);
    first.extend_from_slice(&key[offset..offset + 32]);
    let sha_a = sha1(&first);
    let mut second = Vec::with_capacity(48);
    second.extend_from_slice(&key[32 + offset..48 + offset]);
    second.extend_from_slice(msg_key);
    second.extend_from_slice(&key[48 + offset..64 + offset]);
    let sha_b = sha1(&second);
    let mut third = Vec::with_capacity(48);
    third.extend_from_slice(&key[64 + offset..96 + offset]);
    third.extend_from_slice(msg_key);
    let sha_c = sha1(&third);
    let mut fourth = Vec::with_capacity(48);
    fourth.extend_from_slice(msg_key);
    fourth.extend_from_slice(&key[96 + offset..128 + offset]);
    let sha_d = sha1(&fourth);
    let mut aes_key = [0u8; 32];
    aes_key[..8].copy_from_slice(&sha_a[..8]);
    aes_key[8..20].copy_from_slice(&sha_b[8..20]);
    aes_key[20..].copy_from_slice(&sha_c[4..16]);
    let mut aes_iv = [0u8; 32];
    aes_iv[..12].copy_from_slice(&sha_a[8..20]);
    aes_iv[12..20].copy_from_slice(&sha_b[..8]);
    aes_iv[20..24].copy_from_slice(&sha_c[16..20]);
    aes_iv[24..].copy_from_slice(&sha_d[..8]);
    (aes_key, aes_iv)
}

pub fn encrypt_bind_message(
    permanent_key: &AuthKey,
    inner: &[u8],
    msg_id: i64,
    random: &mut dyn RandomSource,
) -> Result<Vec<u8>, HandshakeError> {
    let mut plaintext = Vec::with_capacity(48 + inner.len() + 16);
    let mut noise = [0u8; 16];
    random.fill(&mut noise)?;
    plaintext.extend_from_slice(&noise);
    plaintext.extend_from_slice(&msg_id.to_le_bytes());
    plaintext.extend_from_slice(&0i32.to_le_bytes());
    plaintext.extend_from_slice(&(inner.len() as i32).to_le_bytes());
    plaintext.extend_from_slice(inner);
    let digest = sha1(&plaintext);
    let msg_key: [u8; 16] = digest[4..20].try_into().unwrap_or_default();
    let remainder = plaintext.len() % 16;
    if remainder != 0 {
        let start = plaintext.len();
        plaintext.resize(start + (16 - remainder), 0);
        random.fill(&mut plaintext[start..])?;
    }
    let (aes_key, aes_iv) = legacy_keys(permanent_key, &msg_key, 0);
    ige_encrypt(&aes_key, &aes_iv, &mut plaintext)?;
    let mut output = Vec::with_capacity(AUTH_KEY_ID_BYTES + 16 + plaintext.len());
    output.extend_from_slice(&permanent_key.id().to_le_bytes());
    output.extend_from_slice(&msg_key);
    output.extend_from_slice(&plaintext);
    Ok(output)
}

pub fn decrypt_bind_message(
    permanent_key: &AuthKey,
    payload: &[u8],
) -> Result<(i64, Vec<u8>), HandshakeError> {
    if payload.len() < AUTH_KEY_ID_BYTES + 16 + 32 {
        return Err(HandshakeError::InvalidResponse);
    }
    if payload[..AUTH_KEY_ID_BYTES] != permanent_key.id().to_le_bytes() {
        return Err(HandshakeError::InvalidResponse);
    }
    let msg_key: [u8; 16] = payload[AUTH_KEY_ID_BYTES..AUTH_KEY_ID_BYTES + 16]
        .try_into()
        .unwrap_or_default();
    let mut plaintext = payload[AUTH_KEY_ID_BYTES + 16..].to_vec();
    let (aes_key, aes_iv) = legacy_keys(permanent_key, &msg_key, 0);
    ige_decrypt(&aes_key, &aes_iv, &mut plaintext)?;
    let msg_id = i64::from_le_bytes(
        plaintext[16..24]
            .try_into()
            .map_err(|_| HandshakeError::InvalidResponse)?,
    );
    let length = i32::from_le_bytes(
        plaintext[28..32]
            .try_into()
            .map_err(|_| HandshakeError::InvalidResponse)?,
    );
    let content_end = 32usize
        .checked_add(length.max(0) as usize)
        .ok_or(HandshakeError::InvalidResponse)?;
    if content_end > plaintext.len() {
        return Err(HandshakeError::InvalidResponse);
    }
    let digest = sha1(&plaintext[..content_end]);
    if digest[4..20] != msg_key {
        return Err(HandshakeError::InvalidResponse);
    }
    let length = usize::try_from(length).map_err(|_| HandshakeError::InvalidResponse)?;
    let end = 32usize
        .checked_add(length)
        .ok_or(HandshakeError::InvalidResponse)?;
    if end > plaintext.len() {
        return Err(HandshakeError::InvalidResponse);
    }
    Ok((msg_id, plaintext[32..end].to_vec()))
}
