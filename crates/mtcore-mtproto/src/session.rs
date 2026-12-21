use crate::auth::AuthKey;
use crate::gzip::{self, DEFAULT_DECOMPRESSED_LIMIT};
use crate::tl::{
    BAD_MSG_NOTIFICATION, BAD_SERVER_SALT, FUTURE_SALTS, GZIP_PACKED, MSG_CONTAINER, MSGS_ACK,
    NEW_SESSION_CREATED, PING, PING_DELAY_DISCONNECT, PONG, RPC_ERROR, RPC_RESULT, UPDATE_SHORT,
    UPDATES, UPDATES_COMBINED, UPDATES_TOO_LONG, VECTOR,
};
use crate::{
    AUTH_KEY_ID_BYTES, MAX_CONTAINER_MESSAGES, MAX_PADDING_BYTES, MESSAGE_KEY_BYTES,
    MIN_PADDING_BYTES,
};
use mtcore_crypto::{CryptoError, RandomSource, ige_decrypt, ige_encrypt, sha256};
use mtcore_tl::{DecodeError, EncodeError, TlReader, TlWriter};
use std::collections::VecDeque;

const SERVER_TO_CLIENT_OFFSET: usize = 8;
const REPLAY_WINDOW: usize = 64;
const MAX_PENDING_ACKS: usize = 8192;
const SESSION_STATE_BYTES: usize = 28;
const FUTURE_SALT: u32 = 0x0949_d9dc;
const PADDING_STEP_BYTES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    InvalidConfiguration,
    Truncated,
    WrongKey,
    ForeignSession,
    InvalidMessageKey,
    InvalidMessageId,
    InvalidLength,
    InvalidContainer,
    TooManyMessages,
    Crypto(CryptoError),
    Decoding(DecodeError),
    Encoding(EncodeError),
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfiguration => formatter.write_str("invalid session configuration"),
            Self::Truncated => formatter.write_str("truncated encrypted message"),
            Self::WrongKey => {
                formatter.write_str("message belongs to a different authorization key")
            }
            Self::ForeignSession => formatter.write_str("message belongs to a different session"),
            Self::InvalidMessageKey => formatter.write_str("message key verification failed"),
            Self::InvalidMessageId => {
                formatter.write_str("message identifier has the wrong parity")
            }
            Self::InvalidLength => formatter.write_str("invalid message length or padding"),
            Self::InvalidContainer => formatter.write_str("invalid message container"),
            Self::TooManyMessages => formatter.write_str("too many messages in one container"),
            Self::Crypto(error) => write!(formatter, "cryptographic failure: {error}"),
            Self::Decoding(error) => write!(formatter, "TL decoding failure: {error:?}"),
            Self::Encoding(error) => write!(formatter, "TL encoding failure: {error:?}"),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<CryptoError> for SessionError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl From<DecodeError> for SessionError {
    fn from(error: DecodeError) -> Self {
        Self::Decoding(error)
    }
}

impl From<EncodeError> for SessionError {
    fn from(error: EncodeError) -> Self {
        Self::Encoding(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionState {
    pub session_id: i64,
    pub salt: i64,
    pub seq_no: u32,
    pub last_msg_id: i64,
}

impl SessionState {
    pub fn to_bytes(self) -> [u8; SESSION_STATE_BYTES] {
        let mut output = [0u8; SESSION_STATE_BYTES];
        output[..8].copy_from_slice(&self.session_id.to_le_bytes());
        output[8..16].copy_from_slice(&self.salt.to_le_bytes());
        output[16..20].copy_from_slice(&self.seq_no.to_le_bytes());
        output[20..].copy_from_slice(&self.last_msg_id.to_le_bytes());
        output
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SessionError> {
        if bytes.len() != SESSION_STATE_BYTES {
            return Err(SessionError::InvalidConfiguration);
        }
        Ok(Self {
            session_id: i64::from_le_bytes(bytes[..8].try_into().unwrap_or_default()),
            salt: i64::from_le_bytes(bytes[8..16].try_into().unwrap_or_default()),
            seq_no: u32::from_le_bytes(bytes[16..20].try_into().unwrap_or_default()),
            last_msg_id: i64::from_le_bytes(bytes[20..].try_into().unwrap_or_default()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FutureSalt {
    pub valid_since: i32,
    pub valid_until: i32,
    pub salt: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incoming {
    RpcResult {
        request_id: i64,
        body: Vec<u8>,
    },
    RpcError {
        request_id: i64,
        code: i32,
        message: String,
    },
    Update {
        body: Vec<u8>,
    },
    Pong {
        ping_id: i64,
        message_id: i64,
    },
    Ping {
        ping_id: i64,
        message_id: i64,
    },
    NewSession {
        first_message_id: i64,
        unique_id: i64,
        salt: i64,
    },
    FutureSalts {
        request_id: i64,
        now: i32,
        salts: Vec<FutureSalt>,
    },
    Acknowledged {
        message_ids: Vec<i64>,
    },
    BadServerSalt {
        bad_message_id: i64,
        error_code: i32,
        new_salt: i64,
    },
    BadMessage {
        bad_message_id: i64,
        error_code: i32,
    },
    Compressed {
        constructor: u32,
    },
    Unsupported {
        constructor: u32,
        body: Vec<u8>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message<'a> {
    pub body: &'a [u8],
    pub content_related: bool,
}

impl<'a> Message<'a> {
    pub fn new(body: &'a [u8], content_related: bool) -> Self {
        Self {
            body,
            content_related,
        }
    }
}

#[derive(Debug)]
struct Entry {
    msg_id: i64,
    seq_no: i32,
    body: Vec<u8>,
}

#[derive(Debug)]
pub struct Session {
    auth_key: AuthKey,
    session_id: i64,
    salt: i64,
    seq_no: u32,
    last_msg_id: i64,
    last_server_msg_id: i64,
    message_counter: i64,
    pending_acks: Vec<i64>,
    seen: VecDeque<i64>,
    decompressed_limit: usize,
}

fn read_vector_count(reader: &mut TlReader<'_>, maximum: usize) -> Result<usize, SessionError> {
    let first = reader.read_u32()?;
    let count = if first == VECTOR {
        reader.read_vector_len(false)?
    } else {
        if first > i32::MAX as u32 {
            return Err(SessionError::InvalidLength);
        }
        first as usize
    };
    if count > maximum {
        return Err(SessionError::TooManyMessages);
    }
    Ok(count)
}

fn message_keys(auth_key: &AuthKey, msg_key: &[u8], offset: usize) -> ([u8; 32], [u8; 32]) {
    let key = auth_key.as_bytes();
    let mut first_input = Vec::with_capacity(36);
    first_input.extend_from_slice(msg_key);
    first_input.extend_from_slice(&key[offset..offset + 36]);
    let first = sha256(&first_input);
    let mut second_input = Vec::with_capacity(36);
    second_input.extend_from_slice(&key[40 + offset..76 + offset]);
    second_input.extend_from_slice(msg_key);
    let second = sha256(&second_input);
    let mut aes_key = [0u8; 32];
    aes_key[..8].copy_from_slice(&first[..8]);
    aes_key[8..24].copy_from_slice(&second[8..24]);
    aes_key[24..].copy_from_slice(&first[24..32]);
    let mut aes_iv = [0u8; 32];
    aes_iv[..8].copy_from_slice(&second[..8]);
    aes_iv[8..24].copy_from_slice(&first[8..24]);
    aes_iv[24..].copy_from_slice(&second[24..32]);
    (aes_key, aes_iv)
}

fn padding_length(base: usize, random: &mut dyn RandomSource) -> Result<usize, SessionError> {
    let minimum = MIN_PADDING_BYTES
        + (16 - (base + MIN_PADDING_BYTES) % PADDING_STEP_BYTES) % PADDING_STEP_BYTES;
    let mut extra = [0u8; 1];
    random.fill(&mut extra)?;
    let extension = usize::from(extra[0] % 4) * PADDING_STEP_BYTES;
    let padding = minimum + extension;
    if padding > MAX_PADDING_BYTES {
        return Ok(minimum);
    }
    Ok(padding)
}

impl Session {
    pub fn new(auth_key: AuthKey, session_id: i64, salt: i64) -> Result<Self, SessionError> {
        if session_id == 0 {
            return Err(SessionError::InvalidConfiguration);
        }
        Ok(Self {
            auth_key,
            session_id,
            salt,
            seq_no: 0,
            last_msg_id: 0,
            last_server_msg_id: 0,
            message_counter: 0,
            pending_acks: Vec::new(),
            seen: VecDeque::with_capacity(REPLAY_WINDOW),
            decompressed_limit: DEFAULT_DECOMPRESSED_LIMIT,
        })
    }

    pub fn with_state(auth_key: AuthKey, state: SessionState) -> Result<Self, SessionError> {
        let mut session = Self::new(auth_key, state.session_id, state.salt)?;
        session.seq_no = state.seq_no;
        session.last_msg_id = state.last_msg_id;
        Ok(session)
    }

    pub fn state(&self) -> SessionState {
        SessionState {
            session_id: self.session_id,
            salt: self.salt,
            seq_no: self.seq_no,
            last_msg_id: self.last_msg_id,
        }
    }

    pub fn auth_key(&self) -> &AuthKey {
        &self.auth_key
    }

    pub fn session_id(&self) -> i64 {
        self.session_id
    }

    pub fn salt(&self) -> i64 {
        self.salt
    }

    pub fn set_decompressed_limit(&mut self, limit: usize) {
        self.decompressed_limit = limit.max(1);
    }

    pub fn decompressed_limit(&self) -> usize {
        self.decompressed_limit
    }

    pub fn set_salt(&mut self, salt: i64) {
        self.salt = salt;
    }

    pub fn acknowledge(&mut self, msg_id: i64) {
        if self.pending_acks.len() >= MAX_PENDING_ACKS || self.pending_acks.contains(&msg_id) {
            return;
        }
        self.pending_acks.push(msg_id);
    }

    pub fn pending_ack_count(&self) -> usize {
        self.pending_acks.len()
    }

    pub fn next_message_id(&mut self, unix_time: i64) -> i64 {
        self.message_counter = self.message_counter.wrapping_add(1);
        let candidate = (unix_time << 32).wrapping_add(self.message_counter.wrapping_mul(4));
        let candidate = candidate.max(self.last_msg_id.wrapping_add(4)) & !3;
        self.last_msg_id = candidate;
        candidate
    }

    fn sequence_number(&mut self, content_related: bool) -> i32 {
        let base = self.seq_no.wrapping_mul(2);
        if content_related {
            self.seq_no = self.seq_no.wrapping_add(1);
            base.wrapping_add(1) as i32
        } else {
            base as i32
        }
    }

    fn ack_entry(&mut self, unix_time: i64) -> Result<Option<Entry>, SessionError> {
        if self.pending_acks.is_empty() {
            return Ok(None);
        }
        let ids = std::mem::take(&mut self.pending_acks);
        let mut writer = TlWriter::new(16 + ids.len() * 8);
        writer.write_u32(MSGS_ACK)?;
        writer.write_vector_len(ids.len(), false)?;
        for id in ids {
            writer.write_i64(id)?;
        }
        Ok(Some(Entry {
            msg_id: self.next_message_id(unix_time),
            seq_no: self.sequence_number(false),
            body: writer.into_vec(),
        }))
    }

    pub fn encode(
        &mut self,
        messages: &[Message<'_>],
        unix_time: i64,
        random: &mut dyn RandomSource,
    ) -> Result<Vec<u8>, SessionError> {
        if messages.len() > MAX_CONTAINER_MESSAGES {
            return Err(SessionError::TooManyMessages);
        }
        if messages.is_empty() && self.pending_acks.is_empty() {
            return Err(SessionError::InvalidConfiguration);
        }
        let mut entries = Vec::with_capacity(messages.len() + 1);
        if let Some(ack) = self.ack_entry(unix_time)? {
            entries.push(ack);
        }
        for message in messages {
            entries.push(Entry {
                msg_id: self.next_message_id(unix_time),
                seq_no: self.sequence_number(message.content_related),
                body: message.body.to_vec(),
            });
        }
        self.encode_entries(entries, random)
    }

    pub fn encode_single(
        &mut self,
        body: &[u8],
        content_related: bool,
        unix_time: i64,
        random: &mut dyn RandomSource,
    ) -> Result<(Vec<u8>, i64), SessionError> {
        let ack = self.ack_entry(unix_time)?;
        let request_id = self.next_message_id(unix_time);
        let request_seq_no = self.sequence_number(content_related);
        let request = Entry {
            msg_id: request_id,
            seq_no: request_seq_no,
            body: body.to_vec(),
        };
        match ack {
            None => {
                let payload = self.seal(request.msg_id, request.seq_no, &request.body, random)?;
                Ok((payload, request_id))
            }
            Some(ack) => {
                let payload = self.encode_entries(vec![ack, request], random)?;
                Ok((payload, request_id))
            }
        }
    }

    fn encode_entries(
        &mut self,
        mut entries: Vec<Entry>,
        random: &mut dyn RandomSource,
    ) -> Result<Vec<u8>, SessionError> {
        if entries.len() == 1 {
            let entry = entries.pop().ok_or(SessionError::InvalidConfiguration)?;
            return self.seal(entry.msg_id, entry.seq_no, &entry.body, random);
        }
        let container_id = entries
            .iter()
            .map(|entry| entry.msg_id)
            .max()
            .unwrap_or_default()
            .wrapping_add(4)
            & !3;
        self.last_msg_id = self.last_msg_id.max(container_id);
        let container_seq_no = self.sequence_number(false);
        let limit = entries.iter().fold(16usize, |total, entry| {
            total.saturating_add(entry.body.len() + 20)
        });
        let mut writer = TlWriter::new(limit);
        writer.write_u32(MSG_CONTAINER)?;
        writer.write_vector_len(entries.len(), false)?;
        for entry in &entries {
            writer.write_i64(entry.msg_id)?;
            writer.write_i32(entry.seq_no)?;
            writer.write_i32(entry.body.len() as i32)?;
            writer.write_raw(&entry.body)?;
        }
        self.seal(container_id, container_seq_no, writer.as_slice(), random)
    }

    fn seal(
        &mut self,
        msg_id: i64,
        seq_no: i32,
        body: &[u8],
        random: &mut dyn RandomSource,
    ) -> Result<Vec<u8>, SessionError> {
        let base = 8 + 8 + 8 + 4 + 4 + body.len();
        let padding = padding_length(base, random)?;
        let mut plaintext = Vec::with_capacity(base + padding);
        plaintext.extend_from_slice(&self.salt.to_le_bytes());
        plaintext.extend_from_slice(&self.session_id.to_le_bytes());
        plaintext.extend_from_slice(&msg_id.to_le_bytes());
        plaintext.extend_from_slice(&seq_no.to_le_bytes());
        plaintext.extend_from_slice(&(body.len() as i32).to_le_bytes());
        plaintext.extend_from_slice(body);
        let start = plaintext.len();
        plaintext.resize(start + padding, 0);
        random.fill(&mut plaintext[start..])?;
        let mut key_input = Vec::with_capacity(32 + plaintext.len());
        key_input.extend_from_slice(&self.auth_key.as_bytes()[88..120]);
        key_input.extend_from_slice(&plaintext);
        let digest = sha256(&key_input);
        let msg_key: [u8; MESSAGE_KEY_BYTES] = digest[8..24].try_into().unwrap_or_default();
        let (aes_key, aes_iv) = message_keys(&self.auth_key, &msg_key, 0);
        ige_encrypt(&aes_key, &aes_iv, &mut plaintext)?;
        let mut payload =
            Vec::with_capacity(AUTH_KEY_ID_BYTES + MESSAGE_KEY_BYTES + plaintext.len());
        payload.extend_from_slice(&self.auth_key.id().to_le_bytes());
        payload.extend_from_slice(&msg_key);
        payload.extend_from_slice(&plaintext);
        Ok(payload)
    }

    pub fn decode(&mut self, payload: &[u8]) -> Result<Vec<Incoming>, SessionError> {
        if payload.len() < AUTH_KEY_ID_BYTES + MESSAGE_KEY_BYTES + 32 {
            return Err(SessionError::Truncated);
        }
        if payload.len() % 4 != 0 {
            return Err(SessionError::InvalidLength);
        }
        if payload[..AUTH_KEY_ID_BYTES] != self.auth_key.id().to_le_bytes() {
            return Err(SessionError::WrongKey);
        }
        let msg_key = &payload[AUTH_KEY_ID_BYTES..AUTH_KEY_ID_BYTES + MESSAGE_KEY_BYTES];
        let mut plaintext = payload[AUTH_KEY_ID_BYTES + MESSAGE_KEY_BYTES..].to_vec();
        if plaintext.len() % 16 != 0 {
            return Err(SessionError::InvalidLength);
        }
        let (aes_key, aes_iv) = message_keys(&self.auth_key, msg_key, SERVER_TO_CLIENT_OFFSET);
        ige_decrypt(&aes_key, &aes_iv, &mut plaintext)?;
        let mut key_input = Vec::with_capacity(32 + plaintext.len());
        key_input.extend_from_slice(
            &self.auth_key.as_bytes()[88 + SERVER_TO_CLIENT_OFFSET..120 + SERVER_TO_CLIENT_OFFSET],
        );
        key_input.extend_from_slice(&plaintext);
        let digest = sha256(&key_input);
        if digest[8..24] != *msg_key {
            return Err(SessionError::InvalidMessageKey);
        }
        let mut reader = TlReader::new(&plaintext, plaintext.len(), 1);
        let salt = reader.read_i64()?;
        let session_id = reader.read_i64()?;
        let msg_id = reader.read_i64()?;
        let seq_no = reader.read_i32()?;
        let declared = reader.read_i32()?;
        if declared < 0 || declared % 4 != 0 {
            return Err(SessionError::InvalidLength);
        }
        let declared = declared as usize;
        let body_start: usize = 32;
        let body_end = body_start
            .checked_add(declared)
            .ok_or(SessionError::InvalidLength)?;
        if body_end > plaintext.len() {
            return Err(SessionError::InvalidLength);
        }
        if plaintext.len() - body_end < MIN_PADDING_BYTES {
            return Err(SessionError::InvalidLength);
        }
        if session_id != self.session_id {
            return Err(SessionError::ForeignSession);
        }
        if msg_id & 1 != 1 {
            return Err(SessionError::InvalidMessageId);
        }
        if self.seen.iter().any(|seen| *seen == msg_id) {
            return Ok(Vec::new());
        }
        if msg_id > self.last_server_msg_id {
            self.last_server_msg_id = msg_id;
        }
        if self.seen.len() == REPLAY_WINDOW {
            self.seen.pop_front();
        }
        self.seen.push_back(msg_id);
        let previous_salt = self.salt;
        let mut incoming = Vec::new();
        self.dispatch(
            &plaintext[body_start..body_end],
            seq_no,
            msg_id,
            &mut incoming,
        )?;
        if seq_no & 1 == 1 {
            self.acknowledge(msg_id);
        }
        if salt != previous_salt {
            self.salt = salt;
        }
        Ok(incoming)
    }

    fn dispatch(
        &mut self,
        body: &[u8],
        seq_no: i32,
        msg_id: i64,
        incoming: &mut Vec<Incoming>,
    ) -> Result<(), SessionError> {
        if body.len() < 4 {
            return Err(SessionError::InvalidLength);
        }
        let mut reader = TlReader::new(body, body.len(), MAX_CONTAINER_MESSAGES);
        let constructor = reader.read_u32()?;
        match constructor {
            MSG_CONTAINER => {
                let count = read_vector_count(&mut reader, MAX_CONTAINER_MESSAGES)?;
                for _ in 0..count {
                    let inner_id = reader.read_i64()?;
                    let inner_seq_no = reader.read_i32()?;
                    let length = reader.read_i32()?;
                    if length < 0 || length % 4 != 0 {
                        return Err(SessionError::InvalidContainer);
                    }
                    if inner_id >= msg_id {
                        return Err(SessionError::InvalidContainer);
                    }
                    let inner = reader.read_raw(length as usize)?;
                    self.dispatch(inner, inner_seq_no, inner_id, incoming)?;
                }
                if reader.remaining() != 0 {
                    return Err(SessionError::InvalidContainer);
                }
                Ok(())
            }
            GZIP_PACKED => {
                let packed = gzip::decompress(body, self.decompressed_limit)
                    .map_err(|_| SessionError::InvalidLength)?;
                self.dispatch(&packed, seq_no, msg_id, incoming)
            }
            RPC_RESULT => {
                let request_id = reader.read_i64()?;
                let result = reader.read_raw(reader.remaining())?;
                if result.len() >= 4
                    && u32::from_le_bytes(result[..4].try_into().unwrap_or_default()) == RPC_ERROR
                {
                    let mut error_reader = TlReader::new(result, result.len(), 4);
                    error_reader.read_u32()?;
                    let code = error_reader.read_i32()?;
                    let message = error_reader
                        .read_str()
                        .map_err(|_| SessionError::InvalidLength)?
                        .to_string();
                    incoming.push(Incoming::RpcError {
                        request_id,
                        code,
                        message,
                    });
                } else {
                    let body = if result.len() >= 4
                        && u32::from_le_bytes(result[..4].try_into().unwrap_or_default())
                            == gzip::GZIP_CONSTRUCTOR
                    {
                        gzip::decompress(result, self.decompressed_limit)
                            .map_err(|_| SessionError::InvalidLength)?
                    } else {
                        result.to_vec()
                    };
                    incoming.push(Incoming::RpcResult { request_id, body });
                }
                Ok(())
            }
            MSGS_ACK => {
                let count = read_vector_count(&mut reader, MAX_CONTAINER_MESSAGES)?;
                let mut message_ids = Vec::with_capacity(count.min(MAX_CONTAINER_MESSAGES));
                for _ in 0..count {
                    message_ids.push(reader.read_i64()?);
                }
                incoming.push(Incoming::Acknowledged { message_ids });
                Ok(())
            }
            BAD_SERVER_SALT => {
                let bad_message_id = reader.read_i64()?;
                let _bad_seq_no = reader.read_i32()?;
                let error_code = reader.read_i32()?;
                let new_salt = reader.read_i64()?;
                self.salt = new_salt;
                incoming.push(Incoming::BadServerSalt {
                    bad_message_id,
                    error_code,
                    new_salt,
                });
                Ok(())
            }
            BAD_MSG_NOTIFICATION => {
                let bad_message_id = reader.read_i64()?;
                let _bad_seq_no = reader.read_i32()?;
                let error_code = reader.read_i32()?;
                incoming.push(Incoming::BadMessage {
                    bad_message_id,
                    error_code,
                });
                Ok(())
            }
            NEW_SESSION_CREATED => {
                let first_message_id = reader.read_i64()?;
                let unique_id = reader.read_i64()?;
                let salt = reader.read_i64()?;
                self.salt = salt;
                incoming.push(Incoming::NewSession {
                    first_message_id,
                    unique_id,
                    salt,
                });
                Ok(())
            }
            PONG => {
                let message_id = reader.read_i64()?;
                let ping_id = reader.read_i64()?;
                incoming.push(Incoming::Pong {
                    ping_id,
                    message_id,
                });
                Ok(())
            }
            PING | PING_DELAY_DISCONNECT => {
                let ping_id = reader.read_i64()?;
                incoming.push(Incoming::Ping {
                    ping_id,
                    message_id: msg_id,
                });
                Ok(())
            }
            FUTURE_SALTS => {
                let request_id = reader.read_i64()?;
                let now = reader.read_i32()?;
                let count = read_vector_count(&mut reader, 64)?;
                let mut salts = Vec::with_capacity(count);
                for _ in 0..count {
                    let first = reader.read_i32()?;
                    let valid_since = if first as u32 == FUTURE_SALT {
                        reader.read_i32()?
                    } else {
                        first
                    };
                    salts.push(FutureSalt {
                        valid_since,
                        valid_until: reader.read_i32()?,
                        salt: reader.read_i64()?,
                    });
                }
                incoming.push(Incoming::FutureSalts {
                    request_id,
                    now,
                    salts,
                });
                Ok(())
            }
            UPDATES | UPDATES_COMBINED | UPDATE_SHORT | UPDATES_TOO_LONG => {
                incoming.push(Incoming::Update {
                    body: body.to_vec(),
                });
                Ok(())
            }
            other => {
                if seq_no & 1 == 0 {
                    incoming.push(Incoming::Unsupported {
                        constructor: other,
                        body: body.to_vec(),
                    });
                    return Ok(());
                }
                incoming.push(Incoming::Update {
                    body: body.to_vec(),
                });
                Ok(())
            }
        }
    }
}
