use crate::ack::AckQueue;
use crate::auth::AuthKey;
use crate::container;
use crate::gzip::{self, DEFAULT_DECOMPRESSED_LIMIT};
use crate::message::{Entry, Incoming, Message};
use crate::salt::{FutureSalt, SaltBook};
use crate::sequence::MessageSequence;
use crate::service_messages::{
    BAD_MSG_NOTIFICATION, BAD_SERVER_SALT, FUTURE_SALTS, GZIP_PACKED, MSG_CONTAINER, MSGS_ACK,
    NEW_SESSION_CREATED, PING, PING_DELAY_DISCONNECT, PONG, RPC_ERROR, RPC_RESULT, UPDATE_SHORT,
    UPDATES, UPDATES_COMBINED, UPDATES_TOO_LONG,
};
use crate::{
    AUTH_KEY_ID_BYTES, MAX_CONTAINER_MESSAGES, MAX_PADDING_BYTES, MESSAGE_KEY_BYTES,
    MIN_PADDING_BYTES,
};
use mtcore_crypto::{CryptoError, IgeDecipher, RandomSource, ige_encrypt, sha256, sha256_pair};
use mtcore_tl::{DecodeError, EncodeError, TlReader, TlWriter};
use std::collections::VecDeque;
use std::sync::Arc;

use crate::parallel::WorkerPool;

const SERVER_TO_CLIENT_OFFSET: usize = 8;
const OUTBOX_LIMIT: usize = 64;
const FUTURE_SALT_LIMIT: usize = 32;
const REPLAY_WINDOW: usize = 64;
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
    MessageIdOutsideTimeWindow,
    InvalidLength,
    InvalidContainer,
    TooManyMessages,
    MemoryExhausted,
    Crypto(CryptoError),
    Decoding(DecodeError),
    Encoding(EncodeError),
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfiguration => formatter.write_str("invalid session configuration"),
            Self::Truncated => formatter.write_str("truncated encrypted message"),
            Self::MemoryExhausted => {
                formatter.write_str("the memory budget cannot hold another frame")
            }
            Self::WrongKey => {
                formatter.write_str("message belongs to a different authorization key")
            }
            Self::ForeignSession => formatter.write_str("message belongs to a different session"),
            Self::InvalidMessageKey => formatter.write_str("message key verification failed"),
            Self::InvalidMessageId => {
                formatter.write_str("message identifier has the wrong parity")
            }
            Self::InvalidLength => formatter.write_str("invalid message length or padding"),
            Self::MessageIdOutsideTimeWindow => {
                formatter.write_str("message identifier timestamp is outside the accepted window")
            }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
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

#[derive(Debug)]
pub struct Session {
    buffer_pool: Option<std::sync::Arc<crate::pool::BufferPool>>,
    auth_key: Arc<AuthKey>,
    session_id: i64,
    sequence: MessageSequence,
    salt: SaltBook,
    last_server_msg_id: i64,
    pending_acks: AckQueue,
    outbox: VecDeque<Outgoing>,
    future_salts: Vec<FutureSalt>,
    scratch: Vec<u8>,
    outbox_limit: usize,
    outbox_pool: Vec<Vec<u8>>,
    time_hint: i64,
    seen: VecDeque<i64>,
    decompressed_limit: usize,
}

#[derive(Debug)]
struct Outgoing {
    msg_id: i64,
    seq_no: i32,
    body: Vec<u8>,
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}

pub fn session_message_keys(
    auth_key: &AuthKey,
    msg_key: &[u8],
    offset: usize,
) -> ([u8; 32], [u8; 32]) {
    message_keys(auth_key, msg_key, offset)
}

const MT_KEY_SLICE_BYTES: usize = 36;
const MT_KEY_INPUT_BYTES: usize = 16 + MT_KEY_SLICE_BYTES;

fn message_keys(auth_key: &AuthKey, msg_key: &[u8], offset: usize) -> ([u8; 32], [u8; 32]) {
    let key = auth_key.as_bytes();
    let mut first_input = [0u8; MT_KEY_INPUT_BYTES];
    first_input[..16].copy_from_slice(&msg_key[..16]);
    first_input[16..].copy_from_slice(&key[offset..offset + MT_KEY_SLICE_BYTES]);
    let first = sha256(&first_input);
    let mut second_input = [0u8; MT_KEY_INPUT_BYTES];
    second_input[..MT_KEY_SLICE_BYTES]
        .copy_from_slice(&key[40 + offset..40 + offset + MT_KEY_SLICE_BYTES]);
    second_input[MT_KEY_SLICE_BYTES..].copy_from_slice(&msg_key[..16]);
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
        Self::with_shared_key(Arc::new(auth_key), session_id, salt)
    }

    pub fn with_shared_key(
        auth_key: Arc<AuthKey>,
        session_id: i64,
        salt: i64,
    ) -> Result<Self, SessionError> {
        if session_id == 0 {
            return Err(SessionError::InvalidConfiguration);
        }
        Ok(Self {
            buffer_pool: None,
            auth_key,
            session_id,
            sequence: MessageSequence::default(),
            salt: SaltBook::new(salt),
            last_server_msg_id: 0,
            pending_acks: AckQueue::default(),
            outbox: VecDeque::new(),
            future_salts: Vec::new(),
            scratch: Vec::new(),
            outbox_limit: OUTBOX_LIMIT,
            outbox_pool: Vec::new(),
            time_hint: 0,
            seen: VecDeque::new(),
            decompressed_limit: DEFAULT_DECOMPRESSED_LIMIT,
        })
    }

    pub fn with_state(auth_key: Arc<AuthKey>, state: SessionState) -> Result<Self, SessionError> {
        let mut session = Self::with_shared_key(auth_key, state.session_id, state.salt)?;
        session.sequence = MessageSequence::new(state.seq_no, state.last_msg_id);
        Ok(session)
    }

    pub fn state(&self) -> SessionState {
        SessionState {
            session_id: self.session_id,
            salt: self.salt.current(),
            seq_no: self.sequence.sequence(),
            last_msg_id: self.sequence.last_message_id(),
        }
    }

    pub fn auth_key(&self) -> &AuthKey {
        &self.auth_key
    }

    pub fn session_id(&self) -> i64 {
        self.session_id
    }

    pub fn salt(&self) -> i64 {
        self.salt.current()
    }

    pub fn set_decompressed_limit(&mut self, limit: usize) {
        self.decompressed_limit = limit.max(1);
    }

    pub fn decompressed_limit(&self) -> usize {
        self.decompressed_limit
    }

    pub fn set_salt(&mut self, salt: i64) {
        self.salt.adopt(salt);
    }

    pub fn set_time_hint(&mut self, unix_time: i64) {
        self.time_hint = unix_time;
    }

    pub fn set_future_salts(&mut self, salts: &[FutureSalt]) {
        self.future_salts.clear();
        for salt in salts.iter().take(FUTURE_SALT_LIMIT) {
            self.future_salts.push(*salt);
        }
        self.future_salts.sort_by_key(|salt| salt.valid_since);
    }

    pub fn rotate_salt(&mut self, unix_time: i32) -> bool {
        match self.salt.newest_valid(&self.future_salts, unix_time) {
            Some(candidate) => self.salt.adopt(candidate.salt),
            None => false,
        }
    }

    pub fn future_salt_count(&self) -> usize {
        self.future_salts.len()
    }

    pub fn acknowledge(&mut self, msg_id: i64) {
        self.pending_acks.acknowledge(msg_id);
    }

    pub fn pending_ack_count(&self) -> usize {
        self.pending_acks.len()
    }

    pub fn next_message_id(&mut self, unix_time: i64) -> i64 {
        self.sequence.next_message_id(unix_time)
    }

    fn sequence_number(&mut self, content_related: bool) -> i32 {
        self.sequence.sequence_number(content_related)
    }

    fn ack_entry(&mut self, unix_time: i64) -> Result<Option<Entry>, SessionError> {
        if self.pending_acks.is_empty() {
            return Ok(None);
        }
        let ids = self.pending_acks.take_all();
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
        Ok(self.encode_with_ids(messages, unix_time, random)?.0)
    }

    pub fn encode_with_ids(
        &mut self,
        messages: &[Message<'_>],
        unix_time: i64,
        random: &mut dyn RandomSource,
    ) -> Result<(Vec<u8>, Vec<i64>), SessionError> {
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
        let mut ids = Vec::with_capacity(messages.len());
        for message in messages {
            let msg_id = self.next_message_id(unix_time);
            ids.push(msg_id);
            entries.push(Entry {
                msg_id,
                seq_no: self.sequence_number(message.content_related),
                body: message.body.to_vec(),
            });
        }
        let payload = self.encode_entries(entries, random)?;
        Ok((payload, ids))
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
        match ack {
            None => {
                let payload = self.seal(request_id, request_seq_no, body, random)?;
                Ok((payload, request_id))
            }
            Some(ack) => {
                let request = Entry {
                    msg_id: request_id,
                    seq_no: request_seq_no,
                    body: body.to_vec(),
                };
                let payload = self.encode_entries(vec![ack, request], random)?;
                Ok((payload, request_id))
            }
        }
    }

    pub fn encode_owned(
        &mut self,
        body: Vec<u8>,
        content_related: bool,
        unix_time: i64,
        random: &mut dyn RandomSource,
    ) -> Result<(Vec<u8>, i64), SessionError> {
        let ack = self.ack_entry(unix_time)?;
        let request_id = self.next_message_id(unix_time);
        let request_seq_no = self.sequence_number(content_related);
        let payload = match ack {
            Some(ack) => {
                let request = Entry {
                    msg_id: request_id,
                    seq_no: request_seq_no,
                    body,
                };
                self.encode_entries(vec![ack, request], random)?
            }
            None => self.seal_owned(request_id, request_seq_no, body, random)?,
        };
        Ok((payload, request_id))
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
        let container_id = container::container_message_id(
            entries
                .iter()
                .map(|entry| entry.msg_id)
                .max()
                .unwrap_or_default(),
        );
        self.sequence.adopt_container(container_id);
        let container_seq_no = self.sequence_number(false);
        let parts = entries
            .iter()
            .map(|entry| container::ContainerEntry {
                msg_id: entry.msg_id,
                seq_no: entry.seq_no,
                body: &entry.body,
            })
            .collect::<Vec<_>>();
        let container_body = container::write_container(&parts)?;
        drop(parts);
        let mut payload = Vec::new();
        self.build_payload(
            &mut payload,
            container_id,
            container_seq_no,
            &container_body,
            random,
        )?;
        for entry in &entries {
            self.remember(entry.msg_id, entry.seq_no, &entry.body);
        }
        Ok(payload)
    }

    fn remember(&mut self, msg_id: i64, seq_no: i32, body: &[u8]) {
        if self.outbox_limit == 0 {
            return;
        }
        self.evict_outbox();
        let mut buffer = self.take_buffer();
        buffer.clear();
        buffer.extend_from_slice(body);
        self.outbox.push_back(Outgoing {
            msg_id,
            seq_no,
            body: buffer,
        });
    }

    fn remember_owned(&mut self, msg_id: i64, seq_no: i32, body: Vec<u8>) {
        if self.outbox_limit == 0 {
            return;
        }
        self.evict_outbox();
        self.outbox.push_back(Outgoing {
            msg_id,
            seq_no,
            body,
        });
    }

    fn evict_outbox(&mut self) {
        while self.outbox.len() >= self.outbox_limit {
            if let Some(entry) = self.outbox.pop_front() {
                self.recycle(entry.body);
            }
        }
    }

    fn recycle(&mut self, mut buffer: Vec<u8>) {
        buffer.clear();
        if self.outbox_pool.len() < OUTBOX_LIMIT {
            self.outbox_pool.push(buffer);
        }
    }

    fn take_buffer(&mut self) -> Vec<u8> {
        self.outbox_pool.pop().unwrap_or_default()
    }

    pub fn resend(
        &mut self,
        msg_id: i64,
        random: &mut dyn RandomSource,
    ) -> Result<Option<Vec<u8>>, SessionError> {
        let (seq_no, body) = match self.outbox.iter().find(|entry| entry.msg_id == msg_id) {
            Some(entry) => (entry.seq_no, entry.body.clone()),
            None => return Ok(None),
        };
        Ok(Some(self.seal(msg_id, seq_no, &body, random)?))
    }

    pub fn body_of(&self, msg_id: i64) -> Option<Vec<u8>> {
        self.outbox
            .iter()
            .find(|entry| entry.msg_id == msg_id)
            .map(|entry| entry.body.clone())
    }

    pub fn retained_bodies(&self) -> Vec<(i64, Vec<u8>)> {
        self.outbox
            .iter()
            .map(|entry| (entry.msg_id, entry.body.clone()))
            .collect()
    }

    pub fn restore_bodies(&mut self, entries: Vec<(i64, Vec<u8>)>) {
        for (msg_id, body) in entries {
            if self.outbox.iter().any(|entry| entry.msg_id == msg_id) {
                continue;
            }
            if self.outbox.len() >= self.outbox_limit {
                self.evict_outbox();
            }
            self.outbox.push_back(Outgoing {
                msg_id,
                seq_no: 0,
                body,
            });
        }
    }

    pub fn forget(&mut self, msg_id: i64) {
        self.outbox.retain(|entry| entry.msg_id != msg_id);
    }

    pub fn outbox_len(&self) -> usize {
        self.outbox.len()
    }

    pub fn set_outbox_limit(&mut self, limit: usize) {
        self.outbox_limit = limit.min(OUTBOX_LIMIT);
        while self.outbox.len() > self.outbox_limit {
            self.outbox.pop_front();
        }
    }

    fn seal(
        &mut self,
        msg_id: i64,
        seq_no: i32,
        body: &[u8],
        random: &mut dyn RandomSource,
    ) -> Result<Vec<u8>, SessionError> {
        let mut payload = Vec::new();
        self.build_payload(&mut payload, msg_id, seq_no, body, random)?;
        self.remember(msg_id, seq_no, body);
        Ok(payload)
    }

    fn seal_owned(
        &mut self,
        msg_id: i64,
        seq_no: i32,
        body: Vec<u8>,
        random: &mut dyn RandomSource,
    ) -> Result<Vec<u8>, SessionError> {
        let mut payload = Vec::new();
        self.build_payload(&mut payload, msg_id, seq_no, &body, random)?;
        self.remember_owned(msg_id, seq_no, body);
        Ok(payload)
    }

    fn build_payload(
        &mut self,
        output: &mut Vec<u8>,
        msg_id: i64,
        seq_no: i32,
        body: &[u8],
        random: &mut dyn RandomSource,
    ) -> Result<(), SessionError> {
        let base = 8 + 8 + 8 + 4 + 4 + body.len();
        let padding = padding_length(base, random)?;
        let header = AUTH_KEY_ID_BYTES + MESSAGE_KEY_BYTES;
        output.clear();
        output.reserve(header + base + padding);
        output.resize(header, 0);
        output.extend_from_slice(&self.salt.current().to_le_bytes());
        output.extend_from_slice(&self.session_id.to_le_bytes());
        output.extend_from_slice(&msg_id.to_le_bytes());
        output.extend_from_slice(&seq_no.to_le_bytes());
        output.extend_from_slice(&(body.len() as i32).to_le_bytes());
        output.extend_from_slice(body);
        let padding_start = output.len();
        output.resize(padding_start + padding, 0);
        random.fill(&mut output[padding_start..])?;
        let digest = sha256_pair(&self.auth_key.as_bytes()[88..120], &output[header..]);
        let msg_key: [u8; MESSAGE_KEY_BYTES] = digest[8..24].try_into().unwrap_or_default();
        let (aes_key, aes_iv) = message_keys(&self.auth_key, &msg_key, 0);
        ige_encrypt(&aes_key, &aes_iv, &mut output[header..])?;
        output[..AUTH_KEY_ID_BYTES].copy_from_slice(&self.auth_key.id().to_le_bytes());
        output[AUTH_KEY_ID_BYTES..header].copy_from_slice(&msg_key);
        Ok(())
    }

    pub fn seal_into(
        &mut self,
        output: &mut Vec<u8>,
        body: &[u8],
        content_related: bool,
        unix_time: i64,
        random: &mut dyn RandomSource,
    ) -> Result<i64, SessionError> {
        let ack = self.ack_entry(unix_time)?;
        let request_id = self.next_message_id(unix_time);
        let request_seq_no = self.sequence_number(content_related);
        match ack {
            None => {
                self.build_payload(output, request_id, request_seq_no, body, random)?;
            }
            Some(ack) => {
                let request = Entry {
                    msg_id: request_id,
                    seq_no: request_seq_no,
                    body: body.to_vec(),
                };
                let entries = self.encode_entries_buffer(vec![ack, request], random)?;
                output.clear();
                output.extend_from_slice(&entries);
            }
        }
        self.remember(request_id, request_seq_no, body);
        Ok(request_id)
    }

    fn encode_entries_buffer(
        &mut self,
        entries: Vec<Entry>,
        random: &mut dyn RandomSource,
    ) -> Result<Vec<u8>, SessionError> {
        self.encode_entries(entries, random)
    }

    pub fn decode(&mut self, payload: &[u8]) -> Result<Vec<Incoming>, SessionError> {
        let mut incoming = Vec::new();
        self.decode_into(payload, &mut incoming)?;
        Ok(incoming)
    }

    pub fn decode_into(
        &mut self,
        payload: &[u8],
        incoming: &mut Vec<Incoming>,
    ) -> Result<(), SessionError> {
        incoming.clear();
        let mut plaintext = std::mem::take(&mut self.scratch);
        let outcome = match open_frame(&self.auth_key, payload, &mut plaintext) {
            Ok(()) => self.apply_plaintext(&plaintext, incoming),
            Err(error) => Err(error),
        };
        self.scratch = plaintext;
        outcome
    }

    pub fn decode_frames_parallel(
        &mut self,
        frames: &[&[u8]],
        workers: usize,
        incoming: &mut Vec<Incoming>,
    ) -> Result<(), SessionError> {
        incoming.clear();
        if workers <= 1 || frames.len() < 2 {
            for frame in frames {
                let mut items = Vec::new();
                self.decode_into(frame, &mut items)?;
                incoming.append(&mut items);
            }
            return Ok(());
        }
        let mut plaintexts: Vec<Vec<u8>> = frames.iter().map(|_| Vec::new()).collect();
        let chunk = frames.len().div_ceil(workers.min(frames.len()));
        let mut failure: Option<SessionError> = None;
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for (outputs, inputs) in plaintexts.chunks_mut(chunk).zip(frames.chunks(chunk)) {
                let auth_key = Arc::clone(&self.auth_key);
                handles.push(scope.spawn(move || {
                    for (output, frame) in outputs.iter_mut().zip(inputs.iter()) {
                        open_frame(&auth_key, frame, output)?;
                    }
                    Ok::<(), SessionError>(())
                }));
            }
            for handle in handles {
                match handle.join() {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        if failure.is_none() {
                            failure = Some(error);
                        }
                    }
                    Err(_) => {
                        if failure.is_none() {
                            failure = Some(SessionError::Truncated);
                        }
                    }
                }
            }
        });
        if let Some(error) = failure {
            return Err(error);
        }
        for plaintext in plaintexts {
            self.apply_owned(plaintext, incoming)?;
        }
        Ok(())
    }

    pub fn decode_frames_pooled(
        &mut self,
        pool: &mut WorkerPool,
        mut frames: Vec<Vec<u8>>,
        incoming: &mut Vec<Incoming>,
    ) -> Result<Vec<Vec<u8>>, SessionError> {
        incoming.clear();
        let sizes: Vec<usize> = frames.iter().map(|frame| frame.len()).collect();
        let workers = crate::parallel::plan_workers_with(&sizes, pool.workers(), pool.policy());
        if workers <= 1 || frames.len() < 2 {
            for frame in &frames {
                let mut items = Vec::new();
                self.decode_into(frame, &mut items)?;
                incoming.append(&mut items);
            }
            return Ok(frames);
        }
        let chunk = frames.len().div_ceil(workers);
        let mut chunks: Vec<Vec<Vec<u8>>> = frames
            .chunks_mut(chunk)
            .map(|slice| slice.iter_mut().map(std::mem::take).collect())
            .collect();
        let (sender, receiver) = std::sync::mpsc::channel();
        let mut dispatched = 0;
        for (index, chunk) in chunks.drain(..).enumerate() {
            let auth_key = Arc::clone(&self.auth_key);
            let pool_ref = self.buffer_pool.clone();
            let channel = sender.clone();
            let submitted = pool.submit(Box::new(move || {
                let mut plaintexts = Vec::with_capacity(chunk.len());
                let mut failure = None;
                for frame in &chunk {
                    match pool_ref.as_ref() {
                        Some(buffer_pool) => {
                            let Some(mut buffer) = buffer_pool.try_take() else {
                                failure = Some(SessionError::MemoryExhausted);
                                break;
                            };
                            let plaintext = buffer.ensure_capacity(frame.len());
                            if let Err(error) = open_frame(&auth_key, frame, plaintext) {
                                failure = Some(error);
                                break;
                            }
                            plaintexts.push(Planned::Pooled(buffer));
                        }
                        None => {
                            let mut plaintext = Vec::new();
                            if let Err(error) = open_frame(&auth_key, frame, &mut plaintext) {
                                failure = Some(error);
                                break;
                            }
                            plaintexts.push(Planned::Owned(plaintext));
                        }
                    }
                }
                let _ = channel.send((index, chunk, failure.map_or(Ok(plaintexts), Err)));
            }));
            if !submitted {
                return Err(SessionError::Truncated);
            }
            dispatched += 1;
        }
        drop(sender);
        let mut results: Vec<Option<Vec<Planned>>> = (0..dispatched).map(|_| None).collect();
        let mut failure = None;
        let mut recycled = Vec::new();
        for _ in 0..dispatched {
            let Ok((index, chunk, outcome)) = receiver.recv() else {
                break;
            };
            match outcome {
                Ok(plaintexts) => {
                    recycled.extend(chunk);
                    if let Some(slot) = results.get_mut(index) {
                        *slot = Some(plaintexts);
                    }
                }
                Err(error) => {
                    recycled.extend(chunk);
                    if failure.is_none() {
                        failure = Some(error);
                    }
                }
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        for slot in results {
            let Some(plaintexts) = slot else {
                return Err(SessionError::Truncated);
            };
            for plaintext in plaintexts {
                match plaintext {
                    Planned::Pooled(buffer) => self.apply_pooled(&buffer, incoming)?,
                    Planned::Owned(bytes) => self.apply_owned(bytes, incoming)?,
                }
            }
        }
        Ok(recycled)
    }

    pub fn set_buffer_pool(&mut self, pool: std::sync::Arc<crate::pool::BufferPool>) {
        self.buffer_pool = Some(pool);
    }

    pub fn buffer_pool(&self) -> Option<&std::sync::Arc<crate::pool::BufferPool>> {
        self.buffer_pool.as_ref()
    }

    fn apply_plaintext(
        &mut self,
        plaintext: &[u8],
        incoming: &mut Vec<Incoming>,
    ) -> Result<(), SessionError> {
        let buffer = std::sync::Arc::new(plaintext.to_vec());
        self.apply_shared(&buffer, incoming)
    }

    fn apply_owned(
        &mut self,
        plaintext: Vec<u8>,
        incoming: &mut Vec<Incoming>,
    ) -> Result<(), SessionError> {
        let buffer = std::sync::Arc::new(plaintext);
        self.apply_shared(&buffer, incoming)
    }

    fn apply_pooled(
        &mut self,
        buffer: &crate::pool::PooledBuffer,
        incoming: &mut Vec<Incoming>,
    ) -> Result<(), SessionError> {
        let source = BodySource {
            plaintext: buffer.as_slice(),
            owner: BodyOwner::Pooled(buffer),
        };
        let plaintext = buffer.as_slice();
        self.apply_source(&source, plaintext, incoming)
    }

    fn apply_shared(
        &mut self,
        buffer: &std::sync::Arc<Vec<u8>>,
        incoming: &mut Vec<Incoming>,
    ) -> Result<(), SessionError> {
        let source = BodySource {
            plaintext: buffer.as_slice(),
            owner: BodyOwner::Shared(buffer),
        };
        self.apply_source(&source, buffer.as_slice(), incoming)
    }

    fn apply_source(
        &mut self,
        source: &BodySource<'_>,
        plaintext: &[u8],
        incoming: &mut Vec<Incoming>,
    ) -> Result<(), SessionError> {
        let mut reader = TlReader::new(plaintext, plaintext.len(), 1);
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
        if self.time_hint != 0 && !crate::recovery::message_id_in_window(msg_id, self.time_hint) {
            return Err(SessionError::MessageIdOutsideTimeWindow);
        }
        if self.seen.iter().any(|seen| *seen == msg_id) {
            return Ok(());
        }
        if msg_id > self.last_server_msg_id {
            self.last_server_msg_id = msg_id;
        }
        if self.seen.len() == REPLAY_WINDOW {
            self.seen.pop_front();
        }
        self.seen.push_back(msg_id);
        let previous_salt = self.salt.current();
        self.dispatch(
            source,
            &plaintext[body_start..body_end],
            seq_no,
            msg_id,
            incoming,
        )?;
        if seq_no & 1 == 1 {
            self.acknowledge(msg_id);
        }
        if salt != previous_salt {
            self.salt.adopt(salt);
        }
        Ok(())
    }

    fn dispatch(
        &mut self,
        source: &BodySource<'_>,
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
                for entry in container::read_container(body, MAX_CONTAINER_MESSAGES)? {
                    if entry.msg_id >= msg_id {
                        return Err(SessionError::InvalidContainer);
                    }
                    self.dispatch(source, entry.body, entry.seq_no, entry.msg_id, incoming)?;
                }
                Ok(())
            }
            GZIP_PACKED => {
                let packed = std::sync::Arc::new(
                    gzip::decompress(body, self.decompressed_limit)
                        .map_err(|_| SessionError::InvalidLength)?,
                );
                let owned = BodySource {
                    plaintext: packed.as_slice(),
                    owner: BodyOwner::Shared(&packed),
                };
                self.dispatch(&owned, packed.as_slice(), seq_no, msg_id, incoming)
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
                        let packed = gzip::decompress(result, self.decompressed_limit)
                            .map_err(|_| SessionError::InvalidLength)?;
                        crate::message::Body::from_vec(packed)
                    } else {
                        source.view(result)
                    };
                    incoming.push(Incoming::RpcResult { request_id, body });
                }
                Ok(())
            }
            crate::service_messages::MSGS_STATE_INFO => {
                let request_id = reader.read_i64()?;
                let statuses = reader.read_str()?.as_bytes().to_vec();
                incoming.push(Incoming::StateInfo {
                    request_id,
                    statuses,
                });
                Ok(())
            }
            MSGS_ACK => {
                let count = container::read_vector_count(&mut reader, MAX_CONTAINER_MESSAGES)?;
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
                self.salt.adopt(new_salt);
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
                self.salt.adopt(salt);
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
                let count = container::read_vector_count(&mut reader, 64)?;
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
                    body: source.view(body),
                });
                Ok(())
            }
            other => {
                if seq_no & 1 == 0 {
                    incoming.push(Incoming::Unsupported {
                        constructor: other,
                        body: source.view(body),
                    });
                    return Ok(());
                }
                incoming.push(Incoming::Update {
                    body: source.view(body),
                });
                Ok(())
            }
        }
    }
}

enum Planned {
    Owned(Vec<u8>),
    Pooled(crate::pool::PooledBuffer),
}

enum BodyOwner<'a> {
    Shared(&'a std::sync::Arc<Vec<u8>>),
    Pooled(&'a crate::pool::PooledBuffer),
}

struct BodySource<'a> {
    plaintext: &'a [u8],
    owner: BodyOwner<'a>,
}

impl BodySource<'_> {
    fn view(&self, slice: &[u8]) -> crate::message::Body {
        let base = self.plaintext.as_ptr() as usize;
        let start = slice.as_ptr() as usize;
        if start >= base && start + slice.len() <= base + self.plaintext.len() {
            let offset = start - base;
            let end = offset + slice.len();
            match self.owner {
                BodyOwner::Shared(buffer) => {
                    crate::message::Body::new(std::sync::Arc::clone(buffer), offset, end)
                }
                BodyOwner::Pooled(buffer) => crate::message::Body::pooled(buffer, offset, end),
            }
        } else {
            crate::message::Body::from_vec(slice.to_vec())
        }
    }
}

pub fn open_frame(
    auth_key: &AuthKey,
    payload: &[u8],
    plaintext: &mut Vec<u8>,
) -> Result<(), SessionError> {
    if payload.len() < AUTH_KEY_ID_BYTES + MESSAGE_KEY_BYTES + 32 {
        return Err(SessionError::Truncated);
    }
    if payload.len() % 4 != 0 {
        return Err(SessionError::InvalidLength);
    }
    if payload[..AUTH_KEY_ID_BYTES] != auth_key.id().to_le_bytes() {
        return Err(SessionError::WrongKey);
    }
    let msg_key: [u8; MESSAGE_KEY_BYTES] = payload
        [AUTH_KEY_ID_BYTES..AUTH_KEY_ID_BYTES + MESSAGE_KEY_BYTES]
        .try_into()
        .unwrap_or_default();
    let ciphertext = &payload[AUTH_KEY_ID_BYTES + MESSAGE_KEY_BYTES..];
    if ciphertext.len() % 16 != 0 {
        return Err(SessionError::InvalidLength);
    }
    plaintext.clear();
    plaintext.resize(ciphertext.len(), 0);
    let (aes_key, aes_iv) = message_keys(auth_key, &msg_key, SERVER_TO_CLIENT_OFFSET);
    IgeDecipher::new(&aes_key).decrypt_into(&aes_iv, ciphertext, plaintext)?;
    let digest = sha256_pair(
        &auth_key.as_bytes()[88 + SERVER_TO_CLIENT_OFFSET..120 + SERVER_TO_CLIENT_OFFSET],
        plaintext,
    );
    if !constant_time_eq(&digest[8..24], msg_key.as_slice()) {
        return Err(SessionError::InvalidMessageKey);
    }
    Ok(())
}
