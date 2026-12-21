use crate::config::{Config, ConfigError, parse_config};
use crate::{NetworkError, TcpTransport};
use mtcore_crypto::{CryptoError, RandomSource, RsaPublicKey, SeededRandom, SystemRandom};
use mtcore_framing::{Item, Transport};
use mtcore_mtproto::{
    AuthKey, DifferenceSummary, Handshake, HandshakeError, HandshakeMode, Incoming, Outcome,
    Session, SessionError, SessionState, UnencryptedError, UnencryptedMessage, UpdateError,
    UpdateState, check_password_request, get_difference_request, get_state_request, parse_state,
    send_code_request, sign_in_request, summarize_difference,
};
use mtcore_schema::Schema;
use mtcore_types::{MemoryBudget, ResourceLimits};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PING: u32 = 0x7abe_77ec;
const GET_CONFIG: u32 = 0xc4f9_186b;
const INVOKE_WITH_LAYER: u32 = 0xda9b_0d0d;
const INIT_CONNECTION: u32 = 0xc1cd_5ea9;
const PONG: u32 = 0x3477_73c5;
const MAX_QUEUED_UPDATES: usize = 64;

#[derive(Debug)]
pub enum ClientError {
    Network(NetworkError),
    Handshake(HandshakeError),
    Session(SessionError),
    Crypto(CryptoError),
    Unencrypted(UnencryptedError),
    Update(UpdateError),
    Config(ConfigError),
    Rpc { code: i32, message: String },
    Timeout,
    BadMessage { message_id: i64, code: i32 },
    Migration { dc: i32 },
    RetriesExhausted,
    Closed,
    Unsupported,
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Network(error) => write!(formatter, "network failure: {error}"),
            Self::Handshake(error) => write!(formatter, "handshake failure: {error}"),
            Self::Session(error) => write!(formatter, "session failure: {error}"),
            Self::Crypto(error) => write!(formatter, "cryptographic failure: {error}"),
            Self::Unencrypted(error) => write!(formatter, "unencrypted message failure: {error}"),
            Self::Update(error) => write!(formatter, "update handling failure: {error}"),
            Self::Config(error) => write!(formatter, "config parsing failure: {error}"),
            Self::Rpc { code, message } => write!(formatter, "RPC error {code}: {message}"),
            Self::Timeout => formatter.write_str("timed out waiting for a response"),
            Self::Migration { dc } => {
                write!(formatter, "the account must migrate to data center {dc}")
            }
            Self::RetriesExhausted => formatter.write_str("request retries were exhausted"),
            Self::BadMessage { message_id, code } => {
                write!(
                    formatter,
                    "server rejected message {message_id} with code {code}"
                )
            }
            Self::Closed => formatter.write_str("connection is closed"),
            Self::Unsupported => formatter.write_str("unsupported message"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<NetworkError> for ClientError {
    fn from(error: NetworkError) -> Self {
        Self::Network(error)
    }
}

impl From<HandshakeError> for ClientError {
    fn from(error: HandshakeError) -> Self {
        Self::Handshake(error)
    }
}

impl From<SessionError> for ClientError {
    fn from(error: SessionError) -> Self {
        Self::Session(error)
    }
}

impl From<CryptoError> for ClientError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl From<UnencryptedError> for ClientError {
    fn from(error: UnencryptedError) -> Self {
        Self::Unencrypted(error)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct InitConnection<'a> {
    pub layer: i32,
    pub api_id: i32,
    pub device_model: &'a str,
    pub system_version: &'a str,
    pub app_version: &'a str,
    pub system_lang_code: &'a str,
    pub lang_pack: &'a str,
    pub lang_code: &'a str,
}

#[derive(Debug, Clone)]
pub struct ResumeState {
    pub auth_key: AuthKey,
    pub session: SessionState,
    pub dc: i32,
    pub server_time: i32,
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub address: SocketAddr,
    pub dc: i32,
    pub test: bool,
    pub transport: Transport,
    pub limits: ResourceLimits,
    pub budget: MemoryBudget,
    pub timeout: Duration,
    pub server_keys: Vec<RsaPublicKey>,
    pub session_id: Option<i64>,
    pub obfuscate: bool,
    pub temporary_key_expiry: Option<i32>,
    pub max_attempts: u32,
    pub resume: Option<ResumeState>,
}

#[derive(Debug)]
pub struct MtProtoClient {
    transport: TcpTransport,
    session: Session,
    auth_key: AuthKey,
    server_time: i32,
    clock_offset: i64,
    updates: VecDeque<Vec<u8>>,
    random: SeededRandom,
    max_attempts: u32,
    dc: i32,
    mode: HandshakeMode,
    closed: bool,
}

fn unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

impl MtProtoClient {
    pub fn connect(config: ClientConfig) -> Result<Self, ClientError> {
        let mut random = SystemRandom::new();
        let mut transport = if config.obfuscate {
            TcpTransport::connect_obfuscated(
                config.address,
                config.transport,
                config.limits,
                config.budget.clone(),
                config.timeout,
                &mut random,
            )?
        } else {
            TcpTransport::connect(
                config.address,
                config.transport,
                config.limits,
                config.budget.clone(),
                config.timeout,
            )?
        };
        let max_attempts = config.max_attempts.max(1);
        if let Some(resume) = &config.resume {
            let session = Session::with_state(resume.auth_key.clone(), resume.session)?;
            return Ok(Self {
                transport,
                session,
                auth_key: resume.auth_key.clone(),
                server_time: resume.server_time,
                clock_offset: 0,
                updates: VecDeque::new(),
                random: SeededRandom::from_system()
                    .map_err(|_| ClientError::Crypto(CryptoError::Entropy))?,
                max_attempts,
                dc: resume.dc,
                mode: HandshakeMode::Permanent,
                closed: false,
            });
        }
        let clock = unix_time();
        let (mut handshake, body) = match config.temporary_key_expiry {
            Some(expires_in) => Handshake::start_temporary(
                config.server_keys.clone(),
                config.dc,
                config.test,
                expires_in,
                &mut random,
            )?,
            None => Handshake::start(
                config.server_keys.clone(),
                config.dc,
                config.test,
                &mut random,
            )?,
        };
        let request = UnencryptedMessage {
            msg_id: handshake.next_message_id(clock),
            body,
        };
        transport.send(&request.encode(), &[], false)?;
        let (auth_key, server_time) = loop {
            let frame = next_frame(&mut transport)?;
            let message = UnencryptedMessage::decode(&frame)?;
            match handshake.accept(&message.body, &mut random)? {
                Outcome::Reply(body) => {
                    let reply = UnencryptedMessage {
                        msg_id: handshake.next_message_id(clock),
                        body,
                    };
                    transport.send(&reply.encode(), &[], false)?;
                }
                Outcome::Complete => {
                    let auth_key = handshake.auth_key().ok_or(ClientError::Closed)?.clone();
                    let server_time = handshake.server_time().unwrap_or(0);
                    break (auth_key, server_time);
                }
            }
        };
        let salt = handshake.server_salt().ok_or(ClientError::Closed)?;
        let session_id = match config.session_id {
            Some(value) if value != 0 => value,
            _ => {
                let mut bytes = [0u8; 8];
                random.fill(&mut bytes)?;
                let value = i64::from_le_bytes(bytes);
                if value == 0 { 1 } else { value }
            }
        };
        let session = Session::new(auth_key.clone(), session_id, salt)?;
        let clock_offset = i64::from(server_time) - clock;
        Ok(Self {
            transport,
            session,
            auth_key,
            server_time,
            clock_offset,
            updates: VecDeque::new(),
            random: SeededRandom::from_system()
                .map_err(|_| ClientError::Crypto(CryptoError::Entropy))?,
            max_attempts,
            dc: config.dc,
            mode: handshake.mode(),
            closed: false,
        })
    }

    pub fn mode(&self) -> HandshakeMode {
        self.mode
    }

    pub fn dc(&self) -> i32 {
        self.dc
    }

    pub fn resume_state(&self) -> ResumeState {
        ResumeState {
            auth_key: self.auth_key.clone(),
            session: self.session.state(),
            dc: self.dc,
            server_time: self.server_time,
        }
    }

    pub fn save(&self, secret: &[u8]) -> Result<Vec<u8>, ClientError> {
        let stored = crate::store::StoredSession {
            auth_key: self.auth_key.clone(),
            session: self.session.state(),
            dc: self.dc,
            server_time: self.server_time,
        };
        let mut random = SystemRandom::new();
        crate::store::seal(secret, &stored, &mut random)
            .map_err(|_| ClientError::Crypto(CryptoError::Entropy))
    }

    pub fn auth_key(&self) -> &AuthKey {
        &self.auth_key
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    pub fn server_time(&self) -> i32 {
        self.server_time
    }

    pub fn clock_offset(&self) -> i64 {
        self.clock_offset
    }

    pub fn session_salt(&self) -> i64 {
        self.session.salt()
    }

    pub fn next_update(&mut self) -> Option<Vec<u8>> {
        self.updates.pop_front()
    }

    pub fn invoke(&mut self, body: &[u8]) -> Result<Vec<u8>, ClientError> {
        self.round_trip(body, true)
    }

    pub fn request_update_state(&mut self) -> Result<UpdateState, ClientError> {
        let response = self.invoke(&get_state_request())?;
        parse_state(&response).map_err(|_| ClientError::Unsupported)
    }

    pub fn request_difference(&mut self, state: &UpdateState) -> Result<Vec<u8>, ClientError> {
        let request = get_difference_request(state).map_err(|_| ClientError::Unsupported)?;
        self.invoke(&request)
    }

    pub fn request_difference_summary(
        &mut self,
        state: &UpdateState,
    ) -> Result<DifferenceSummary, ClientError> {
        let response = self.request_difference(state)?;
        let schema = Schema::embedded().map_err(|error| ClientError::Update(error.into()))?;
        summarize_difference(schema, &response).map_err(ClientError::Update)
    }

    pub fn get_config(&mut self, init: &InitConnection<'_>) -> Result<Config, ClientError> {
        let response = self.invoke_api(&GET_CONFIG.to_le_bytes(), init)?;
        parse_config(&response).map_err(ClientError::Config)
    }

    pub fn send_code(
        &mut self,
        phone_number: &str,
        api_id: i32,
        api_hash: &str,
        init: &InitConnection<'_>,
    ) -> Result<Vec<u8>, ClientError> {
        let request = send_code_request(phone_number, api_id, api_hash)
            .map_err(|_| ClientError::Unsupported)?;
        self.invoke_api(&request, init)
    }

    pub fn sign_in(
        &mut self,
        phone_number: &str,
        phone_code_hash: &str,
        code: Option<&str>,
        email_verification: Option<&str>,
        init: &InitConnection<'_>,
    ) -> Result<Vec<u8>, ClientError> {
        let request = sign_in_request(phone_number, phone_code_hash, code, email_verification)
            .map_err(|_| ClientError::Unsupported)?;
        self.invoke_api(&request, init)
    }

    pub fn check_password(
        &mut self,
        srp_id: i64,
        public: &[u8; 256],
        proof: &[u8; 32],
        init: &InitConnection<'_>,
    ) -> Result<Vec<u8>, ClientError> {
        let request =
            check_password_request(srp_id, public, proof).map_err(|_| ClientError::Unsupported)?;
        self.invoke_api(&request, init)
    }

    pub fn invoke_api(
        &mut self,
        query: &[u8],
        init: &InitConnection<'_>,
    ) -> Result<Vec<u8>, ClientError> {
        let limit = 512usize.saturating_add(query.len());
        let mut writer = mtcore_tl::TlWriter::new(limit);
        writer
            .write_u32(INVOKE_WITH_LAYER)
            .and_then(|()| writer.write_i32(init.layer))
            .and_then(|()| writer.write_u32(INIT_CONNECTION))
            .and_then(|()| writer.write_i32(init.api_id))
            .and_then(|()| writer.write_str(init.device_model))
            .and_then(|()| writer.write_str(init.system_version))
            .and_then(|()| writer.write_str(init.app_version))
            .and_then(|()| writer.write_str(init.system_lang_code))
            .and_then(|()| writer.write_str(init.lang_pack))
            .and_then(|()| writer.write_str(init.lang_code))
            .and_then(|()| writer.write_raw(query))
            .map_err(|error| ClientError::Session(SessionError::Encoding(error)))?;
        let body = writer.into_vec();
        self.round_trip(&body, true)
    }

    pub fn ping(&mut self, ping_id: i64) -> Result<i64, ClientError> {
        let mut request = Vec::with_capacity(12);
        request.extend_from_slice(&PING.to_le_bytes());
        request.extend_from_slice(&ping_id.to_le_bytes());
        let response = self.round_trip(&request, false)?;
        if response.len() != 8 {
            return Err(ClientError::Unsupported);
        }
        Ok(i64::from_le_bytes(
            response[..8].try_into().unwrap_or_default(),
        ))
    }

    pub fn get_future_salts(
        &mut self,
        count: i32,
    ) -> Result<Vec<mtcore_mtproto::FutureSalt>, ClientError> {
        let mut request = Vec::with_capacity(8);
        request.extend_from_slice(&0xb921_bd04u32.to_le_bytes());
        request.extend_from_slice(&count.to_le_bytes());
        let (payload, request_id) =
            self.session
                .encode_single(&request, true, self.now(), &mut self.random)?;
        self.transport.send(&payload, &[], false)?;
        loop {
            for incoming in self.read_incoming()? {
                match incoming {
                    Incoming::FutureSalts {
                        request_id: id,
                        salts,
                        ..
                    } if id == request_id => return Ok(salts),
                    other => self.consume(other)?,
                }
            }
        }
    }

    fn round_trip(&mut self, body: &[u8], content_related: bool) -> Result<Vec<u8>, ClientError> {
        if self.closed {
            return Err(ClientError::Closed);
        }
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let (payload, request_id) =
                self.session
                    .encode_single(body, content_related, self.now(), &mut self.random)?;
            self.transport.send(&payload, &[], false)?;
            let mut resend = false;
            loop {
                let incoming = match self.read_incoming() {
                    Ok(items) => items,
                    Err(ClientError::Timeout) => {
                        resend = true;
                        break;
                    }
                    Err(error) => return Err(error),
                };
                for item in incoming {
                    match item {
                        Incoming::RpcResult {
                            request_id: id,
                            body,
                        } if id == request_id => return Ok(body),
                        Incoming::RpcError {
                            request_id: id,
                            code,
                            message,
                        } if id == request_id => {
                            if let Some(dc) = migration_target(&message) {
                                return Err(ClientError::Migration { dc });
                            }
                            return Err(ClientError::Rpc { code, message });
                        }
                        Incoming::BadMessage {
                            bad_message_id,
                            error_code,
                        } if bad_message_id == request_id => {
                            match error_code {
                                16 => self.clock_offset = self.clock_offset.saturating_add(1),
                                17 => self.clock_offset = self.clock_offset.saturating_sub(1),
                                _ => {}
                            }
                            resend = true;
                        }
                        Incoming::BadServerSalt {
                            bad_message_id,
                            new_salt,
                            ..
                        } if bad_message_id == request_id => {
                            self.session.set_salt(new_salt);
                            resend = true;
                        }
                        Incoming::Pong { ping_id, .. } => {
                            return Ok(ping_id.to_le_bytes().to_vec());
                        }
                        other => self.consume(other)?,
                    }
                }
                if resend {
                    break;
                }
            }
            if !resend {
                continue;
            }
            if attempt >= self.max_attempts {
                return Err(ClientError::RetriesExhausted);
            }
        }
    }

    fn now(&self) -> i64 {
        unix_time().saturating_add(self.clock_offset)
    }

    fn consume(&mut self, incoming: Incoming) -> Result<(), ClientError> {
        match incoming {
            Incoming::Update { body } => {
                if self.updates.len() == MAX_QUEUED_UPDATES {
                    self.updates.pop_front();
                }
                self.updates.push_back(body);
                Ok(())
            }
            Incoming::Ping {
                ping_id,
                message_id,
            } => self.send_pong(ping_id, message_id),
            Incoming::Compressed { .. } => Err(ClientError::Unsupported),
            Incoming::BadMessage {
                bad_message_id,
                error_code,
            } => Err(ClientError::BadMessage {
                message_id: bad_message_id,
                code: error_code,
            }),
            _ => Ok(()),
        }
    }

    fn send_pong(&mut self, ping_id: i64, message_id: i64) -> Result<(), ClientError> {
        let mut body = Vec::with_capacity(20);
        body.extend_from_slice(&PONG.to_le_bytes());
        body.extend_from_slice(&message_id.to_le_bytes());
        body.extend_from_slice(&ping_id.to_le_bytes());
        let mut random = SystemRandom::new();
        let payload = self.session.encode(
            &[mtcore_mtproto::Message::new(&body, false)],
            self.now(),
            &mut random,
        )?;
        self.transport.send(&payload, &[], false)?;
        Ok(())
    }

    fn read_incoming(&mut self) -> Result<Vec<Incoming>, ClientError> {
        loop {
            let frame = next_frame(&mut self.transport)?;
            let incoming = self.session.decode(&frame)?;
            if !incoming.is_empty() {
                return Ok(incoming);
            }
        }
    }

    pub fn close(&mut self) -> Result<(), ClientError> {
        self.closed = true;
        self.transport.close().map_err(NetworkError::Io)?;
        Ok(())
    }
}

pub fn migration_target(message: &str) -> Option<i32> {
    for prefix in ["PHONE_MIGRATE_", "NETWORK_MIGRATE_", "FILE_MIGRATE_"] {
        if let Some(value) = message.strip_prefix(prefix) {
            return value.trim().parse::<i32>().ok();
        }
    }
    None
}

fn next_frame(transport: &mut TcpTransport) -> Result<Vec<u8>, ClientError> {
    loop {
        let mut frame = None;
        while transport.process_next(|item| {
            if let Item::Frame(data) = item {
                if frame.is_none() {
                    frame = Some(data.to_vec());
                }
            }
        })? {
            if frame.is_some() {
                break;
            }
        }
        if let Some(frame) = frame {
            return Ok(frame);
        }
        match transport.read_more() {
            Ok(_) => {}
            Err(NetworkError::Io(error))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                return Err(ClientError::Timeout);
            }
            Err(error) => return Err(ClientError::Network(error)),
        }
    }
}
