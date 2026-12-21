use crate::{NetworkError, TcpTransport};
use mtcore_crypto::{CryptoError, RandomSource, RsaPublicKey, SystemRandom};
use mtcore_framing::{Item, Transport};
use mtcore_mtproto::{
    AuthKey, Handshake, HandshakeError, Incoming, Outcome, Session, SessionError, UnencryptedError,
    UnencryptedMessage,
};
use mtcore_types::{MemoryBudget, ResourceLimits};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PING: u32 = 0x7abe_77ec;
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
    Rpc { code: i32, message: String },
    Timeout,
    BadMessage { message_id: i64, code: i32 },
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
            Self::Rpc { code, message } => write!(formatter, "RPC error {code}: {message}"),
            Self::Timeout => formatter.write_str("timed out waiting for a response"),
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
}

#[derive(Debug)]
pub struct MtProtoClient {
    transport: TcpTransport,
    session: Session,
    auth_key: AuthKey,
    server_time: i32,
    clock_offset: i64,
    updates: VecDeque<Vec<u8>>,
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
        let mut transport = TcpTransport::connect(
            config.address,
            config.transport,
            config.limits,
            config.budget.clone(),
            config.timeout,
        )?;
        let clock = unix_time();
        let (mut handshake, body) = Handshake::start(
            config.server_keys.clone(),
            config.dc,
            config.test,
            &mut random,
        )?;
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
            closed: false,
        })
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
        let mut random = SystemRandom::new();
        let (payload, request_id) =
            self.session
                .encode_single(&request, true, self.now(), &mut random)?;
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
        let mut random = SystemRandom::new();
        let (payload, request_id) =
            self.session
                .encode_single(body, content_related, self.now(), &mut random)?;
        self.transport.send(&payload, &[], false)?;
        loop {
            for incoming in self.read_incoming()? {
                match incoming {
                    Incoming::RpcResult {
                        request_id: id,
                        body,
                    } if id == request_id => return Ok(body),
                    Incoming::RpcError {
                        request_id: id,
                        code,
                        message,
                    } if id == request_id => return Err(ClientError::Rpc { code, message }),
                    Incoming::Pong { ping_id, .. } => return Ok(ping_id.to_le_bytes().to_vec()),
                    other => self.consume(other)?,
                }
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
