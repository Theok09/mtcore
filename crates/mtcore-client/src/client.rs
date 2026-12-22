use crate::config::{ClientConfig, ResumeState};
use crate::dc::{Config, ConfigError, parse_config};
use crate::login::{check_password_request, send_code_request, sign_in_request};
use crate::rpc::{InitConnection, migration_target, wrap_query};
use crate::scheduler::{FloodWait, RetryScheduler};
use crate::updates::{
    DifferenceSummary, UpdateError, UpdateQueue, UpdateState, get_difference_request,
    get_state_request, parse_state, summarize_difference,
};
use mtcore_crypto::{CryptoError, RandomSource, SeededRandom, SystemRandom};
use mtcore_framing::Item;
use mtcore_network::{NetworkError, TcpTransport};
use mtcore_protocol::{
    AuthKey, HandshakeError, HandshakeMode, Incoming, MessageStatus, SessionError, StateInfo,
    UnencryptedError, flood_wait_seconds, msg_resend_req, msgs_state_req, parse_state_info,
};
use mtcore_protocol::{Engine as ProtocolEngine, EngineError};
use mtcore_schema::Schema;
use mtcore_storage::{StoredSession, seal};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PING: u32 = 0x7abe_77ec;
const GET_CONFIG: u32 = mtcore_protocol::generated::ids::HELP_GET_CONFIG;
const PONG: u32 = 0x3477_73c5;

pub(crate) enum Recovery {
    Resend,
    Wait,
}

#[derive(Debug)]
pub enum ClientError {
    Network(NetworkError),
    Handshake(HandshakeError),
    Session(SessionError),
    Crypto(CryptoError),
    Unencrypted(UnencryptedError),
    Engine(EngineError),
    Bind(crate::binding::BindError),
    Update(UpdateError),
    Config(ConfigError),
    Rpc { code: i32, message: String },
    FloodWait { seconds: i64 },
    Timeout,
    BadMessage { message_id: i64, code: i32 },
    Migration { dc: i32 },
    RetriesExhausted,
    Unconfirmed { message_id: i64 },
    DeadlineExceeded,
    Cancelled,
    OutOfMemory,
    Overloaded,
    Aborted { reason: String },
    Closed,
    Unsupported,
}

impl std::fmt::Debug for MtProtoClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MtProtoClient")
            .field("dc", &self.dc)
            .field("closed", &self.closed)
            .finish()
    }
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Network(error) => write!(formatter, "network failure: {error}"),
            Self::Handshake(error) => write!(formatter, "handshake failure: {error}"),
            Self::Session(error) => write!(formatter, "session failure: {error}"),
            Self::Crypto(error) => write!(formatter, "cryptographic failure: {error}"),
            Self::Unencrypted(error) => write!(formatter, "unencrypted message failure: {error}"),
            Self::Engine(error) => write!(formatter, "protocol engine failure: {error}"),
            Self::Bind(error) => write!(formatter, "temporary key binding failure: {error}"),
            Self::Update(error) => write!(formatter, "update handling failure: {error}"),
            Self::Config(error) => write!(formatter, "config parsing failure: {error}"),
            Self::Rpc { code, message } => write!(formatter, "RPC error {code}: {message}"),
            Self::FloodWait { seconds } => {
                write!(formatter, "the server asked for a {seconds} second wait")
            }
            Self::Timeout => formatter.write_str("timed out waiting for a response"),
            Self::Migration { dc } => {
                write!(formatter, "the account must migrate to data center {dc}")
            }
            Self::RetriesExhausted => formatter.write_str("request retries were exhausted"),
            Self::DeadlineExceeded => {
                formatter.write_str("the request did not finish within its deadline")
            }
            Self::Cancelled => formatter.write_str("the request was cancelled"),
            Self::OutOfMemory => formatter.write_str(
                "the memory budget cannot hold the frame, the caller must free capacity",
            ),
            Self::Unconfirmed { message_id } => write!(
                formatter,
                "the server never confirmed whether it received message {message_id}"
            ),
            Self::Overloaded => {
                formatter.write_str("too many requests in flight, the caller must wait")
            }
            Self::Aborted { reason } => write!(formatter, "connection aborted: {reason}"),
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

impl From<crate::binding::BindError> for ClientError {
    fn from(error: crate::binding::BindError) -> Self {
        Self::Bind(error)
    }
}

impl From<EngineError> for ClientError {
    fn from(error: EngineError) -> Self {
        Self::Engine(error)
    }
}

pub struct MtProtoClient {
    transport: Box<dyn mtcore_network::Link>,
    clock: crate::clock::SharedClock,
    config: ClientConfig,
    engine: ProtocolEngine,
    server_time: i32,
    clock_offset: i64,
    updates: UpdateQueue,
    random: SeededRandom,
    max_attempts: u32,
    max_flood_wait: Duration,
    call_deadline: Option<Duration>,
    dc: i32,
    closed: bool,
    frame: Vec<u8>,
    incoming: Vec<Incoming>,
    deferred: Vec<Incoming>,
    link_factory: Option<Box<dyn FnMut() -> Box<dyn mtcore_network::Link> + Send>>,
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
        let max_attempts = config.max_attempts.max(1);
        let clock = unix_time();
        let mode = match config.temporary_key_expiry {
            Some(expires_in) => HandshakeMode::Temporary { expires_in },
            None => HandshakeMode::Permanent,
        };
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let mut transport: Box<dyn mtcore_network::Link> =
                Box::new(open_transport(&config, &mut random)?);
            let mut engine = ProtocolEngine::new(
                config.limits,
                &config.budget,
                config.server_keys.clone(),
                config.dc,
                config.test,
            );
            if let Some(resume) = &config.resume {
                engine.resume(resume.auth_key.clone(), resume.session)?;
                return Ok(Self {
                    transport,
                    clock: crate::clock::system(),
                    config: config.clone(),
                    engine,
                    server_time: resume.server_time,
                    clock_offset: i64::from(resume.server_time) - unix_time(),
                    updates: UpdateQueue::default(),
                    random: SeededRandom::from_system()
                        .map_err(|_| ClientError::Crypto(CryptoError::Entropy))?,
                    max_attempts,
                    max_flood_wait: config.max_flood_wait,
                    call_deadline: None,
                    dc: resume.dc,
                    closed: false,
                    frame: Vec::new(),
                    incoming: Vec::new(),
                    deferred: Vec::new(),
                    link_factory: None,
                });
            }
            match begin_and_accept(&mut engine, &mut transport, mode, clock, &mut random) {
                Ok(()) => {}
                Err(error) if unsafe_parameters(&error) && attempt < max_attempts => {
                    let _ = transport.close();
                    continue;
                }
                Err(error) => return Err(error),
            }
            let session_id = match config.session_id {
                Some(value) if value != 0 => value,
                _ => {
                    let mut bytes = [0u8; 8];
                    random.fill(&mut bytes)?;
                    let value = i64::from_le_bytes(bytes);
                    if value == 0 { 1 } else { value }
                }
            };
            engine.establish(session_id, &mut random)?;
            engine.set_buffer_pool(std::sync::Arc::new(mtcore_protocol::BufferPool::new(
                config.budget.limit().clamp(4096, 64 * 1024),
                64,
            )));
            let server_time = engine.server_time().unwrap_or(0);
            let clock_offset = i64::from(server_time) - clock;
            return Ok(Self {
                transport,
                clock: crate::clock::system(),
                config: config.clone(),
                engine,
                server_time,
                clock_offset,
                updates: UpdateQueue::default(),
                random: SeededRandom::from_system()
                    .map_err(|_| ClientError::Crypto(CryptoError::Entropy))?,
                max_attempts,
                max_flood_wait: config.max_flood_wait,
                call_deadline: None,
                dc: config.dc,
                closed: false,
                frame: Vec::new(),
                incoming: Vec::new(),
                deferred: Vec::new(),
                link_factory: None,
            });
        }
    }

    pub fn mode(&self) -> HandshakeMode {
        self.engine.mode()
    }

    pub fn connection_state(&self) -> mtcore_protocol::lifecycle::State {
        self.engine.connection_state()
    }

    pub fn dc(&self) -> i32 {
        self.dc
    }

    #[doc(hidden)]
    pub fn swap_clock(&mut self, clock: crate::clock::SharedClock) {
        self.clock = clock;
    }

    pub fn clock(&self) -> &crate::clock::SharedClock {
        &self.clock
    }

    #[doc(hidden)]
    pub fn swap_link(&mut self, link: Box<dyn mtcore_network::Link>) {
        self.transport = link;
    }

    #[doc(hidden)]
    pub fn link_is_closed(&self) -> bool {
        self.transport.is_closed()
    }

    pub fn set_link_factory(
        &mut self,
        factory: Box<dyn FnMut() -> Box<dyn mtcore_network::Link> + Send>,
    ) {
        self.link_factory = Some(factory);
    }

    pub(crate) fn reconnect(&mut self) -> Result<(), ClientError> {
        let state = self.resume_state();
        let retained = self.engine.retained_bodies();
        let mut random = SystemRandom::new();
        let transport: Box<dyn mtcore_network::Link> = match self.link_factory.as_mut() {
            Some(factory) => factory(),
            None => Box::new(open_transport(&self.config, &mut random)?),
        };
        let mut engine = ProtocolEngine::new(
            self.config.limits,
            &self.config.budget,
            self.config.server_keys.clone(),
            self.config.dc,
            self.config.test,
        );
        engine.resume(state.auth_key, state.session)?;
        engine.restore_bodies(retained);
        self.transport = transport;
        self.engine = engine;
        Ok(())
    }

    pub(crate) fn confirm(&mut self, request_id: i64) -> Result<Recovery, ClientError> {
        self.engine.expire(request_id);
        let status = self
            .query_message_state(&[request_id])
            .ok()
            .and_then(|info| info.statuses.first().copied());
        match status {
            Some(byte) if MessageStatus::needs_resend(byte) => Ok(Recovery::Resend),
            Some(byte) if MessageStatus::confirmed(byte) => Ok(Recovery::Wait),
            _ => Err(ClientError::Unconfirmed {
                message_id: request_id,
            }),
        }
    }

    pub fn resume_state(&self) -> ResumeState {
        ResumeState {
            auth_key: self
                .engine
                .auth_key()
                .cloned()
                .unwrap_or(AuthKey::new([0; 256])),
            session: self
                .engine
                .session()
                .map(|session| session.state())
                .unwrap_or_default(),
            dc: self.dc,
            server_time: self.server_time,
        }
    }

    pub fn save(&self, secret: &[u8]) -> Result<Vec<u8>, ClientError> {
        let stored = StoredSession {
            auth_key: self.engine.auth_key().cloned().ok_or(ClientError::Closed)?,
            session: self
                .engine
                .session()
                .map(|session| session.state())
                .unwrap_or_default(),
            dc: self.dc,
            server_time: self.server_time,
        };
        let mut random = SystemRandom::new();
        seal(secret, &stored, &mut random).map_err(|_| ClientError::Crypto(CryptoError::Entropy))
    }

    pub fn auth_key(&self) -> Result<&AuthKey, ClientError> {
        self.engine.auth_key().ok_or(ClientError::Closed)
    }

    pub fn set_call_deadline(&mut self, deadline: Option<Duration>) {
        self.call_deadline = deadline;
    }

    pub fn set_outbox_limit(&mut self, limit: usize) {
        self.engine.set_outbox_limit(limit);
    }

    pub fn session(&self) -> Result<&mtcore_protocol::Session, ClientError> {
        self.engine.session().ok_or(ClientError::Closed)
    }

    pub fn server_time(&self) -> i32 {
        self.server_time
    }

    pub fn clock_offset(&self) -> i64 {
        self.clock_offset
    }

    pub fn session_salt(&self) -> i64 {
        self.engine
            .session()
            .map(|session| session.salt())
            .unwrap_or_default()
    }

    pub fn next_update(&mut self) -> Option<Vec<u8>> {
        self.updates.pop()
    }

    pub fn dropped_updates(&self) -> u64 {
        self.updates.dropped()
    }

    pub fn invoke(&mut self, body: &[u8]) -> Result<Vec<u8>, ClientError> {
        if let Some(deadline) = self.call_deadline {
            if deadline.is_zero() {
                return Err(ClientError::DeadlineExceeded);
            }
            self.set_read_timeout(self.config.timeout.min(deadline))?;
        }
        let result = self.round_trip(None, true, Some(body));
        if self.call_deadline.is_some() {
            self.set_read_timeout(self.config.timeout)?;
        }
        result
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

    pub fn query_message_state(&mut self, ids: &[i64]) -> Result<StateInfo, ClientError> {
        let request = msgs_state_req(ids).map_err(|_| ClientError::Unsupported)?;
        let (payload, request_id) =
            self.engine
                .encode(&request, false, self.now(), &mut self.random)?;
        self.transport.send(&payload, &[], false)?;
        let deadline = self.clock.now() + Duration::from_secs(5);
        loop {
            if self.clock.now() >= deadline {
                return Err(ClientError::Timeout);
            }
            let incoming = self.read_incoming()?;
            for item in incoming {
                match item {
                    Incoming::StateInfo {
                        request_id: id,
                        statuses,
                    } if id == request_id => {
                        return Ok(StateInfo {
                            request_id: id,
                            statuses,
                        });
                    }
                    other @ (Incoming::RpcResult { .. }
                    | Incoming::RpcError { .. }
                    | Incoming::Update { .. }
                    | Incoming::Unsupported { .. }) => self.deferred.push(other),
                    other => self.dispatch_service(other)?,
                }
            }
        }
    }

    pub fn request_resend(&mut self, ids: &[i64]) -> Result<(), ClientError> {
        let request = msg_resend_req(ids).map_err(|_| ClientError::Unsupported)?;
        let (payload, _) = self
            .engine
            .encode(&request, false, self.now(), &mut self.random)?;
        self.transport.send(&payload, &[], false)?;
        Ok(())
    }

    pub fn parse_state_info(&self, body: &[u8]) -> Result<StateInfo, ClientError> {
        parse_state_info(body).map_err(|_| ClientError::Unsupported)
    }

    pub fn invoke_batch(
        &mut self,
        queries: &[&[u8]],
        init: &InitConnection<'_>,
    ) -> Result<Vec<Vec<u8>>, ClientError> {
        if queries.is_empty() {
            return Ok(Vec::new());
        }
        if self.closed {
            return Err(ClientError::Closed);
        }
        let bodies = queries
            .iter()
            .map(|query| wrap_query(init, query))
            .collect::<Result<Vec<_>, _>>()?;
        let messages = bodies
            .iter()
            .map(|body| mtcore_protocol::Message::new(body, true))
            .collect::<Vec<_>>();
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let (payload, ids) =
                self.engine
                    .encode_batch(&messages, self.now(), &mut self.random)?;
            self.transport.send(&payload, &[], false)?;
            let mut results: Vec<Option<Vec<u8>>> = vec![None; ids.len()];
            let mut remaining = ids.len();
            let timed_out = loop {
                let incoming = match self.read_incoming() {
                    Ok(items) => items,
                    Err(ClientError::Timeout) => break true,
                    Err(error) => return Err(error),
                };
                for item in incoming {
                    match item {
                        Incoming::RpcResult { request_id, body } => {
                            if let Some(index) = ids.iter().position(|id| *id == request_id)
                                && results[index].is_none()
                            {
                                results[index] = Some(body.to_vec());
                                remaining -= 1;
                            }
                        }
                        Incoming::RpcError {
                            request_id,
                            code,
                            message,
                        } if ids.contains(&request_id) => {
                            if let Some(dc) = migration_target(&message) {
                                return Err(ClientError::Migration { dc });
                            }
                            return Err(ClientError::Rpc { code, message });
                        }
                        other => self.dispatch_service(other)?,
                    }
                }
                if remaining == 0 {
                    return results
                        .into_iter()
                        .map(|value| value.ok_or(ClientError::Closed))
                        .collect();
                }
            };
            if timed_out {
                for msg_id in &ids {
                    self.engine.expire(*msg_id);
                }
                if attempt >= self.max_attempts {
                    return Err(ClientError::RetriesExhausted);
                }
            }
        }
    }

    pub fn bind_temporary_key(
        &mut self,
        permanent_key: &AuthKey,
        expires_in: i32,
        init: &InitConnection<'_>,
    ) -> Result<(), ClientError> {
        let auth_key = self.engine.auth_key().ok_or(ClientError::Closed)?.clone();
        let session_id = self
            .engine
            .session()
            .map(|session| session.session_id())
            .ok_or(ClientError::Closed)?;
        let expires_at = self.now() as i32 + expires_in;
        let request = crate::binding::build_bind_request(
            &auth_key,
            permanent_key,
            session_id,
            expires_at,
            self.now() << 32 | 1,
            &mut self.random,
        )
        .map_err(ClientError::Bind)?;
        let query = crate::binding::wrap_bind_query(init, &request).map_err(ClientError::Bind)?;
        let response = self.invoke_api(&query, init)?;
        if response.len() != 4
            || u32::from_le_bytes(response[..4].try_into().unwrap_or_default()) != 0x9972_75b5
        {
            return Err(ClientError::Unsupported);
        }
        Ok(())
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
        let body = wrap_query(init, query)?;
        self.round_trip(Some(body), true, None)
    }

    pub fn ping(&mut self, ping_id: i64) -> Result<i64, ClientError> {
        let mut request = Vec::with_capacity(12);
        request.extend_from_slice(&PING.to_le_bytes());
        request.extend_from_slice(&ping_id.to_le_bytes());
        let response = self.round_trip(Some(request), false, None)?;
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
    ) -> Result<Vec<mtcore_protocol::FutureSalt>, ClientError> {
        let mut request = Vec::with_capacity(8);
        request.extend_from_slice(&0xb921_bd04u32.to_le_bytes());
        request.extend_from_slice(&count.to_le_bytes());
        let (payload, request_id) =
            self.engine
                .encode(&request, true, self.now(), &mut self.random)?;
        self.transport.send(&payload, &[], false)?;
        loop {
            for incoming in self.read_incoming()? {
                match incoming {
                    Incoming::FutureSalts {
                        request_id: id,
                        salts,
                        ..
                    } if id == request_id => return Ok(salts),
                    other => self.dispatch_service(other)?,
                }
            }
        }
    }

    fn round_trip(
        &mut self,
        mut owned: Option<Vec<u8>>,
        content_related: bool,
        borrowed: Option<&[u8]>,
    ) -> Result<Vec<u8>, ClientError> {
        if self.closed {
            return Err(ClientError::Closed);
        }
        let mut scheduler = RetryScheduler::new(self.max_attempts);
        let mut flood = FloodWait::default();
        let mut pause = None;
        let mut request_id = 0i64;
        let mut reuse_id = false;
        let mut wait_only = false;
        let mut reconnected = false;
        let started = self.clock.now();
        loop {
            if let Some(deadline) = self.call_deadline {
                if started.elapsed() > deadline {
                    return Err(ClientError::DeadlineExceeded);
                }
            }
            scheduler.begin_attempt();
            if let Some(duration) = pause.take() {
                self.clock.sleep(duration);
            }
            if wait_only {
                wait_only = false;
                let mut incoming = self.take_incoming();
                match self.read_incoming_into(&mut incoming) {
                    Ok(()) => {}
                    Err(ClientError::Timeout) => {
                        self.restore_incoming(incoming);
                        if self
                            .call_deadline
                            .is_some_and(|deadline| started.elapsed() >= deadline)
                        {
                            return Err(ClientError::DeadlineExceeded);
                        }
                        if !scheduler.can_retry() {
                            if request_id != 0 {
                                return Err(ClientError::Unconfirmed {
                                    message_id: request_id,
                                });
                            }
                            return Err(ClientError::RetriesExhausted);
                        }
                        wait_only = true;
                        continue;
                    }
                    Err(error) => return Err(error),
                }
                for item in incoming.drain(..) {
                    match item {
                        Incoming::RpcResult {
                            request_id: id,
                            body,
                        } if id == request_id => return Ok(body.to_vec()),
                        other => self.dispatch_service(other)?,
                    }
                }
                self.restore_incoming(incoming);
                continue;
            }
            let shifted = self.now_with_shift(scheduler.clock_shift());
            let mut resend = false;
            let reused = if reuse_id {
                self.engine.resend(request_id, &mut self.random)?
            } else {
                None
            };
            match reused {
                Some(payload) => {
                    self.transport.send(&payload, &[], false)?;
                }
                None => {
                    let id = self.encode_body(
                        &mut owned,
                        borrowed,
                        request_id,
                        content_related,
                        shifted,
                    )?;
                    request_id = id;
                    let frame = std::mem::take(&mut self.frame);
                    let outcome = self.transport.send(&frame, &[], false);
                    self.frame = frame;
                    if let Err(error) = outcome {
                        if reconnected {
                            return Err(ClientError::Network(error));
                        }
                        reconnected = true;
                        self.reconnect()?;
                        match self.confirm(request_id) {
                            Ok(Recovery::Resend) => {
                                reuse_id = false;
                                resend = true;
                            }
                            Ok(Recovery::Wait) => {
                                wait_only = true;
                                resend = true;
                            }
                            Err(error) => return Err(error),
                        }
                        if resend {
                            continue;
                        }
                    }
                }
            }
            reuse_id = false;
            loop {
                let mut incoming = self.take_incoming();
                let read = self.read_incoming_into(&mut incoming);
                let incoming = match read {
                    Ok(()) => incoming,
                    Err(ClientError::Timeout) => {
                        self.restore_incoming(incoming);
                        if self
                            .call_deadline
                            .is_some_and(|deadline| started.elapsed() >= deadline)
                        {
                            return Err(ClientError::DeadlineExceeded);
                        }
                        self.engine.expire(request_id);
                        let status = self
                            .query_message_state(&[request_id])
                            .ok()
                            .and_then(|info| info.statuses.first().copied());
                        match status {
                            Some(byte) if MessageStatus::needs_resend(byte) => {
                                reuse_id = false;
                            }
                            Some(byte) if MessageStatus::confirmed(byte) => {
                                wait_only = true;
                            }
                            _ => {
                                if !scheduler.can_retry() {
                                    return Err(ClientError::Unconfirmed {
                                        message_id: request_id,
                                    });
                                }
                                wait_only = true;
                            }
                        }
                        resend = true;
                        break;
                    }
                    Err(error) if matches!(error, ClientError::Network(_)) && !reconnected => {
                        reconnected = true;
                        self.restore_incoming(incoming);
                        self.reconnect()?;
                        match self.confirm(request_id) {
                            Ok(Recovery::Resend) => {
                                reuse_id = false;
                            }
                            Ok(Recovery::Wait) => {
                                wait_only = true;
                            }
                            Err(error) => return Err(error),
                        }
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
                        } if id == request_id => return Ok(body.to_vec()),
                        Incoming::RpcError {
                            request_id: id,
                            code,
                            message,
                        } if id == request_id => {
                            if let Some(dc) = migration_target(&message) {
                                return Err(ClientError::Migration { dc });
                            }
                            if let Some(seconds) = flood_wait_seconds(&message) {
                                if !flood.on_error(seconds)
                                    || Duration::from_secs(seconds as u64) > self.max_flood_wait
                                {
                                    return Err(ClientError::FloodWait { seconds });
                                }
                                scheduler.exempt();
                                pause = flood.duration();
                                resend = true;
                                reuse_id = true;
                                break;
                            }
                            return Err(ClientError::Rpc { code, message });
                        }
                        Incoming::BadMessage {
                            bad_message_id,
                            error_code,
                        } if bad_message_id == request_id => {
                            scheduler.on_bad_message(error_code);
                            self.engine.expire(request_id);
                            resend = true;
                        }
                        Incoming::BadServerSalt {
                            bad_message_id,
                            new_salt,
                            ..
                        } if bad_message_id == request_id => {
                            self.engine.set_salt(new_salt)?;
                            resend = true;
                            reuse_id = true;
                        }
                        Incoming::Pong { ping_id, .. } => {
                            return Ok(ping_id.to_le_bytes().to_vec());
                        }
                        other => self.dispatch_service(other)?,
                    }
                }
                if resend {
                    break;
                }
            }
            if resend && pause.is_none() {
                let delay = scheduler.backoff();
                if let Some(deadline) = self.call_deadline {
                    if started.elapsed().saturating_add(delay) > deadline {
                        return Err(ClientError::DeadlineExceeded);
                    }
                }
                self.clock.sleep(delay);
            }
            if !resend && !wait_only {
                continue;
            }
            if !wait_only && !scheduler.can_retry() {
                if request_id != 0 {
                    return Err(ClientError::Unconfirmed {
                        message_id: request_id,
                    });
                }
                return Err(ClientError::RetriesExhausted);
            }
        }
    }

    pub(crate) fn now(&self) -> i64 {
        unix_time().saturating_add(self.clock_offset)
    }

    pub(crate) fn encode(
        &mut self,
        body: &[u8],
        content_related: bool,
        at: i64,
    ) -> Result<(Vec<u8>, i64), ClientError> {
        self.engine
            .encode(body, content_related, at, &mut self.random)
            .map_err(ClientError::Engine)
    }

    pub(crate) fn encode_container(
        &mut self,
        bodies: &[(Vec<u8>, bool)],
        at: i64,
    ) -> Result<(Vec<u8>, Vec<i64>), ClientError> {
        let messages: Vec<mtcore_protocol::Message<'_>> = bodies
            .iter()
            .map(|(body, content_related)| mtcore_protocol::Message::new(body, *content_related))
            .collect();
        self.engine
            .encode_batch(&messages, at, &mut self.random)
            .map_err(ClientError::Engine)
    }

    pub(crate) fn body_of(&self, request_id: i64) -> Option<Vec<u8>> {
        self.engine.body_of(request_id)
    }

    pub(crate) fn send_payload(&mut self, payload: &[u8]) -> Result<(), ClientError> {
        self.transport
            .send_frame(payload)
            .map_err(ClientError::Network)
    }

    pub(crate) fn read_frame_into(
        &mut self,
        out: &mut Vec<Incoming>,
    ) -> Result<Option<()>, ClientError> {
        out.clear();
        let at = unix_time().saturating_add(self.clock_offset);
        let mut decoded = false;
        let mut failure: Option<ClientError> = None;
        loop {
            while self.transport.process_next(&mut |item| {
                if let Item::Frame(data) = item {
                    if !decoded && failure.is_none() {
                        match self.engine.decode_into(data, out, at) {
                            Ok(()) => decoded = !out.is_empty(),
                            Err(error) => {
                                eprintln!("client decode error: {error:?}");
                                failure = Some(match error {
                                    mtcore_protocol::EngineError::Session(
                                        mtcore_protocol::SessionError::MemoryExhausted,
                                    ) => ClientError::OutOfMemory,
                                    other => ClientError::Engine(other),
                                })
                            }
                        }
                    }
                }
            })? {
                if decoded || failure.is_some() {
                    break;
                }
            }
            if let Some(error) = failure {
                return Err(error);
            }
            if decoded {
                return Ok(Some(()));
            }
            match self.transport.read_more() {
                Ok(0) => return Ok(None),
                Ok(_) => {}
                Err(NetworkError::Io(error))
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    return Ok(None);
                }
                Err(error) => return Err(ClientError::Network(error)),
            }
        }
    }

    pub(crate) fn read_frame(&mut self) -> Result<Option<Vec<Incoming>>, ClientError> {
        if !self.deferred.is_empty() {
            return Ok(Some(std::mem::take(&mut self.deferred)));
        }
        let at = unix_time().saturating_add(self.clock_offset);
        let mut decoded: Option<Vec<Incoming>> = None;
        let mut failure: Option<ClientError> = None;
        loop {
            while self.transport.process_next(&mut |item| {
                if let Item::Frame(data) = item {
                    if decoded.is_none() && failure.is_none() {
                        match self.engine.decode_at(data, at) {
                            Ok(incoming) if !incoming.is_empty() => decoded = Some(incoming),
                            Ok(_) => {}
                            Err(error) => failure = Some(ClientError::Engine(error)),
                        }
                    }
                }
            })? {
                if decoded.is_some() || failure.is_some() {
                    break;
                }
            }
            if let Some(error) = failure {
                return Err(error);
            }
            if let Some(incoming) = decoded {
                return Ok(Some(incoming));
            }
            match self.transport.read_more() {
                Ok(0) => return Ok(None),
                Ok(_) => {}
                Err(NetworkError::Io(error))
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    return Ok(None);
                }
                Err(error) => return Err(ClientError::Network(error)),
            }
        }
    }

    pub(crate) fn set_read_timeout(&mut self, timeout: Duration) -> Result<(), ClientError> {
        self.transport
            .set_read_timeout(timeout)
            .map_err(ClientError::Network)
    }

    pub(crate) fn expire(&mut self, message_id: i64) {
        self.engine.expire(message_id);
    }

    pub(crate) fn acknowledge(&mut self, message_id: i64) -> Result<(), ClientError> {
        self.engine
            .acknowledge(message_id)
            .map_err(ClientError::Engine)
    }

    pub(crate) fn adopt_salt(&mut self, salt: i64) -> Result<(), ClientError> {
        self.engine.set_salt(salt).map_err(ClientError::Engine)
    }

    pub(crate) fn consume(&mut self, incoming: Incoming) -> Result<(), ClientError> {
        self.dispatch_service(incoming)
    }

    fn encode_body(
        &mut self,
        owned: &mut Option<Vec<u8>>,
        borrowed: Option<&[u8]>,
        previous: i64,
        content_related: bool,
        shifted: i64,
    ) -> Result<i64, ClientError> {
        let mut frame = std::mem::take(&mut self.frame);
        let outcome = match owned.take() {
            Some(body) => self.engine.seal_into(
                &mut frame,
                &body,
                content_related,
                shifted,
                &mut self.random,
            ),
            None => {
                let body = if previous != 0 {
                    match self.engine.body_of(previous) {
                        Some(body) => body,
                        None => {
                            return Err(ClientError::Unconfirmed {
                                message_id: previous,
                            });
                        }
                    }
                } else {
                    borrowed.map(|body| body.to_vec()).unwrap_or_default()
                };
                self.engine.seal_into(
                    &mut frame,
                    &body,
                    content_related,
                    shifted,
                    &mut self.random,
                )
            }
        };
        self.frame = frame;
        outcome.map_err(ClientError::Engine)
    }

    fn now_with_shift(&self, shift: i64) -> i64 {
        self.now().saturating_add(shift)
    }

    fn dispatch_service(&mut self, incoming: Incoming) -> Result<(), ClientError> {
        match incoming {
            Incoming::Update { body } => {
                self.updates.push(body.to_vec());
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
        let payload = self.engine.encode_many(
            &[mtcore_protocol::Message::new(&body, false)],
            self.now(),
            &mut random,
        )?;
        self.transport.send(&payload, &[], false)?;
        Ok(())
    }

    fn read_incoming_into(&mut self, out: &mut Vec<Incoming>) -> Result<(), ClientError> {
        let mut buffer = std::mem::take(&mut self.incoming);
        let outcome = self.read_frame_into(&mut buffer);
        self.incoming = buffer;
        match outcome? {
            Some(()) => {
                out.append(&mut self.incoming);
                Ok(())
            }
            None => Err(ClientError::Timeout),
        }
    }

    fn take_incoming(&mut self) -> Vec<Incoming> {
        let mut buffer = std::mem::take(&mut self.incoming);
        if !self.deferred.is_empty() {
            let mut deferred = std::mem::take(&mut self.deferred);
            deferred.append(&mut buffer);
            return deferred;
        }
        buffer
    }

    fn restore_incoming(&mut self, mut buffer: Vec<Incoming>) {
        buffer.clear();
        self.incoming = buffer;
    }

    fn read_incoming(&mut self) -> Result<Vec<Incoming>, ClientError> {
        loop {
            let frame = next_frame(&mut self.transport)?;
            let unix_time = self.now();
            let incoming = self.engine.decode_at(&frame, unix_time)?;
            if !incoming.is_empty() {
                return Ok(incoming);
            }
        }
    }

    pub fn close(&mut self) -> Result<(), ClientError> {
        self.closed = true;
        let _ = self.engine.close();
        self.transport.close()?;
        Ok(())
    }
}

fn unsafe_parameters(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::Handshake(HandshakeError::UnsafeParameters)
            | ClientError::Engine(EngineError::Handshake(HandshakeError::UnsafeParameters))
    )
}

fn open_transport(
    config: &ClientConfig,
    random: &mut SystemRandom,
) -> Result<TcpTransport, ClientError> {
    if config.obfuscate {
        TcpTransport::connect_obfuscated(
            config.address,
            config.transport,
            mtcore_network::ObfuscationTarget {
                dc_id: config.dc,
                test: config.test,
            },
            config.limits,
            config.budget.clone(),
            config.timeout,
            random,
        )
        .map_err(ClientError::Network)
    } else {
        TcpTransport::connect(
            config.address,
            config.transport,
            config.limits,
            config.budget.clone(),
            config.timeout,
        )
        .map_err(ClientError::Network)
    }
}

fn begin_and_accept(
    engine: &mut ProtocolEngine,
    transport: &mut dyn mtcore_network::Link,
    mode: HandshakeMode,
    clock: i64,
    random: &mut SystemRandom,
) -> Result<(), ClientError> {
    let first = engine.begin_handshake(mode, clock, random)?;
    transport.send(&first, &[], false)?;
    loop {
        let frame = next_frame(transport)?;
        match engine.accept_unencrypted(&frame, clock, random)? {
            Some(reply) => transport.send(&reply, &[], false)?,
            None => return Ok(()),
        }
    }
}

fn next_frame(transport: &mut dyn mtcore_network::Link) -> Result<Vec<u8>, ClientError> {
    loop {
        let mut frame = None;
        while transport.process_next(&mut |item| {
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
            Ok(0) => return Err(ClientError::Timeout),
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
