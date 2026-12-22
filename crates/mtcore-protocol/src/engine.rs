use crate::auth::{AuthKey, Handshake, HandshakeError, HandshakeMode, Outcome};
use crate::lifecycle::{
    Action, Actions, Engine as Kernel, EngineError as KernelError, Event, State,
};
use crate::message::{Incoming, Message};
use crate::session::{Session, SessionError, SessionState};
use crate::tracking::{MessageLifecycle, MessageTracker};
use crate::unencrypted::{UnencryptedError, UnencryptedMessage};
use mtcore_crypto::{CryptoError, RandomSource, RsaPublicKey};
use mtcore_types::{MemoryBudget, ResourceLimits};

#[derive(Debug)]
pub enum EngineError {
    Lifecycle(KernelError),
    Handshake(HandshakeError),
    Session(SessionError),
    Unencrypted(UnencryptedError),
    Crypto(CryptoError),
    InvalidState,
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Lifecycle(error) => write!(formatter, "lifecycle failure: {error:?}"),
            Self::Handshake(error) => write!(formatter, "handshake failure: {error}"),
            Self::Session(error) => write!(formatter, "session failure: {error}"),
            Self::Unencrypted(error) => write!(formatter, "unencrypted message failure: {error}"),
            Self::Crypto(error) => write!(formatter, "cryptographic failure: {error}"),
            Self::InvalidState => formatter.write_str("the engine is not in the required state"),
        }
    }
}

impl std::error::Error for EngineError {}

impl From<KernelError> for EngineError {
    fn from(error: KernelError) -> Self {
        Self::Lifecycle(error)
    }
}

impl From<HandshakeError> for EngineError {
    fn from(error: HandshakeError) -> Self {
        Self::Handshake(error)
    }
}

impl From<SessionError> for EngineError {
    fn from(error: SessionError) -> Self {
        Self::Session(error)
    }
}

impl From<UnencryptedError> for EngineError {
    fn from(error: UnencryptedError) -> Self {
        Self::Unencrypted(error)
    }
}

impl From<CryptoError> for EngineError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineState {
    Disconnected,
    Handshaking,
    Ready,
    Closed,
}

#[derive(Debug)]
pub struct Engine {
    kernel: Kernel,
    actions: Actions,
    keys: Vec<RsaPublicKey>,
    dc: i32,
    test: bool,
    handshake: Option<Handshake>,
    session: Option<Session>,
    tracker: MessageTracker,
    state: EngineState,
}

impl Engine {
    pub fn new(
        limits: ResourceLimits,
        budget: &MemoryBudget,
        keys: Vec<RsaPublicKey>,
        dc: i32,
        test: bool,
    ) -> Self {
        Self {
            kernel: Kernel::new(limits),
            actions: Actions::with_budget(budget),
            keys,
            dc,
            test,
            handshake: None,
            session: None,
            tracker: MessageTracker::default(),
            state: EngineState::Disconnected,
        }
    }

    pub fn state(&self) -> EngineState {
        self.state
    }

    pub fn connection_state(&self) -> State {
        self.kernel.state()
    }

    pub fn actions(&self) -> &[Action] {
        self.actions.as_slice()
    }

    pub fn set_buffer_pool(&mut self, pool: std::sync::Arc<crate::pool::BufferPool>) -> bool {
        match self.session.as_mut() {
            Some(session) => {
                session.set_buffer_pool(pool);
                true
            }
            None => false,
        }
    }

    pub fn set_outbox_limit(&mut self, limit: usize) -> bool {
        match self.session.as_mut() {
            Some(session) => {
                session.set_outbox_limit(limit);
                true
            }
            None => false,
        }
    }

    pub fn session(&self) -> Option<&Session> {
        self.session.as_ref()
    }

    pub fn auth_key(&self) -> Option<&AuthKey> {
        self.session
            .as_ref()
            .map(|session| session.auth_key())
            .or_else(|| {
                self.handshake
                    .as_ref()
                    .and_then(|handshake| handshake.auth_key())
            })
    }

    pub fn mode(&self) -> HandshakeMode {
        self.handshake
            .as_ref()
            .map(|handshake| handshake.mode())
            .unwrap_or(HandshakeMode::Permanent)
    }

    pub fn server_time(&self) -> Option<i32> {
        self.handshake
            .as_ref()
            .and_then(|handshake| handshake.server_time())
    }

    pub fn server_salt(&self) -> Option<i64> {
        self.handshake
            .as_ref()
            .and_then(|handshake| handshake.server_salt())
    }

    pub fn begin_handshake(
        &mut self,
        mode: HandshakeMode,
        unix_time: i64,
        random: &mut dyn RandomSource,
    ) -> Result<Vec<u8>, EngineError> {
        self.actions.clear();
        self.kernel.step(Event::Start, &mut self.actions)?;
        let (mut handshake, body) =
            Handshake::start_with_mode(self.keys.clone(), self.dc, self.test, mode, random)?;
        let request = UnencryptedMessage {
            msg_id: handshake.next_message_id(unix_time),
            body,
        };
        let encoded = request.encode();
        self.handshake = Some(handshake);
        self.state = EngineState::Handshaking;
        Ok(encoded)
    }

    pub fn accept_unencrypted(
        &mut self,
        frame: &[u8],
        unix_time: i64,
        random: &mut dyn RandomSource,
    ) -> Result<Option<Vec<u8>>, EngineError> {
        let handshake = self.handshake.as_mut().ok_or(EngineError::InvalidState)?;
        let message = UnencryptedMessage::decode(frame)?;
        match handshake.accept(&message.body, random)? {
            Outcome::Reply(body) => {
                let reply = UnencryptedMessage {
                    msg_id: handshake.next_message_id(unix_time),
                    body,
                };
                Ok(Some(reply.encode()))
            }
            Outcome::Complete => {
                self.state = EngineState::Handshaking;
                Ok(None)
            }
        }
    }

    pub fn establish(
        &mut self,
        session_id: i64,
        random: &mut dyn RandomSource,
    ) -> Result<(), EngineError> {
        let handshake = self.handshake.as_ref().ok_or(EngineError::InvalidState)?;
        let auth_key = handshake
            .auth_key()
            .ok_or(EngineError::InvalidState)?
            .clone();
        let salt = handshake.server_salt().ok_or(EngineError::InvalidState)?;
        self.session = Some(Session::new(auth_key, session_id, salt)?);
        self.actions.clear();
        self.kernel.step(Event::Connected, &mut self.actions)?;
        let _ = random;
        self.state = EngineState::Ready;
        Ok(())
    }

    pub fn resume(&mut self, auth_key: AuthKey, state: SessionState) -> Result<(), EngineError> {
        self.session = Some(Session::with_state(std::sync::Arc::new(auth_key), state)?);
        self.actions.clear();
        self.kernel.step(Event::Start, &mut self.actions)?;
        self.kernel.step(Event::Connected, &mut self.actions)?;
        self.state = EngineState::Ready;
        Ok(())
    }

    pub fn encode(
        &mut self,
        body: &[u8],
        content_related: bool,
        unix_time: i64,
        random: &mut dyn RandomSource,
    ) -> Result<(Vec<u8>, i64), EngineError> {
        let session = self.session.as_mut().ok_or(EngineError::InvalidState)?;
        session.rotate_salt(unix_time as i32);
        let (payload, msg_id) = session.encode_single(body, content_related, unix_time, random)?;
        self.tracker.track(msg_id);
        Ok((payload, msg_id))
    }

    pub fn resend(
        &mut self,
        msg_id: i64,
        random: &mut dyn RandomSource,
    ) -> Result<Option<Vec<u8>>, EngineError> {
        let session = self.session.as_mut().ok_or(EngineError::InvalidState)?;
        Ok(session.resend(msg_id, random)?)
    }

    pub fn retained_bodies(&self) -> Vec<(i64, Vec<u8>)> {
        self.session
            .as_ref()
            .map(Session::retained_bodies)
            .unwrap_or_default()
    }

    pub fn restore_bodies(&mut self, entries: Vec<(i64, Vec<u8>)>) {
        if let Some(session) = self.session.as_mut() {
            session.restore_bodies(entries);
        }
    }

    pub fn body_of(&self, msg_id: i64) -> Option<Vec<u8>> {
        self.session
            .as_ref()
            .and_then(|session| session.body_of(msg_id))
    }

    pub fn seal_into(
        &mut self,
        output: &mut Vec<u8>,
        body: &[u8],
        content_related: bool,
        at: i64,
        random: &mut dyn RandomSource,
    ) -> Result<i64, EngineError> {
        let session = self.session.as_mut().ok_or(EngineError::InvalidState)?;
        Ok(session.seal_into(output, body, content_related, at, random)?)
    }

    pub fn decode_into(
        &mut self,
        payload: &[u8],
        incoming: &mut Vec<Incoming>,
        at: i64,
    ) -> Result<(), EngineError> {
        let session = self.session.as_mut().ok_or(EngineError::InvalidState)?;
        session.set_time_hint(at);
        session.decode_into(payload, incoming)?;
        Ok(())
    }

    pub fn encode_owned(
        &mut self,
        body: Vec<u8>,
        content_related: bool,
        at: i64,
        random: &mut dyn RandomSource,
    ) -> Result<(Vec<u8>, i64), EngineError> {
        let session = self.session.as_mut().ok_or(EngineError::InvalidState)?;
        Ok(session.encode_owned(body, content_related, at, random)?)
    }

    pub fn tracker(&self) -> &MessageTracker {
        &self.tracker
    }

    pub fn message_state(&self, msg_id: i64) -> Option<MessageLifecycle> {
        self.tracker.state(msg_id)
    }

    pub fn expire(&mut self, msg_id: i64) {
        self.tracker.expire(msg_id);
    }

    pub fn encode_many(
        &mut self,
        messages: &[Message<'_>],
        unix_time: i64,
        random: &mut dyn RandomSource,
    ) -> Result<Vec<u8>, EngineError> {
        Ok(self.encode_batch(messages, unix_time, random)?.0)
    }

    pub fn encode_batch(
        &mut self,
        messages: &[Message<'_>],
        unix_time: i64,
        random: &mut dyn RandomSource,
    ) -> Result<(Vec<u8>, Vec<i64>), EngineError> {
        let session = self.session.as_mut().ok_or(EngineError::InvalidState)?;
        session.rotate_salt(unix_time as i32);
        let (payload, ids) = session.encode_with_ids(messages, unix_time, random)?;
        for msg_id in &ids {
            self.tracker.track(*msg_id);
        }
        Ok((payload, ids))
    }

    pub fn decode_at(
        &mut self,
        payload: &[u8],
        unix_time: i64,
    ) -> Result<Vec<Incoming>, EngineError> {
        let session = self.session.as_mut().ok_or(EngineError::InvalidState)?;
        session.set_time_hint(unix_time);
        self.decode(payload)
    }

    pub fn decode(&mut self, payload: &[u8]) -> Result<Vec<Incoming>, EngineError> {
        let session = self.session.as_mut().ok_or(EngineError::InvalidState)?;
        let incoming = session.decode(payload)?;
        for message in &incoming {
            match message {
                Incoming::Acknowledged { message_ids } => {
                    self.tracker.acknowledge(message_ids);
                    for msg_id in message_ids {
                        if let Some(session) = self.session.as_mut() {
                            session.forget(*msg_id);
                        }
                    }
                }
                Incoming::RpcResult { request_id, .. } | Incoming::RpcError { request_id, .. } => {
                    self.tracker.answer(*request_id)
                }
                Incoming::FutureSalts { salts, .. } => {
                    if let Some(session) = self.session.as_mut() {
                        session.set_future_salts(salts);
                    }
                }
                _ => {}
            }
        }
        Ok(incoming)
    }

    pub fn set_salt(&mut self, salt: i64) -> Result<(), EngineError> {
        let session = self.session.as_mut().ok_or(EngineError::InvalidState)?;
        session.set_salt(salt);
        Ok(())
    }

    pub fn acknowledge(&mut self, msg_id: i64) -> Result<(), EngineError> {
        let session = self.session.as_mut().ok_or(EngineError::InvalidState)?;
        session.acknowledge(msg_id);
        Ok(())
    }

    pub fn close(&mut self) -> Result<(), EngineError> {
        self.actions.clear();
        self.kernel.step(Event::Close, &mut self.actions)?;
        self.state = EngineState::Closed;
        Ok(())
    }
}
