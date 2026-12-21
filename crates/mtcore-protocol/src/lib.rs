#![forbid(unsafe_code)]

pub mod generated;
pub mod parallel;
pub mod pool;

mod ack;
mod auth;
mod container;
mod engine;
mod gzip;
pub mod lifecycle;
mod message;
mod recovery;
mod salt;
mod sequence;
mod service_messages;
mod session;
mod state;
mod tracking;
mod unencrypted;

pub use ack::AckQueue;
pub use auth::{
    AuthKey, Handshake, HandshakeError, HandshakeMode, HandshakeState, Outcome,
    bind_auth_key_inner, decrypt_bind_message, encrypt_bind_message, legacy_message_keys,
};
pub use container::{ContainerEntry, container_message_id, read_container, write_container};
pub use engine::{Engine, EngineError, EngineState};
pub use gzip::{DEFAULT_DECOMPRESSED_LIMIT, GzipError, decompress};
pub use message::{Body, Incoming, Message};
pub use pool::{BufferPool, PooledBuffer};
pub use recovery::{
    BadMessageAction, MAX_FUTURE_SECONDS, MAX_PAST_SECONDS, action_for, flood_wait_seconds,
    is_recoverable, message_id_in_window, server_message_time,
};
pub use salt::{FutureSalt, SaltBook};
pub use sequence::MessageSequence;
pub use service_messages::{
    BAD_MSG_NOTIFICATION, BAD_SERVER_SALT, FUTURE_SALTS, GZIP_PACKED, MSG_CONTAINER, MSGS_ACK,
    NEW_SESSION_CREATED, PING, PING_DELAY_DISCONNECT, PONG, RPC_ERROR, RPC_RESULT, ServiceKind,
    UPDATE_SHORT, UPDATES, UPDATES_COMBINED, UPDATES_TOO_LONG, VECTOR, classify,
};
pub use session::{Session, SessionError, SessionState, open_frame, session_message_keys};
pub use state::{
    MAX_STATE_IDS, MessageStatus, StateError, StateInfo, msg_resend_req, msgs_state_req,
    parse_state_info,
};
pub use tracking::{MessageLifecycle, MessageTracker};
pub use unencrypted::{UnencryptedError, UnencryptedMessage};

pub const AUTH_KEY_BYTES: usize = 256;
pub const AUTH_KEY_ID_BYTES: usize = 8;
pub const MESSAGE_KEY_BYTES: usize = 16;
pub const UNENCRYPTED_HEADER_BYTES: usize = 20;
pub const MIN_PADDING_BYTES: usize = 12;
pub const MAX_PADDING_BYTES: usize = 1024;
pub const MAX_CONTAINER_MESSAGES: usize = 1024;
