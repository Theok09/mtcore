#![forbid(unsafe_code)]

mod auth;
mod session;
mod tl;
mod unencrypted;

pub use auth::{AuthKey, Handshake, HandshakeError, HandshakeState, Outcome};
pub use session::{FutureSalt, Incoming, Message, Session, SessionError, SessionState};
pub use tl::{
    BAD_MSG_NOTIFICATION, BAD_SERVER_SALT, FUTURE_SALTS, GZIP_PACKED, MSG_CONTAINER, MSGS_ACK,
    NEW_SESSION_CREATED, PING, PING_DELAY_DISCONNECT, PONG, RPC_ERROR, RPC_RESULT, UPDATE_SHORT,
    UPDATES, UPDATES_COMBINED, UPDATES_TOO_LONG, VECTOR,
};
pub use unencrypted::{UnencryptedError, UnencryptedMessage};

pub const AUTH_KEY_BYTES: usize = 256;
pub const AUTH_KEY_ID_BYTES: usize = 8;
pub const MESSAGE_KEY_BYTES: usize = 16;
pub const UNENCRYPTED_HEADER_BYTES: usize = 20;
pub const MIN_PADDING_BYTES: usize = 12;
pub const MAX_PADDING_BYTES: usize = 1024;
pub const MAX_CONTAINER_MESSAGES: usize = 1024;
