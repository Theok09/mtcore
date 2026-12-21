#![forbid(unsafe_code)]

pub mod generated;

mod ack;
mod auth;
mod container;
mod gzip;
mod login;
mod message;
mod recovery;
mod salt;
mod sequence;
mod session;
mod tl;
mod unencrypted;
mod updates;

pub use ack::AckQueue;
pub use auth::{
    AuthKey, Handshake, HandshakeError, HandshakeMode, HandshakeState, Outcome,
    bind_auth_key_inner, decrypt_bind_message, encrypt_bind_message,
};
pub use container::{ContainerEntry, container_message_id, read_container, write_container};
pub use gzip::{DEFAULT_DECOMPRESSED_LIMIT, GzipError, decompress};
pub use login::{
    CodeDelivery, LoginError, PasswordParameters, SentCode, check_password_request,
    get_password_request, parse_authorization, parse_password, parse_sent_code, send_code_request,
    sign_in_request,
};
pub use message::{Incoming, Message};
pub use recovery::{BadMessageAction, action_for, flood_wait_seconds, is_recoverable};
pub use salt::{FutureSalt, SaltBook};
pub use sequence::MessageSequence;
pub use session::{Session, SessionError, SessionState};
pub use tl::{
    BAD_MSG_NOTIFICATION, BAD_SERVER_SALT, FUTURE_SALTS, GZIP_PACKED, MSG_CONTAINER, MSGS_ACK,
    NEW_SESSION_CREATED, PING, PING_DELAY_DISCONNECT, PONG, RPC_ERROR, RPC_RESULT, UPDATE_SHORT,
    UPDATES, UPDATES_COMBINED, UPDATES_TOO_LONG, VECTOR,
};
pub use unencrypted::{UnencryptedError, UnencryptedMessage};
pub use updates::{
    DifferenceSummary, UpdateError, UpdateState, difference_constructor, difference_is_empty,
    difference_is_slice, difference_is_too_long, get_difference_request, get_state_request,
    is_updates_too_long, parse_state, state_from_value, summarize_difference,
};

pub const AUTH_KEY_BYTES: usize = 256;
pub const AUTH_KEY_ID_BYTES: usize = 8;
pub const MESSAGE_KEY_BYTES: usize = 16;
pub const UNENCRYPTED_HEADER_BYTES: usize = 20;
pub const MIN_PADDING_BYTES: usize = 12;
pub const MAX_PADDING_BYTES: usize = 1024;
pub const MAX_CONTAINER_MESSAGES: usize = 1024;
