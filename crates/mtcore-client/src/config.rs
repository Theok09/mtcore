use mtcore_crypto::RsaPublicKey;
use mtcore_framing::Transport;
use mtcore_protocol::{AuthKey, HandshakeMode, SessionState};
use mtcore_types::{MemoryBudget, ResourceLimits};
use std::net::SocketAddr;
use std::time::Duration;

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
    pub max_flood_wait: Duration,
    pub resume: Option<ResumeState>,
}

impl ResumeState {
    pub fn mode(&self) -> HandshakeMode {
        HandshakeMode::Permanent
    }
}
