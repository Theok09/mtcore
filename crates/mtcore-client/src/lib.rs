#![forbid(unsafe_code)]

mod client;
pub mod dc;
mod rpc;
mod scheduler;
mod updates;

pub use client::{ClientConfig, ClientError, MtProtoClient, ResumeState};
pub use dc::{Config, ConfigError, DcOption, parse_config, parse_dc_options};
pub use rpc::{InitConnection, migration_target, wrap_query};
pub use scheduler::RetryScheduler;
pub use updates::UpdateQueue;
