#![forbid(unsafe_code)]

mod client;
pub mod dc;
pub mod media;
mod rpc;
mod scheduler;
mod updates;

pub use client::{ClientConfig, ClientError, MtProtoClient, ResumeState};
pub use dc::{Config, ConfigError, DcOption, parse_config, parse_dc_options};
pub use media::{MediaError, MediaScheduler, UploadPlan, UploadRequest};
pub use rpc::{InitConnection, migration_target, wrap_query};
pub use scheduler::{FloodWait, RetryScheduler};
pub use updates::UpdateQueue;
