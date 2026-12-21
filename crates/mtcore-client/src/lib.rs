#![forbid(unsafe_code)]

mod client;
pub mod config;
pub mod dc;
mod login;
pub mod media;
mod rpc;
mod scheduler;
mod updates;

pub use client::{ClientError, MtProtoClient};
pub use config::{ClientConfig, ResumeState};
pub use dc::{Config, ConfigError, DcOption, parse_config, parse_dc_options};
pub use login::{
    CodeDelivery, LoginError, PasswordParameters, SentCode, check_password_request,
    get_password_request, parse_authorization, parse_password, parse_sent_code, send_code_request,
    sign_in_request,
};
pub use media::{MediaError, MediaScheduler, UploadPlan, UploadRequest};
pub use rpc::{InitConnection, migration_target, wrap_query};
pub use scheduler::{FloodWait, RetryScheduler};
pub use updates::{
    DifferenceSummary, UpdateError, UpdateQueue, UpdateState, difference_constructor,
    difference_is_empty, difference_is_slice, difference_is_too_long, get_difference_request,
    get_state_request, is_updates_too_long, parse_state, state_from_value, summarize_difference,
};
