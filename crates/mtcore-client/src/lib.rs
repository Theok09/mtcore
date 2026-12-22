#![forbid(unsafe_code)]

mod binding;
pub mod chat;
pub mod client;
pub mod clock;
mod concurrent;
pub mod config;
pub mod dc;
mod login;
pub mod media;
pub mod persistence;
pub mod rpc;
mod scheduler;
pub mod scripted;
mod updates;

pub use binding::{BindError, BindRequest, build_bind_request};
pub use client::{ClientError, MtProtoClient};
pub use clock::{Clock, SystemClock, VirtualClock};
pub use concurrent::{ConcurrentClient, Pending};
pub use config::{ClientConfig, ResumeState};
pub use dc::{Config, ConfigError, DcOption, parse_config, parse_dc_options};
pub use login::{
    CodeDelivery, LoginError, PasswordParameters, SentCode, check_password_request,
    get_password_request, parse_authorization, parse_password, parse_sent_code, send_code_request,
    sign_in_request,
};
pub use media::{MediaError, MediaScheduler, UploadPlan, UploadRequest};
pub use persistence::{PersistError, load_or_none, save};
pub use rpc::{InitConnection, migration_target, wrap_query};
pub use scheduler::{FloodWait, RetryScheduler};
pub use updates::{
    DifferenceSummary, Observation, UpdateError, UpdateQueue, UpdateState, UpdateSynchronizer,
    difference_constructor, difference_is_empty, difference_is_slice, difference_is_too_long,
    get_difference_request, get_state_request, is_updates_too_long, parse_state, state_from_value,
    summarize_difference,
};
