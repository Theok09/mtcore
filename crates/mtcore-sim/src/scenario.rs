use crate::clock::VirtualClock;
use mtcore_protocol::lifecycle::{Action, Event, State};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectScript {
    pub delay_ms: u64,
    pub succeeds: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimConfig {
    pub limits: mtcore_types::ResourceLimits,
    pub transport: mtcore_framing::Transport,
    pub connect: Option<ConnectScript>,
    pub max_queue: usize,
    pub max_steps: usize,
    pub auto_drain: bool,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            limits: mtcore_types::ResourceLimits::default(),
            transport: mtcore_framing::Transport::Intermediate,
            connect: Some(ConnectScript {
                delay_ms: 0,
                succeeds: true,
            }),
            max_queue: 1024,
            max_steps: 100_000,
            auto_drain: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimInput {
    Protocol(Event),
    Data(Vec<u8>),
    Drain,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptedEvent {
    pub at_ms: u64,
    pub input: SimInput,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimItem {
    Frame(Vec<u8>),
    QuickAck(u32),
    TransportError(i32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimStep {
    pub at_ms: u64,
    pub input: SimInput,
    pub result: Result<(), mtcore_protocol::lifecycle::EngineError>,
    pub actions: Vec<Action>,
    pub items: Vec<SimItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimTrace {
    pub steps: Vec<SimStep>,
    pub final_state: State,
    pub final_time_ms: u64,
    pub remaining_input: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimError {
    Frame(mtcore_framing::FrameError),
    Buffer(mtcore_buffer::BufferError),
    QueueFull,
    StepLimitExceeded,
    TimeOverflow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduledKind {
    Input(SimInput),
    ConnectResult(Event),
    Timer(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scheduled {
    pub kind: ScheduledKind,
}

pub fn apply_action(
    action: Action,
    now_ms: u64,
    config: &SimConfig,
    clock: &mut VirtualClock,
) -> Result<(), SimError> {
    match action {
        Action::Connect => {
            if let Some(connect) = config.connect {
                let at_ms = now_ms
                    .checked_add(connect.delay_ms)
                    .ok_or(SimError::TimeOverflow)?;
                let event = crate::server::connect_result(connect);
                clock.schedule(config.max_queue, at_ms, ScheduledKind::ConnectResult(event))?;
            }
        }
        Action::ScheduleTimer { id, after_ms } => {
            let at_ms = now_ms.checked_add(after_ms).ok_or(SimError::TimeOverflow)?;
            clock.schedule(config.max_queue, at_ms, ScheduledKind::Timer(id))?;
        }
        Action::CancelTimer { id } => clock.cancel_timer(id),
        Action::Disconnect | Action::NotifyConnected | Action::NotifyClosed => {}
    }
    Ok(())
}
