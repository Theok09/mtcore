#![forbid(unsafe_code)]

pub mod lifecycle;
use crate::lifecycle::{Action, Actions, Engine, EngineError, Event, State};
use mtcore_buffer::{BufferError, LimitedBuffer};
use mtcore_framing::{Decode, Decoder, FrameError, Item, Transport};
use mtcore_types::{MemoryBudget, ResourceLimits};
use std::collections::BTreeMap;

pub fn replay(
    limits: ResourceLimits,
    events: &[Event],
) -> Result<(State, Vec<Vec<Action>>), EngineError> {
    let mut engine = Engine::new(limits);
    let mut actions = Actions::default();
    let mut trace = Vec::new();
    for &event in events {
        engine.step(event, &mut actions)?;
        trace.push(actions.as_slice().to_vec());
        actions.clear();
    }
    Ok((engine.state(), trace))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectScript {
    pub delay_ms: u64,
    pub succeeds: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimConfig {
    pub limits: ResourceLimits,
    pub transport: Transport,
    pub connect: Option<ConnectScript>,
    pub max_queue: usize,
    pub max_steps: usize,
    pub auto_drain: bool,
}
impl Default for SimConfig {
    fn default() -> Self {
        Self {
            limits: ResourceLimits::default(),
            transport: Transport::Intermediate,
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
    pub result: Result<(), EngineError>,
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
    Frame(FrameError),
    Buffer(BufferError),
    QueueFull,
    StepLimitExceeded,
    TimeOverflow,
}
#[derive(Debug, Clone, PartialEq, Eq)]
enum ScheduledKind {
    Input(SimInput),
    ConnectResult(Event),
    Timer(u64),
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct Scheduled {
    kind: ScheduledKind,
}
fn schedule(
    queue: &mut BTreeMap<(u64, u64), Scheduled>,
    max_queue: usize,
    at_ms: u64,
    seq: &mut u64,
    kind: ScheduledKind,
) -> Result<(), SimError> {
    if queue.len() >= max_queue {
        return Err(SimError::QueueFull);
    }
    let key = (at_ms, *seq);
    *seq = seq.checked_add(1).ok_or(SimError::StepLimitExceeded)?;
    queue.insert(key, Scheduled { kind });
    Ok(())
}
fn apply_action(
    action: Action,
    now_ms: u64,
    config: &SimConfig,
    queue: &mut BTreeMap<(u64, u64), Scheduled>,
    seq: &mut u64,
) -> Result<(), SimError> {
    match action {
        Action::Connect => {
            if let Some(connect) = config.connect {
                let at_ms = now_ms
                    .checked_add(connect.delay_ms)
                    .ok_or(SimError::TimeOverflow)?;
                let event = if connect.succeeds {
                    Event::Connected
                } else {
                    Event::ConnectionFailed
                };
                schedule(
                    queue,
                    config.max_queue,
                    at_ms,
                    seq,
                    ScheduledKind::ConnectResult(event),
                )?;
            }
        }
        Action::ScheduleTimer { id, after_ms } => {
            let at_ms = now_ms.checked_add(after_ms).ok_or(SimError::TimeOverflow)?;
            schedule(
                queue,
                config.max_queue,
                at_ms,
                seq,
                ScheduledKind::Timer(id),
            )?;
        }
        Action::CancelTimer { id } => {
            let key = queue
                .iter()
                .find(|(_, scheduled)| matches!(scheduled.kind, ScheduledKind::Timer(tid) if tid == id))
                .map(|(key, _)| *key);
            if let Some(key) = key {
                queue.remove(&key);
            }
        }
        Action::Disconnect | Action::NotifyConnected | Action::NotifyClosed => {}
    }
    Ok(())
}
pub fn simulate(config: &SimConfig, script: &[ScriptedEvent]) -> Result<SimTrace, SimError> {
    simulate_inner(config, script, None)
}
pub fn simulate_with_budget(
    config: &SimConfig,
    script: &[ScriptedEvent],
    budget: &MemoryBudget,
) -> Result<SimTrace, SimError> {
    simulate_inner(config, script, Some(budget))
}
fn simulate_inner(
    config: &SimConfig,
    script: &[ScriptedEvent],
    budget: Option<&MemoryBudget>,
) -> Result<SimTrace, SimError> {
    let mut queue = BTreeMap::new();
    let mut seq = 0u64;
    for event in script {
        if queue.len() >= config.max_queue {
            return Err(SimError::QueueFull);
        }
        if matches!(&event.input, SimInput::Data(data) if data.len() > config.limits.max_buffer_bytes)
        {
            return Err(SimError::Buffer(BufferError::LimitExceeded));
        }
        schedule(
            &mut queue,
            config.max_queue,
            event.at_ms,
            &mut seq,
            ScheduledKind::Input(event.input.clone()),
        )?;
    }
    let mut engine = Engine::new(config.limits);
    let mut decoder = Decoder::new(config.transport, config.limits.max_frame_bytes);
    let mut buffer = match budget {
        Some(budget) => LimitedBuffer::with_budget(config.limits.max_buffer_bytes, budget),
        None => LimitedBuffer::new(config.limits.max_buffer_bytes),
    };
    let mut output = match budget {
        Some(budget) => Actions::with_budget(budget),
        None => Actions::default(),
    };
    let mut steps = Vec::new();
    let mut now_ms = 0u64;
    while let Some(((at_ms, _), scheduled)) = queue.pop_first() {
        if steps.len() >= config.max_steps {
            return Err(SimError::StepLimitExceeded);
        }
        now_ms = at_ms;
        let input = match scheduled.kind {
            ScheduledKind::Input(input) => input,
            ScheduledKind::ConnectResult(event) => SimInput::Protocol(event),
            ScheduledKind::Timer(id) => SimInput::Protocol(Event::Timeout { id }),
        };
        let mut step = SimStep {
            at_ms,
            input: input.clone(),
            result: Ok(()),
            actions: Vec::new(),
            items: Vec::new(),
        };
        match input {
            SimInput::Protocol(event) => {
                let before = output.len();
                match engine.step(event, &mut output) {
                    Ok(()) => {
                        step.actions = output.as_slice()[before..].to_vec();
                        step.result = Ok(());
                        for &action in &step.actions {
                            apply_action(action, at_ms, config, &mut queue, &mut seq)?;
                        }
                    }
                    Err(error) => {
                        step.result = Err(error);
                    }
                }
                if config.auto_drain {
                    output.clear();
                }
            }
            SimInput::Data(data) => {
                buffer.extend(&data).map_err(SimError::Buffer)?;
                loop {
                    match decoder.decode(buffer.as_slice()) {
                        Ok(Decode::Incomplete) => break,
                        Ok(Decode::Item { consumed, item }) => {
                            let item = match item {
                                Item::Frame(frame) => SimItem::Frame(frame.to_vec()),
                                Item::QuickAck(token) => SimItem::QuickAck(token),
                                Item::TransportError(code) => SimItem::TransportError(code),
                            };
                            step.items.push(item);
                            buffer.consume(consumed).map_err(SimError::Buffer)?;
                        }
                        Err(error) => return Err(SimError::Frame(error)),
                    }
                }
            }
            SimInput::Drain => {
                output.clear();
            }
        }
        steps.push(step);
    }
    Ok(SimTrace {
        steps,
        final_state: engine.state(),
        final_time_ms: now_ms,
        remaining_input: buffer.as_slice().to_vec(),
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn deterministic_trace() {
        let events = [Event::Start, Event::Connected, Event::Close];
        assert_eq!(
            replay(Default::default(), &events),
            replay(Default::default(), &events)
        );
        assert_eq!(
            replay(Default::default(), &events).unwrap().0,
            State::Closed
        );
    }
}
