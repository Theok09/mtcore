use crate::clock::VirtualClock;
use crate::network::Ingest;
use crate::scenario::{
    ScheduledKind, ScriptedEvent, SimConfig, SimError, SimInput, SimStep, SimTrace, apply_action,
};
use mtcore_protocol::lifecycle::{Action, Actions, Engine, EngineError, Event, State};
use mtcore_types::{MemoryBudget, ResourceLimits};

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
    let mut clock = VirtualClock::default();
    for event in script {
        if matches!(&event.input, SimInput::Data(data) if data.len() > config.limits.max_buffer_bytes)
        {
            return Err(SimError::Buffer(mtcore_buffer::BufferError::LimitExceeded));
        }
        clock.schedule(
            config.max_queue,
            event.at_ms,
            ScheduledKind::Input(event.input.clone()),
        )?;
    }
    let mut engine = Engine::new(config.limits);
    let mut ingest = Ingest::new(config.transport, config.limits, budget);
    let mut output = match budget {
        Some(budget) => Actions::with_budget(budget),
        None => Actions::default(),
    };
    let mut steps = Vec::new();
    let mut now_ms = 0u64;
    while let Some((at_ms, kind)) = clock.pop() {
        if steps.len() >= config.max_steps {
            return Err(SimError::StepLimitExceeded);
        }
        now_ms = at_ms;
        let input = match kind {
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
                        for &action in &step.actions {
                            apply_action(action, at_ms, config, &mut clock)?;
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
                step.items = ingest.push(&data)?;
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
        remaining_input: ingest.remaining().to_vec(),
    })
}
