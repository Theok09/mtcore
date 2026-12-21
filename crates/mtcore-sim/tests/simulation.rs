use mtcore_framing::{Encoder, Transport};
use mtcore_sim::lifecycle::{Action, EngineError, Event, State};
use mtcore_sim::{
    ConnectScript, ScriptedEvent, SimConfig, SimError, SimInput, SimItem, SimStep, simulate,
};
use mtcore_types::ResourceLimits;

fn event(at_ms: u64, event: Event) -> ScriptedEvent {
    ScriptedEvent {
        at_ms,
        input: SimInput::Protocol(event),
    }
}

fn data(at_ms: u64, bytes: impl Into<Vec<u8>>) -> ScriptedEvent {
    ScriptedEvent {
        at_ms,
        input: SimInput::Data(bytes.into()),
    }
}

#[test]
fn normal_connect_close_is_deterministic() {
    let config = SimConfig {
        connect: Some(ConnectScript {
            delay_ms: 5,
            succeeds: true,
        }),
        ..Default::default()
    };
    let script = [event(0, Event::Start), event(20, Event::Close)];
    let trace = simulate(&config, &script).unwrap();
    assert_eq!(simulate(&config, &script).unwrap(), trace);
    assert_eq!(trace.final_state, State::Closed);
    assert_eq!(trace.final_time_ms, 20);
    assert_eq!(trace.remaining_input, Vec::<u8>::new());
    assert_eq!(trace.steps.len(), 3);
    assert_eq!(trace.steps[0].at_ms, 0);
    assert_eq!(
        trace.steps[0].actions,
        vec![
            Action::Connect,
            Action::ScheduleTimer {
                id: 1,
                after_ms: 10_000
            }
        ]
    );
    assert_eq!(trace.steps[1].at_ms, 5);
    assert_eq!(trace.steps[1].input, SimInput::Protocol(Event::Connected));
    assert_eq!(
        trace.steps[1].actions,
        vec![Action::CancelTimer { id: 1 }, Action::NotifyConnected]
    );
    assert_eq!(trace.steps[2].at_ms, 20);
    assert_eq!(
        trace.steps[2].actions,
        vec![Action::Disconnect, Action::NotifyClosed]
    );
}

#[test]
fn timeout_disconnects_when_connect_never_completes() {
    let config = SimConfig {
        connect: None,
        ..Default::default()
    };
    let trace = simulate(&config, &[event(0, Event::Start)]).unwrap();
    assert_eq!(trace.final_state, State::Closed);
    assert_eq!(trace.final_time_ms, 10_000);
    assert_eq!(trace.steps.len(), 2);
    assert_eq!(trace.steps[1].at_ms, 10_000);
    assert_eq!(
        trace.steps[1].input,
        SimInput::Protocol(Event::Timeout { id: 1 })
    );
    assert_eq!(
        trace.steps[1].actions,
        vec![Action::Disconnect, Action::NotifyClosed]
    );
}

#[test]
fn scripted_connection_failure_cancels_timer() {
    let config = SimConfig {
        connect: Some(ConnectScript {
            delay_ms: 7,
            succeeds: false,
        }),
        ..Default::default()
    };
    let trace = simulate(&config, &[event(0, Event::Start)]).unwrap();
    assert_eq!(trace.final_state, State::Closed);
    assert_eq!(trace.final_time_ms, 7);
    assert_eq!(trace.steps.len(), 2);
    assert_eq!(
        trace.steps[1].input,
        SimInput::Protocol(Event::ConnectionFailed)
    );
    assert_eq!(
        trace.steps[1].actions,
        vec![Action::CancelTimer { id: 1 }, Action::NotifyClosed]
    );
}

#[test]
fn delayed_cancellation_and_late_timeout_are_ignored() {
    let config = SimConfig {
        connect: Some(ConnectScript {
            delay_ms: 5,
            succeeds: true,
        }),
        ..Default::default()
    };
    let script = [
        event(0, Event::Start),
        event(50, Event::Timeout { id: 1 }),
        event(60, Event::Close),
        event(70, Event::Timeout { id: 1 }),
    ];
    let trace = simulate(&config, &script).unwrap();
    assert_eq!(trace.final_state, State::Closed);
    assert_eq!(trace.steps.len(), 5);
    assert_eq!(trace.steps[2].at_ms, 50);
    assert_eq!(trace.steps[2].result, Ok(()));
    assert!(trace.steps[2].actions.is_empty());
    assert_eq!(trace.steps[4].at_ms, 70);
    assert_eq!(trace.steps[4].result, Ok(()));
    assert!(trace.steps[4].actions.is_empty());
}

#[test]
fn late_connection_completion_after_close_is_disconnected() {
    let config = SimConfig {
        connect: Some(ConnectScript {
            delay_ms: 100,
            succeeds: true,
        }),
        ..Default::default()
    };
    let script = [event(0, Event::Start), event(50, Event::Close)];
    let trace = simulate(&config, &script).unwrap();
    assert_eq!(trace.final_state, State::Closed);
    assert_eq!(trace.steps.len(), 3);
    assert_eq!(trace.steps[1].at_ms, 50);
    assert_eq!(
        trace.steps[1].actions,
        vec![
            Action::CancelTimer { id: 1 },
            Action::Disconnect,
            Action::NotifyClosed
        ]
    );
    assert_eq!(trace.steps[2].at_ms, 100);
    assert_eq!(trace.steps[2].input, SimInput::Protocol(Event::Connected));
    assert_eq!(trace.steps[2].actions, vec![Action::Disconnect]);
    assert_eq!(trace.final_state, State::Closed);
    let failing_config = SimConfig {
        connect: Some(ConnectScript {
            delay_ms: 100,
            succeeds: false,
        }),
        ..Default::default()
    };
    let trace = simulate(&failing_config, &script).unwrap();
    assert_eq!(trace.steps.len(), 3);
    assert_eq!(
        trace.steps[2].input,
        SimInput::Protocol(Event::ConnectionFailed)
    );
    assert!(trace.steps[2].actions.is_empty());
    assert_eq!(trace.final_state, State::Closed);
}

#[test]
fn fragmented_and_coalesced_framing_input_uses_real_decoder() {
    let mut encoder = Encoder::new(Transport::Intermediate, 1024);
    let first = encoder.encode(&[1, 2, 3, 4], &[]).unwrap();
    let second = encoder.encode(&[5, 6, 7, 8], &[]).unwrap();
    let quick_ack = [1u8, 2, 3, 0x80];
    let error = encoder.encode(&(-404i32).to_le_bytes(), &[]).unwrap();
    let mut stream = Vec::new();
    stream.extend_from_slice(&first);
    stream.extend_from_slice(&second);
    stream.extend_from_slice(&quick_ack);
    stream.extend_from_slice(&error);
    let split = 3usize;
    let coalesce_at = first.len();
    let script = [
        data(10, stream[..split].to_vec()),
        data(11, stream[split..coalesce_at].to_vec()),
        data(12, stream[coalesce_at..].to_vec()),
    ];
    let trace = simulate(&SimConfig::default(), &script).unwrap();
    assert_eq!(trace.steps.len(), 3);
    assert!(trace.steps[0].items.is_empty());
    assert_eq!(trace.steps[1].items, vec![SimItem::Frame(vec![1, 2, 3, 4])]);
    assert_eq!(
        trace.steps[2].items,
        vec![
            SimItem::Frame(vec![5, 6, 7, 8]),
            SimItem::QuickAck(0x8003_0201),
            SimItem::TransportError(-404)
        ]
    );
    assert!(trace.remaining_input.is_empty());
    let config = SimConfig {
        limits: ResourceLimits {
            max_buffer_bytes: 4,
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        simulate(&config, &[data(0, stream)]),
        Err(SimError::Buffer(mtcore_buffer::BufferError::LimitExceeded))
    );
}

#[test]
fn full_transport_fragmented_byte_stream_preserves_sequence() {
    let mut encoder = Encoder::new(Transport::Full, 1024);
    let mut stream = encoder.encode(&[1, 2, 3, 4], &[]).unwrap();
    stream.extend_from_slice(&encoder.encode(&[5, 6, 7, 8], &[]).unwrap());
    let script: Vec<ScriptedEvent> = stream
        .iter()
        .enumerate()
        .map(|(index, byte)| data(index as u64, vec![*byte]))
        .collect();
    let config = SimConfig {
        transport: Transport::Full,
        ..Default::default()
    };
    let trace = simulate(&config, &script).unwrap();
    let items: Vec<SimItem> = trace
        .steps
        .into_iter()
        .flat_map(|step| step.items)
        .collect();
    assert_eq!(
        items,
        vec![
            SimItem::Frame(vec![1, 2, 3, 4]),
            SimItem::Frame(vec![5, 6, 7, 8])
        ]
    );
    assert!(trace.remaining_input.is_empty());
    let partial = simulate(&config, &[data(0, vec![16, 0, 0])]).unwrap();
    assert_eq!(partial.remaining_input, vec![16, 0, 0]);
}

#[test]
fn backpressure_then_drain_and_retry() {
    let config = SimConfig {
        limits: ResourceLimits {
            max_pending_actions: 2,
            ..Default::default()
        },
        connect: Some(ConnectScript {
            delay_ms: 5,
            succeeds: true,
        }),
        auto_drain: false,
        ..Default::default()
    };
    let script = [
        event(0, Event::Start),
        ScriptedEvent {
            at_ms: 6,
            input: SimInput::Drain,
        },
        event(7, Event::Connected),
    ];
    let trace = simulate(&config, &script).unwrap();
    assert_eq!(trace.final_state, State::Connected);
    assert_eq!(trace.final_time_ms, 7);
    assert_eq!(trace.steps.len(), 4);
    assert_eq!(trace.steps[0].result, Ok(()));
    assert_eq!(trace.steps[0].actions.len(), 2);
    assert_eq!(trace.steps[1].at_ms, 5);
    assert_eq!(trace.steps[1].result, Err(EngineError::Backpressure));
    assert!(trace.steps[1].actions.is_empty());
    assert_eq!(trace.steps[2].input, SimInput::Drain);
    assert_eq!(trace.steps[3].at_ms, 7);
    assert_eq!(trace.steps[3].result, Ok(()));
    assert_eq!(
        trace.steps[3].actions,
        vec![Action::CancelTimer { id: 1 }, Action::NotifyConnected]
    );
}

#[test]
fn bounded_queue_step_limit_and_time_overflow() {
    assert_eq!(
        simulate(
            &SimConfig {
                max_queue: 1,
                ..Default::default()
            },
            &[event(0, Event::Start), event(1, Event::Close)]
        ),
        Err(SimError::QueueFull)
    );
    assert_eq!(
        simulate(
            &SimConfig {
                max_queue: 1,
                ..Default::default()
            },
            &[event(0, Event::Start)]
        ),
        Err(SimError::QueueFull)
    );
    assert_eq!(
        simulate(
            &SimConfig {
                max_steps: 1,
                ..Default::default()
            },
            &[event(0, Event::Start), event(5, Event::Close)]
        ),
        Err(SimError::StepLimitExceeded)
    );
    assert_eq!(
        simulate(
            &SimConfig {
                connect: None,
                ..Default::default()
            },
            &[event(u64::MAX - 5, Event::Start)]
        ),
        Err(SimError::TimeOverflow)
    );
    assert_eq!(
        simulate(
            &SimConfig {
                connect: Some(ConnectScript {
                    delay_ms: u64::MAX,
                    succeeds: true,
                }),
                ..Default::default()
            },
            &[event(1, Event::Start)]
        ),
        Err(SimError::TimeOverflow)
    );
}

#[test]
fn same_timestamp_events_break_ties_by_insertion_order() {
    let config = SimConfig {
        connect: Some(ConnectScript {
            delay_ms: 0,
            succeeds: true,
        }),
        ..Default::default()
    };
    let script = [event(0, Event::Start), event(0, Event::Close)];
    let trace = simulate(&config, &script).unwrap();
    assert_eq!(trace.steps.len(), 3);
    assert_eq!(trace.steps[0].input, SimInput::Protocol(Event::Start));
    assert_eq!(trace.steps[1].input, SimInput::Protocol(Event::Close));
    assert_eq!(trace.steps[2].input, SimInput::Protocol(Event::Connected));
    assert_eq!(trace.steps[2].actions, vec![Action::Disconnect]);
    assert_eq!(trace.final_state, State::Closed);
    let reversed = [event(0, Event::Close), event(0, Event::Start)];
    let trace = simulate(&config, &reversed).unwrap();
    assert_eq!(trace.steps.len(), 2);
    assert_eq!(trace.steps[0].input, SimInput::Protocol(Event::Close));
    assert_eq!(trace.steps[1].result, Err(EngineError::InvalidTransition));
    assert_eq!(trace.final_state, State::Closed);
}

#[test]
fn trace_steps_are_cloneable_and_comparable() {
    let config = SimConfig::default();
    let script = [event(0, Event::Start), event(10, Event::Close)];
    let first = simulate(&config, &script).unwrap();
    let second = simulate(&config, &script).unwrap();
    let step: &SimStep = &first.steps[0];
    assert_eq!(step.clone(), first.steps[0]);
    assert_eq!(first, second);
}

#[test]
fn component_resource_limits_are_enforced_independently() {
    let limits = ResourceLimits {
        max_frame_bytes: 4,
        max_buffer_bytes: 8,
        max_pending_actions: 2,
        ..Default::default()
    };
    let config = SimConfig {
        limits,
        connect: None,
        auto_drain: false,
        ..Default::default()
    };
    let frame = [4, 0, 0, 0, 1, 2, 3, 4];
    let script = [
        event(0, Event::Start),
        data(1, &frame[..3]),
        data(2, &frame[3..]),
    ];
    let trace = simulate(&config, &script).unwrap();
    assert_eq!(trace.steps[2].items, vec![SimItem::Frame(vec![1, 2, 3, 4])]);
    assert_eq!(trace.steps[3].result, Err(EngineError::Backpressure));
    assert_eq!(trace.final_state, State::Connecting);
    let oversized_header = [8, 0, 0, 0];
    assert_eq!(
        simulate(&config, &[data(0, oversized_header)]),
        Err(SimError::Frame(mtcore_framing::FrameError::LimitExceeded))
    );
    let too_much_buffered = [4, 0, 0, 0, 1, 2, 3, 4, 9];
    assert_eq!(
        simulate(&config, &[data(0, too_much_buffered)]),
        Err(SimError::Buffer(mtcore_buffer::BufferError::LimitExceeded))
    );
}
