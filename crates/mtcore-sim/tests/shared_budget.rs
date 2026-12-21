use mtcore_buffer::{BufferError, LimitedBuffer};
use mtcore_tl::{EncodeError, TlWriter};
use mtcore_types::MemoryBudget;

#[test]
fn shared_budget_tracks_two_components_and_releases() {
    let budget = MemoryBudget::new(12);
    let mut buffer = LimitedBuffer::with_budget(20, &budget);
    let mut writer = TlWriter::with_budget(20, &budget);
    buffer.extend(b"12345678").unwrap();
    writer.write_u32(3).unwrap();
    assert_eq!(budget.used(), 12);
    assert_eq!(writer.write_u32(4), Err(EncodeError::LimitExceeded));
    assert_eq!(buffer.extend(b"x"), Err(BufferError::LimitExceeded));
    assert_eq!(buffer.as_slice(), b"12345678");
    assert_eq!(writer.as_slice(), &3u32.to_le_bytes());
    buffer.consume(4).unwrap();
    assert_eq!(budget.used(), 8);
    writer.write_u32(4).unwrap();
    assert_eq!(budget.used(), 12);
    let output = writer.into_vec();
    assert_eq!(output.len(), 8);
    assert_eq!(budget.used(), 4);
    drop(buffer);
    assert_eq!(budget.used(), 0);
}

#[test]
fn concurrent_reservations_cannot_exceed_budget() {
    let budget = MemoryBudget::new(100);
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let budget = budget.clone();
            std::thread::spawn(move || {
                for _ in 0..1000 {
                    let mut lease = budget.reservation();
                    if lease.try_grow(40).is_ok() {
                        assert!(budget.used() <= budget.limit());
                    }
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(budget.used(), 0);
}

#[test]
fn frame_keeps_shared_budget_until_ownership_is_released() {
    use mtcore_framing::{Encoder, FrameError, Transport};
    let budget = MemoryBudget::new(20);
    let mut buffer = LimitedBuffer::with_budget(20, &budget);
    let mut writer = TlWriter::with_budget(20, &budget);
    buffer.extend(b"abcd").unwrap();
    writer.write_u32(42).unwrap();
    let mut encoder = Encoder::new(Transport::Full, 16);
    assert!(matches!(
        encoder.encode_budgeted(writer.as_slice(), &[], false, &budget),
        Err(FrameError::LimitExceeded)
    ));
    assert_eq!(budget.used(), 8);
    buffer.clear();
    let frame = encoder
        .encode_budgeted(writer.as_slice(), &[], false, &budget)
        .unwrap();
    assert_eq!(frame.charged_bytes(), 16);
    assert_eq!(budget.used(), 20);
    assert_eq!(&frame.as_slice()[4..8], &[0, 0, 0, 0]);
    drop(writer);
    assert_eq!(budget.used(), 16);
    let bytes = frame.into_vec();
    assert_eq!(bytes.len(), 16);
    assert_eq!(budget.used(), 0);
}

#[test]
fn rejected_framing_releases_reservation_and_preserves_sequence() {
    use mtcore_framing::{Encoder, FrameError, Transport};
    let budget = MemoryBudget::new(64);
    let mut encoder = Encoder::new(Transport::Full, 16);
    assert!(matches!(
        encoder.encode_budgeted(&[1, 2, 3], &[], false, &budget),
        Err(FrameError::InvalidLength)
    ));
    assert_eq!(budget.used(), 0);
    let frame = encoder
        .encode_budgeted(&[1, 2, 3, 4], &[], false, &budget)
        .unwrap();
    assert_eq!(&frame.as_slice()[4..8], &[0, 0, 0, 0]);
    drop(frame);
    assert_eq!(budget.used(), 0);
}

#[test]
fn action_queue_shares_budget_and_backpressure_is_atomic() {
    use mtcore_sim::lifecycle::{Action, Actions, Engine, EngineError, Event, State};
    let action_bytes = std::mem::size_of::<Action>();
    let budget = MemoryBudget::new(action_bytes * 2 + 4);
    let mut buffer = LimitedBuffer::with_budget(4, &budget);
    buffer.extend(b"data").unwrap();
    let mut actions = Actions::with_budget(&budget);
    let mut engine = Engine::new(Default::default());
    engine.step(Event::Start, &mut actions).unwrap();
    assert_eq!(budget.used(), action_bytes * 2 + 4);
    assert_eq!(
        engine.step(Event::Connected, &mut actions),
        Err(EngineError::Backpressure)
    );
    assert_eq!(engine.state(), State::Connecting);
    assert_eq!(actions.len(), 2);
    actions.clear();
    assert_eq!(budget.used(), 4);
    engine.step(Event::Connected, &mut actions).unwrap();
    drop(actions);
    assert_eq!(budget.used(), 4);
}

#[test]
fn simulation_shares_budget_with_existing_writer_and_releases_on_error() {
    use mtcore_sim::lifecycle::{Action, Event};
    use mtcore_sim::{ScriptedEvent, SimConfig, SimError, SimInput, simulate_with_budget};
    let action_bytes = std::mem::size_of::<Action>();
    let budget = MemoryBudget::new(action_bytes * 2 + 4);
    let mut writer = TlWriter::with_budget(4, &budget);
    writer.write_u32(7).unwrap();
    let config = SimConfig {
        connect: None,
        auto_drain: false,
        ..Default::default()
    };
    let script = [
        ScriptedEvent {
            at_ms: 0,
            input: SimInput::Protocol(Event::Start),
        },
        ScriptedEvent {
            at_ms: 1,
            input: SimInput::Data(vec![4, 0, 0]),
        },
    ];
    assert_eq!(
        simulate_with_budget(&config, &script, &budget),
        Err(SimError::Buffer(BufferError::LimitExceeded))
    );
    assert_eq!(budget.used(), 4);
    drop(writer);
    assert_eq!(budget.used(), 0);
}

#[test]
fn simulation_budget_releases_after_success() {
    use mtcore_sim::{ScriptedEvent, SimConfig, SimInput, simulate_with_budget};
    let budget = MemoryBudget::new(8);
    let config = SimConfig::default();
    let frame = [4, 0, 0, 0, 1, 2, 3, 4];
    let script = [ScriptedEvent {
        at_ms: 0,
        input: SimInput::Data(frame.to_vec()),
    }];
    let trace = simulate_with_budget(&config, &script, &budget).unwrap();
    assert_eq!(trace.steps[0].items.len(), 1);
    assert_eq!(budget.used(), 0);
}
