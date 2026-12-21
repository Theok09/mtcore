#![no_main]
use libfuzzer_sys::fuzz_target;
use mtcore_protocol::lifecycle::{Actions, Engine, Event, State};
use mtcore_types::ResourceLimits;

fuzz_target!(|data: &[u8]| {
    let limit = usize::from(data.first().copied().unwrap_or(0) % 8);
    let limits = ResourceLimits {
        max_pending_actions: limit,
        ..Default::default()
    };
    let mut engine = Engine::new(limits);
    let mut actions = Actions::default();
    for chunk in data.chunks(2) {
        let id = u64::from(chunk.get(1).copied().unwrap_or(0));
        let event = match chunk[0] % 5 {
            0 => Event::Start,
            1 => Event::Connected,
            2 => Event::ConnectionFailed,
            3 => Event::Timeout { id },
            _ => Event::Close,
        };
        let before_state = engine.state();
        let before_len = actions.len();
        let result = engine.step(event, &mut actions);
        if result.is_err() {
            assert_eq!(engine.state(), before_state);
            assert_eq!(actions.len(), before_len);
        }
        assert!(actions.len() <= limit);
        assert!(matches!(
            engine.state(),
            State::Idle | State::Connecting | State::Connected | State::Closed
        ));
        if actions.len() == limit || chunk[0] % 7 == 0 {
            actions.clear();
        }
    }
});
