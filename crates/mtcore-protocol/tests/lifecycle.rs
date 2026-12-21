use mtcore_protocol::lifecycle::{Action, Actions, Engine, EngineError, Event, State};
use mtcore_types::ResourceLimits;

#[test]
fn canceled_timer_may_arrive_after_connection() {
    let mut engine = Engine::new(Default::default());
    let mut actions = Actions::default();
    engine.step(Event::Start, &mut actions).unwrap();
    actions.clear();
    engine.step(Event::Connected, &mut actions).unwrap();
    actions.clear();
    engine.step(Event::Timeout { id: 1 }, &mut actions).unwrap();
    assert_eq!(engine.state(), State::Connected);
    assert!(actions.as_slice().is_empty());
}

#[test]
fn close_connecting_cancels_timer_and_disconnects_atomically() {
    let limits = ResourceLimits {
        max_pending_actions: 2,
        ..Default::default()
    };
    let mut engine = Engine::new(limits);
    let mut actions = Actions::default();
    engine.step(Event::Start, &mut actions).unwrap();
    actions.clear();
    assert_eq!(
        engine.step(Event::Close, &mut actions),
        Err(EngineError::Backpressure)
    );
    assert_eq!(engine.state(), State::Connecting);
    assert!(actions.as_slice().is_empty());
    let mut engine = Engine::new(Default::default());
    engine.step(Event::Start, &mut actions).unwrap();
    actions.clear();
    engine.step(Event::Close, &mut actions).unwrap();
    assert_eq!(
        actions.as_slice(),
        &[
            Action::CancelTimer { id: 1 },
            Action::Disconnect,
            Action::NotifyClosed
        ]
    );
    actions.clear();
    engine.step(Event::Timeout { id: 1 }, &mut actions).unwrap();
    assert!(actions.as_slice().is_empty());
}

#[test]
fn timeout_disconnects_pending_connection() {
    let mut engine = Engine::new(Default::default());
    let mut actions = Actions::default();
    engine.step(Event::Start, &mut actions).unwrap();
    actions.clear();
    engine.step(Event::Timeout { id: 1 }, &mut actions).unwrap();
    assert_eq!(
        actions.as_slice(),
        &[Action::Disconnect, Action::NotifyClosed]
    );
}

#[test]
fn established_connection_failure_closes_once() {
    let mut engine = Engine::new(Default::default());
    let mut actions = Actions::default();
    engine.step(Event::Start, &mut actions).unwrap();
    actions.clear();
    engine.step(Event::Connected, &mut actions).unwrap();
    actions.clear();
    engine.step(Event::ConnectionFailed, &mut actions).unwrap();
    assert_eq!(engine.state(), State::Closed);
    assert_eq!(actions.as_slice(), &[Action::NotifyClosed]);
}
