use mtcore_protocol::lifecycle::{Action, Actions, Engine, EngineError, Event, State};
use mtcore_types::ResourceLimits;

fn engine_in(state: State) -> (Engine, Actions) {
    let mut engine = Engine::new(ResourceLimits::default());
    let mut actions = Actions::default();
    match state {
        State::Idle => {}
        State::Connecting => {
            engine.step(Event::Start, &mut actions).unwrap();
        }
        State::Connected => {
            engine.step(Event::Start, &mut actions).unwrap();
            actions.clear();
            engine.step(Event::Connected, &mut actions).unwrap();
        }
        State::Closed => {
            engine.step(Event::Start, &mut actions).unwrap();
            actions.clear();
            engine.step(Event::Close, &mut actions).unwrap();
        }
    }
    actions.clear();
    (engine, actions)
}

#[test]
fn exhaustive_transition_table() {
    use Action::{CancelTimer, Connect, Disconnect, NotifyClosed, NotifyConnected, ScheduleTimer};
    use Event::{Close, Connected, ConnectionFailed, Start, Timeout};
    use State::{Closed, Connected as ConnectedState, Connecting, Idle};
    type Case = (State, Event, Result<(), EngineError>, State, Vec<Action>);
    let cases: Vec<Case> = vec![
        (
            Idle,
            Start,
            Ok(()),
            Connecting,
            vec![
                Connect,
                ScheduleTimer {
                    id: 1,
                    after_ms: 10_000,
                },
            ],
        ),
        (
            Idle,
            Connected,
            Err(EngineError::InvalidTransition),
            Idle,
            vec![],
        ),
        (
            Idle,
            ConnectionFailed,
            Err(EngineError::InvalidTransition),
            Idle,
            vec![],
        ),
        (
            Idle,
            Timeout { id: 1 },
            Err(EngineError::InvalidTransition),
            Idle,
            vec![],
        ),
        (Idle, Close, Ok(()), Closed, vec![NotifyClosed]),
        (
            Connecting,
            Start,
            Err(EngineError::InvalidTransition),
            Connecting,
            vec![],
        ),
        (
            Connecting,
            Connected,
            Ok(()),
            ConnectedState,
            vec![CancelTimer { id: 1 }, NotifyConnected],
        ),
        (
            Connecting,
            ConnectionFailed,
            Ok(()),
            Closed,
            vec![CancelTimer { id: 1 }, NotifyClosed],
        ),
        (
            Connecting,
            Timeout { id: 1 },
            Ok(()),
            Closed,
            vec![Disconnect, NotifyClosed],
        ),
        (Connecting, Timeout { id: 99 }, Ok(()), Connecting, vec![]),
        (
            Connecting,
            Close,
            Ok(()),
            Closed,
            vec![CancelTimer { id: 1 }, Disconnect, NotifyClosed],
        ),
        (
            ConnectedState,
            Start,
            Err(EngineError::InvalidTransition),
            ConnectedState,
            vec![],
        ),
        (
            ConnectedState,
            Connected,
            Err(EngineError::InvalidTransition),
            ConnectedState,
            vec![],
        ),
        (
            ConnectedState,
            ConnectionFailed,
            Ok(()),
            Closed,
            vec![NotifyClosed],
        ),
        (
            ConnectedState,
            Timeout { id: 1 },
            Ok(()),
            ConnectedState,
            vec![],
        ),
        (
            ConnectedState,
            Timeout { id: 99 },
            Ok(()),
            ConnectedState,
            vec![],
        ),
        (
            ConnectedState,
            Close,
            Ok(()),
            Closed,
            vec![Disconnect, NotifyClosed],
        ),
        (
            Closed,
            Start,
            Err(EngineError::InvalidTransition),
            Closed,
            vec![],
        ),
        (Closed, Connected, Ok(()), Closed, vec![Disconnect]),
        (Closed, ConnectionFailed, Ok(()), Closed, vec![]),
        (Closed, Timeout { id: 1 }, Ok(()), Closed, vec![]),
        (Closed, Close, Ok(()), Closed, vec![]),
    ];
    for (state, event, expected_result, expected_state, expected_actions) in cases {
        let (mut engine, mut actions) = engine_in(state);
        let result = engine.step(event, &mut actions);
        assert_eq!(result, expected_result, "state={state:?} event={event:?}");
        assert_eq!(
            engine.state(),
            expected_state,
            "state={state:?} event={event:?}"
        );
        assert_eq!(
            actions.as_slice(),
            expected_actions,
            "state={state:?} event={event:?}"
        );
    }
}

#[test]
fn backpressure_preserves_output_and_retry_succeeds() {
    let limits = ResourceLimits {
        max_pending_actions: 2,
        ..Default::default()
    };
    let mut engine = Engine::new(limits);
    let mut actions = Actions::default();
    engine.step(Event::Start, &mut actions).unwrap();
    assert_eq!(actions.len(), 2);
    assert_eq!(
        engine.step(Event::Connected, &mut actions),
        Err(EngineError::Backpressure)
    );
    assert_eq!(engine.state(), State::Connecting);
    assert_eq!(actions.len(), 2);
    actions.clear();
    assert!(actions.is_empty());
    engine.step(Event::Connected, &mut actions).unwrap();
    assert_eq!(engine.state(), State::Connected);
    assert_eq!(
        actions.as_slice(),
        &[Action::CancelTimer { id: 1 }, Action::NotifyConnected]
    );
}

#[test]
fn late_connection_completion_is_disconnected_without_state_change() {
    let mut engine = Engine::new(ResourceLimits::default());
    let mut actions = Actions::default();
    engine.step(Event::Start, &mut actions).unwrap();
    actions.clear();
    engine.step(Event::Timeout { id: 1 }, &mut actions).unwrap();
    actions.clear();
    assert_eq!(engine.state(), State::Closed);
    engine.step(Event::Connected, &mut actions).unwrap();
    assert_eq!(engine.state(), State::Closed);
    assert_eq!(actions.as_slice(), &[Action::Disconnect]);
    actions.clear();
    engine.step(Event::Connected, &mut actions).unwrap();
    assert_eq!(actions.as_slice(), &[Action::Disconnect]);
    actions.clear();
    engine.step(Event::Close, &mut actions).unwrap();
    assert!(actions.is_empty());
    assert_eq!(engine.state(), State::Closed);
}
