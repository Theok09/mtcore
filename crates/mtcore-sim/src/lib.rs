#![forbid(unsafe_code)]

pub mod chaos;
pub mod clock;
pub mod network;
pub mod replay;
pub mod scenario;
pub mod server;

pub use chaos::{ChaosEvent, ChaosLink, ChaosPlan};
pub use clock::VirtualClock;
pub use mtcore_protocol::lifecycle;
pub use replay::{replay, simulate, simulate_with_budget};
pub use scenario::{
    ConnectScript, ScheduledKind, ScriptedEvent, SimConfig, SimError, SimInput, SimItem, SimStep,
    SimTrace,
};

#[cfg(test)]
mod tests {
    use super::*;
    use mtcore_protocol::lifecycle::{Event, State};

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
