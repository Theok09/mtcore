#![forbid(unsafe_code)]
use mtcore_types::ResourceLimits;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Idle,
    Connecting,
    Connected,
    Closed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Start,
    Connected,
    ConnectionFailed,
    Timeout { id: u64 },
    Close,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Connect,
    Disconnect,
    ScheduleTimer { id: u64, after_ms: u64 },
    CancelTimer { id: u64 },
    NotifyConnected,
    NotifyClosed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineError {
    InvalidTransition,
    Backpressure,
    AllocationFailed,
    TimerIdExhausted,
}
#[derive(Debug, Default)]
pub struct Actions {
    items: Vec<Action>,
    reservation: Option<mtcore_types::Reservation>,
}
impl Actions {
    pub fn with_budget(budget: &mtcore_types::MemoryBudget) -> Self {
        Self {
            items: Vec::new(),
            reservation: Some(budget.reservation()),
        }
    }
    pub fn as_slice(&self) -> &[Action] {
        &self.items
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    pub fn clear(&mut self) {
        self.items.clear();
        if let Some(reservation) = &mut self.reservation {
            let _ = reservation.shrink(reservation.len());
        }
    }
}
#[derive(Debug)]
pub struct Engine {
    state: State,
    limits: ResourceLimits,
    timer_id: u64,
}
impl Engine {
    pub fn new(limits: ResourceLimits) -> Self {
        Self {
            state: State::Idle,
            limits,
            timer_id: 0,
        }
    }
    pub fn state(&self) -> State {
        self.state
    }
    pub fn step(&mut self, event: Event, output: &mut Actions) -> Result<(), EngineError> {
        let mut actions = [Action::Connect; 3];
        let count;
        let next;
        let timer_id;
        match (self.state, event) {
            (State::Idle, Event::Start) => {
                let id = self
                    .timer_id
                    .checked_add(1)
                    .ok_or(EngineError::TimerIdExhausted)?;
                next = State::Connecting;
                actions[0] = Action::Connect;
                actions[1] = Action::ScheduleTimer {
                    id,
                    after_ms: 10_000,
                };
                count = 2;
                timer_id = id;
            }
            (State::Idle, Event::Close) => {
                next = State::Closed;
                actions[0] = Action::NotifyClosed;
                count = 1;
                timer_id = self.timer_id;
            }
            (State::Connecting, Event::Connected) => {
                next = State::Connected;
                actions[0] = Action::CancelTimer { id: self.timer_id };
                actions[1] = Action::NotifyConnected;
                count = 2;
                timer_id = self.timer_id;
            }
            (State::Connecting, Event::ConnectionFailed) => {
                next = State::Closed;
                actions[0] = Action::CancelTimer { id: self.timer_id };
                actions[1] = Action::NotifyClosed;
                count = 2;
                timer_id = self.timer_id;
            }
            (State::Connecting, Event::Timeout { id }) if id == self.timer_id => {
                next = State::Closed;
                actions[0] = Action::Disconnect;
                actions[1] = Action::NotifyClosed;
                count = 2;
                timer_id = self.timer_id;
            }
            (State::Connecting, Event::Timeout { .. }) => {
                next = self.state;
                count = 0;
                timer_id = self.timer_id;
            }
            (State::Connecting, Event::Close) => {
                next = State::Closed;
                actions[0] = Action::CancelTimer { id: self.timer_id };
                actions[1] = Action::Disconnect;
                actions[2] = Action::NotifyClosed;
                count = 3;
                timer_id = self.timer_id;
            }
            (State::Connected, Event::ConnectionFailed) => {
                next = State::Closed;
                actions[0] = Action::NotifyClosed;
                count = 1;
                timer_id = self.timer_id;
            }
            (State::Connected, Event::Close) => {
                next = State::Closed;
                actions[0] = Action::Disconnect;
                actions[1] = Action::NotifyClosed;
                count = 2;
                timer_id = self.timer_id;
            }
            (State::Connected, Event::Timeout { .. }) => {
                next = self.state;
                count = 0;
                timer_id = self.timer_id;
            }
            (State::Closed, Event::Connected) => {
                next = State::Closed;
                actions[0] = Action::Disconnect;
                count = 1;
                timer_id = self.timer_id;
            }
            (State::Closed, Event::ConnectionFailed) => {
                next = State::Closed;
                count = 0;
                timer_id = self.timer_id;
            }
            (State::Closed, Event::Timeout { .. }) => {
                next = State::Closed;
                count = 0;
                timer_id = self.timer_id;
            }
            (State::Closed, Event::Close) => {
                next = State::Closed;
                count = 0;
                timer_id = self.timer_id;
            }
            _ => return Err(EngineError::InvalidTransition),
        }
        if output
            .items
            .len()
            .checked_add(count)
            .filter(|n| *n <= self.limits.max_pending_actions)
            .is_none()
        {
            return Err(EngineError::Backpressure);
        }
        let charge = count
            .checked_mul(std::mem::size_of::<Action>())
            .ok_or(EngineError::Backpressure)?;
        if let Some(reservation) = &mut output.reservation {
            reservation
                .try_grow(charge)
                .map_err(|_| EngineError::Backpressure)?;
        }
        if output.items.try_reserve(count).is_err() {
            if let Some(reservation) = &mut output.reservation {
                let _ = reservation.shrink(charge);
            }
            return Err(EngineError::AllocationFailed);
        }
        output.items.extend_from_slice(&actions[..count]);
        self.state = next;
        self.timer_id = timer_id;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn backpressure_is_atomic() {
        let limits = ResourceLimits {
            max_pending_actions: 1,
            ..Default::default()
        };
        let mut e = Engine::new(limits);
        let mut a = Actions::default();
        assert_eq!(e.step(Event::Start, &mut a), Err(EngineError::Backpressure));
        assert_eq!(e.state(), State::Idle);
        assert!(a.as_slice().is_empty());
    }
    #[test]
    fn old_timer_ignored() {
        let mut e = Engine::new(Default::default());
        let mut a = Actions::default();
        e.step(Event::Start, &mut a).unwrap();
        a.clear();
        e.step(Event::Timeout { id: 99 }, &mut a).unwrap();
        assert_eq!(e.state(), State::Connecting);
        assert!(a.as_slice().is_empty());
    }
    #[test]
    fn zero_capacity_rejects_actions() {
        let limits = ResourceLimits {
            max_pending_actions: 0,
            ..Default::default()
        };
        let mut e = Engine::new(limits);
        let mut a = Actions::default();
        assert_eq!(e.step(Event::Start, &mut a), Err(EngineError::Backpressure));
        assert_eq!(e.state(), State::Idle);
        assert!(a.is_empty());
    }
}
