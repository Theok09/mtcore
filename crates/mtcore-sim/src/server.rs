use crate::scenario::ConnectScript;
use mtcore_protocol::lifecycle::Event;

pub fn connect_result(script: ConnectScript) -> Event {
    if script.succeeds {
        Event::Connected
    } else {
        Event::ConnectionFailed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_connection_outcomes_to_events() {
        assert_eq!(
            connect_result(ConnectScript {
                delay_ms: 0,
                succeeds: true
            }),
            Event::Connected
        );
        assert_eq!(
            connect_result(ConnectScript {
                delay_ms: 5,
                succeeds: false
            }),
            Event::ConnectionFailed
        );
    }
}
