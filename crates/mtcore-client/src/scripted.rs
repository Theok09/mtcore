use mtcore_framing::Item;
use mtcore_framing::{Decode, Decoder, Transport};
use mtcore_network::{Link, NetworkError};
use std::collections::VecDeque;
use std::time::Duration;

pub type Responder = Box<dyn FnMut(&[u8]) -> Vec<Event> + Send>;

#[derive(Debug, Clone)]
pub enum Event {
    Deliver { frame: Vec<u8>, pieces: usize },
    Nothing,
    Disconnect,
}

pub struct ScriptedLink {
    decoder: Decoder,
    script: VecDeque<Event>,
    inbound: Vec<u8>,
    consumed: usize,
    outbound: Vec<Vec<u8>>,
    closed: bool,
    trace: Vec<String>,
    responder: Option<Responder>,
}

impl std::fmt::Debug for ScriptedLink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ScriptedLink")
            .field("pending_events", &self.script.len())
            .field("sent", &self.outbound.len())
            .field("closed", &self.closed)
            .finish()
    }
}

impl ScriptedLink {
    pub fn new(transport: Transport) -> Self {
        Self {
            decoder: Decoder::new(transport, 64 * 1024 * 1024),
            script: VecDeque::new(),
            inbound: Vec::new(),
            consumed: 0,
            outbound: Vec::new(),
            closed: false,
            trace: Vec::new(),
            responder: None,
        }
    }

    pub fn on_send(&mut self, responder: Responder) {
        self.responder = Some(responder);
    }

    pub fn push(&mut self, event: Event) {
        self.script.push_back(event);
    }

    pub fn push_frame(&mut self, frame: Vec<u8>) {
        self.push(Event::Deliver { frame, pieces: 1 });
    }

    pub fn push_fragmented(&mut self, frame: Vec<u8>, pieces: usize) {
        self.push(Event::Deliver {
            frame,
            pieces: pieces.max(1),
        });
    }

    pub fn silence(&mut self) {
        self.push(Event::Nothing);
    }

    pub fn disconnect(&mut self) {
        self.push(Event::Disconnect);
    }

    pub fn sent(&self) -> &[Vec<u8>] {
        &self.outbound
    }

    pub fn take_sent(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.outbound)
    }

    pub fn trace(&self) -> &[String] {
        &self.trace
    }

    pub fn pending_events(&self) -> usize {
        self.script.len()
    }
}

impl Link for ScriptedLink {
    fn send(
        &mut self,
        payload: &[u8],
        _padding: &[u8],
        _quick_ack: bool,
    ) -> Result<(), NetworkError> {
        if self.closed {
            return Err(NetworkError::Closed);
        }
        self.outbound.push(payload.to_vec());
        if let Some(responder) = self.responder.as_mut() {
            for event in responder(payload) {
                self.script.push_back(event);
            }
        }
        Ok(())
    }

    fn send_frame(&mut self, payload: &[u8]) -> Result<(), NetworkError> {
        self.send(payload, &[], false)
    }

    fn process_next(&mut self, visitor: &mut dyn FnMut(Item<'_>)) -> Result<bool, NetworkError> {
        if self.closed {
            return Err(NetworkError::Closed);
        }
        match self.decoder.decode(&self.inbound[self.consumed..]) {
            Ok(Decode::Item { consumed, item }) => {
                self.consumed += consumed;
                visitor(item);
                Ok(true)
            }
            Ok(Decode::Incomplete { .. }) => {
                self.compact();
                Ok(false)
            }
            Err(error) => Err(NetworkError::Frame(error)),
        }
    }

    fn read_more(&mut self) -> Result<usize, NetworkError> {
        if self.closed {
            return Err(NetworkError::Closed);
        }
        let event = match self.script.pop_front() {
            Some(event) => event,
            None => {
                self.trace.push("nothing scheduled".to_string());
                return Ok(0);
            }
        };
        match event {
            Event::Deliver { frame, pieces } => {
                let total = frame.len();
                let pieces = pieces.max(1).min(total.max(1));
                let step = total.div_ceil(pieces).max(1);
                let mut chunks: Vec<Vec<u8>> =
                    frame.chunks(step).map(|chunk| chunk.to_vec()).collect();
                let first = if chunks.is_empty() {
                    Vec::new()
                } else {
                    chunks.remove(0)
                };
                for chunk in chunks.into_iter().rev() {
                    self.script.push_front(Event::Deliver {
                        frame: chunk,
                        pieces: 1,
                    });
                }
                self.trace.push(format!(
                    "deliver {} of {} bytes, {} parts left",
                    first.len(),
                    total,
                    self.script.len()
                ));
                self.inbound.extend_from_slice(&first);
                Ok(first.len())
            }
            Event::Nothing => {
                self.trace.push("nothing".to_string());
                Ok(0)
            }
            Event::Disconnect => {
                self.trace.push("disconnect".to_string());
                self.closed = true;
                Err(NetworkError::Closed)
            }
        }
    }

    fn set_read_timeout(&mut self, _timeout: Duration) -> Result<(), NetworkError> {
        Ok(())
    }

    fn close(&mut self) -> Result<(), NetworkError> {
        self.closed = true;
        Ok(())
    }

    fn is_closed(&self) -> bool {
        self.closed
    }
}

impl ScriptedLink {
    fn compact(&mut self) {
        if self.consumed == 0 {
            return;
        }
        self.inbound.drain(..self.consumed);
        self.consumed = 0;
    }
}
