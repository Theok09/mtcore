use crate::client::{ClientError, MtProtoClient};
use mtcore_protocol::Incoming;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const READ_SLICE: Duration = Duration::from_millis(20);

pub enum Outcome {
    Body(Vec<u8>),
    Failed(ClientError),
}

struct Command {
    body: Vec<u8>,
    content_related: bool,
    timeout: Duration,
    reply: Sender<Outcome>,
}

struct Waiting {
    reply: Sender<Outcome>,
    deadline: Instant,
}

pub struct ConcurrentClient {
    commands: Option<Sender<Command>>,
    capacity: Arc<AtomicUsize>,
    max_in_flight: usize,
    worker: Option<JoinHandle<()>>,
}

impl ConcurrentClient {
    pub fn start(mut client: MtProtoClient, max_in_flight: usize) -> Result<Self, ClientError> {
        if max_in_flight == 0 {
            return Err(ClientError::Unsupported);
        }
        client.set_read_timeout(READ_SLICE)?;
        let (sender, receiver) = mpsc::channel();
        let capacity = Arc::new(AtomicUsize::new(0));
        let worker_capacity = Arc::clone(&capacity);
        let worker = thread::Builder::new()
            .name("mtcore-inflight".to_string())
            .spawn(move || run(client, receiver, worker_capacity))
            .map_err(|_| ClientError::Unsupported)?;
        Ok(Self {
            commands: Some(sender),
            capacity,
            max_in_flight,
            worker: Some(worker),
        })
    }

    pub fn submit(
        &self,
        body: Vec<u8>,
        content_related: bool,
        timeout: Duration,
    ) -> Result<Pending, ClientError> {
        if !self.reserve() {
            return Err(ClientError::Overloaded);
        }
        let (reply, receiver) = mpsc::channel();
        let command = Command {
            body,
            content_related,
            timeout,
            reply,
        };
        let sender = match &self.commands {
            Some(sender) => sender,
            None => {
                self.capacity.fetch_sub(1, Ordering::SeqCst);
                return Err(ClientError::Closed);
            }
        };
        if sender.send(command).is_err() {
            self.capacity.fetch_sub(1, Ordering::SeqCst);
            return Err(ClientError::Closed);
        }
        Ok(Pending { receiver })
    }

    pub fn in_flight(&self) -> usize {
        self.capacity.load(Ordering::SeqCst)
    }

    pub fn shutdown(&mut self) {
        self.commands = None;
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }

    fn reserve(&self) -> bool {
        let mut current = self.capacity.load(Ordering::SeqCst);
        loop {
            if current >= self.max_in_flight {
                return false;
            }
            match self.capacity.compare_exchange(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for ConcurrentClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub struct Pending {
    receiver: Receiver<Outcome>,
}

impl Pending {
    pub fn wait(self) -> Result<Vec<u8>, ClientError> {
        match self.receiver.recv() {
            Ok(Outcome::Body(body)) => Ok(body),
            Ok(Outcome::Failed(error)) => Err(error),
            Err(_) => Err(ClientError::Closed),
        }
    }

    pub fn try_wait(&self) -> Option<Result<Vec<u8>, ClientError>> {
        match self.receiver.try_recv() {
            Ok(Outcome::Body(body)) => Some(Ok(body)),
            Ok(Outcome::Failed(error)) => Some(Err(error)),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => Some(Err(ClientError::Closed)),
        }
    }
}

struct InFlight {
    commands: Receiver<Command>,
    waiting: HashMap<i64, Waiting>,
    capacity: Arc<AtomicUsize>,
}

fn run(mut client: MtProtoClient, commands: Receiver<Command>, capacity: Arc<AtomicUsize>) {
    let mut state = InFlight {
        commands,
        waiting: HashMap::new(),
        capacity,
    };
    let mut closing = false;
    loop {
        loop {
            match state.commands.try_recv() {
                Ok(command) => dispatch(&mut client, &mut state, command),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    closing = true;
                    break;
                }
            }
        }
        expire(&mut client, &mut state);
        if closing && state.waiting.is_empty() {
            let _ = client.close();
            return;
        }
        if state.waiting.is_empty() && !closing {
            match state.commands.recv_timeout(READ_SLICE) {
                Ok(command) => dispatch(&mut client, &mut state, command),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => closing = true,
            }
            continue;
        }
        match client.read_frame() {
            Ok(Some(incoming)) => {
                for item in incoming {
                    route(&mut client, &mut state, item);
                }
            }
            Ok(None) => {}
            Err(ClientError::Timeout) => {}
            Err(error) => {
                fail_all(&mut state, error);
                let _ = client.close();
                return;
            }
        }
    }
}

fn dispatch(client: &mut MtProtoClient, state: &mut InFlight, command: Command) {
    let now = client.now();
    let encoded = client.encode(&command.body, command.content_related, now);
    let (payload, message_id) = match encoded {
        Ok(encoded) => encoded,
        Err(error) => {
            state.capacity.fetch_sub(1, Ordering::SeqCst);
            let _ = command.reply.send(Outcome::Failed(error));
            return;
        }
    };
    if let Err(error) = client.send_payload(&payload) {
        state.capacity.fetch_sub(1, Ordering::SeqCst);
        let _ = command.reply.send(Outcome::Failed(error));
        return;
    }
    state.waiting.insert(
        message_id,
        Waiting {
            reply: command.reply,
            deadline: Instant::now() + command.timeout,
        },
    );
}

fn route(client: &mut MtProtoClient, state: &mut InFlight, incoming: Incoming) {
    match incoming {
        Incoming::RpcResult { request_id, body } => {
            settle(client, state, request_id, Outcome::Body(body))
        }
        Incoming::RpcError {
            request_id,
            code,
            message,
        } => {
            let error = if let Some(dc) = crate::rpc::migration_target(&message) {
                ClientError::Migration { dc }
            } else if let Some(seconds) = mtcore_protocol::flood_wait_seconds(&message) {
                ClientError::FloodWait { seconds }
            } else {
                ClientError::Rpc { code, message }
            };
            settle(client, state, request_id, Outcome::Failed(error))
        }
        Incoming::BadMessage { bad_message_id, .. } => {
            if state.waiting.contains_key(&bad_message_id) {
                client.expire(bad_message_id);
            } else {
                let _ = client.consume(incoming);
            }
        }
        Incoming::BadServerSalt {
            bad_message_id,
            new_salt,
            ..
        } => {
            let _ = client.adopt_salt(new_salt);
            if state.waiting.contains_key(&bad_message_id) {
                client.expire(bad_message_id);
            }
        }
        other => {
            let _ = client.consume(other);
        }
    }
}

fn settle(client: &mut MtProtoClient, state: &mut InFlight, message_id: i64, outcome: Outcome) {
    if let Some(entry) = state.waiting.remove(&message_id) {
        state.capacity.fetch_sub(1, Ordering::SeqCst);
        let _ = client.acknowledge(message_id);
        if entry.reply.send(outcome).is_err() {
            client.expire(message_id);
        }
    }
}

fn expire(client: &mut MtProtoClient, state: &mut InFlight) {
    let now = Instant::now();
    let expired: Vec<i64> = state
        .waiting
        .iter()
        .filter(|(_, entry)| entry.deadline <= now)
        .map(|(id, _)| *id)
        .collect();
    for id in expired {
        if let Some(entry) = state.waiting.remove(&id) {
            state.capacity.fetch_sub(1, Ordering::SeqCst);
            client.expire(id);
            let _ = entry.reply.send(Outcome::Failed(ClientError::Timeout));
        }
    }
}

fn fail_all(state: &mut InFlight, error: ClientError) {
    let reason = error.to_string();
    let ids: Vec<i64> = state.waiting.keys().copied().collect();
    for id in ids {
        if let Some(entry) = state.waiting.remove(&id) {
            state.capacity.fetch_sub(1, Ordering::SeqCst);
            let _ = entry.reply.send(Outcome::Failed(ClientError::Aborted {
                reason: reason.clone(),
            }));
        }
    }
}
