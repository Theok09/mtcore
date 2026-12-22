use crate::client::{ClientError, MtProtoClient};
use mtcore_protocol::Incoming;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const READ_SLICE: Duration = Duration::from_millis(20);
const BATCH_LIMIT: usize = 64;

pub enum Outcome {
    Body(Vec<u8>),
    Failed(ClientError),
}

struct Command {
    body: Vec<u8>,
    content_related: bool,
    timeout: Duration,
    cutoff: Option<Instant>,
    reply: Sender<Outcome>,
    cancelled: Arc<AtomicBool>,
}

struct Waiting {
    reply: Sender<Outcome>,
    deadline: Instant,
    window: Duration,
    cutoff: Option<Instant>,
    bytes: usize,
}

pub struct ConcurrentClient {
    commands: Option<Sender<Command>>,
    anchor: Instant,
    call_deadline: Option<Duration>,
    capacity: Arc<AtomicUsize>,
    bytes: Arc<AtomicUsize>,
    max_in_flight: usize,
    max_bytes: usize,
    worker: Option<JoinHandle<()>>,
}

impl ConcurrentClient {
    pub fn start(client: MtProtoClient, max_in_flight: usize) -> Result<Self, ClientError> {
        Self::start_with_budget(client, max_in_flight, usize::MAX)
    }

    pub fn start_with_budget(
        client: MtProtoClient,
        max_in_flight: usize,
        max_bytes: usize,
    ) -> Result<Self, ClientError> {
        Self::start_full(client, max_in_flight, max_bytes, None)
    }

    pub fn start_full(
        mut client: MtProtoClient,
        max_in_flight: usize,
        max_bytes: usize,
        call_deadline: Option<Duration>,
    ) -> Result<Self, ClientError> {
        if max_in_flight == 0 || max_bytes == 0 {
            return Err(ClientError::Unsupported);
        }
        client.set_read_timeout(READ_SLICE)?;
        let anchor = client.clock().now();
        let (sender, receiver) = mpsc::channel();
        let capacity = Arc::new(AtomicUsize::new(0));
        let bytes = Arc::new(AtomicUsize::new(0));
        let worker_capacity = Arc::clone(&capacity);
        let worker_bytes = Arc::clone(&bytes);
        let worker = thread::Builder::new()
            .name("mtcore-inflight".to_string())
            .spawn(move || {
                run(
                    client,
                    receiver,
                    worker_capacity,
                    worker_bytes,
                    call_deadline,
                )
            })
            .map_err(|_| ClientError::Unsupported)?;
        Ok(Self {
            commands: Some(sender),
            anchor,
            call_deadline,
            capacity,
            bytes,
            max_in_flight,
            max_bytes,
            worker: Some(worker),
        })
    }

    pub fn available_bytes(&self) -> usize {
        self.max_bytes
            .saturating_sub(self.bytes.load(Ordering::SeqCst))
    }

    pub fn available_requests(&self) -> usize {
        self.max_in_flight
            .saturating_sub(self.capacity.load(Ordering::SeqCst))
    }

    pub fn queued_bytes(&self) -> usize {
        self.bytes.load(Ordering::SeqCst)
    }

    pub fn is_ready(&self, body_bytes: usize) -> bool {
        self.available_requests() > 0 && self.available_bytes() >= body_bytes
    }

    pub fn submit(
        &self,
        body: Vec<u8>,
        content_related: bool,
        timeout: Duration,
    ) -> Result<Pending, ClientError> {
        let reserved = body.len();
        if !self.reserve(reserved) {
            return Err(ClientError::Overloaded);
        }
        let (reply, receiver) = mpsc::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let command = Command {
            body,
            content_related,
            timeout,
            cutoff: self.call_deadline.map(|limit| self.anchor + limit),
            reply,
            cancelled: Arc::clone(&cancelled),
        };
        let sender = match &self.commands {
            Some(sender) => sender,
            None => {
                self.capacity.fetch_sub(1, Ordering::SeqCst);
                return Err(ClientError::Closed);
            }
        };
        if sender.send(command).is_err() {
            self.release(reserved);
            return Err(ClientError::Closed);
        }
        Ok(Pending {
            receiver,
            cancelled,
        })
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

    fn reserve(&self, bytes: usize) -> bool {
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
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        let mut current = self.bytes.load(Ordering::SeqCst);
        loop {
            if current.saturating_add(bytes) > self.max_bytes {
                self.capacity.fetch_sub(1, Ordering::SeqCst);
                return false;
            }
            match self.bytes.compare_exchange(
                current,
                current + bytes,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    fn release(&self, bytes: usize) {
        self.capacity.fetch_sub(1, Ordering::SeqCst);
        if bytes > 0 {
            self.bytes.fetch_sub(bytes, Ordering::SeqCst);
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
    cancelled: Arc<AtomicBool>,
}

impl Pending {
    pub fn wait(self) -> Result<Vec<u8>, ClientError> {
        match self.receiver.recv() {
            Ok(Outcome::Body(body)) => Ok(body),
            Ok(Outcome::Failed(error)) => Err(error),
            Err(_) => Err(ClientError::Closed),
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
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
    bytes: Arc<AtomicUsize>,
}

fn run(
    mut client: MtProtoClient,
    commands: Receiver<Command>,
    capacity: Arc<AtomicUsize>,
    bytes: Arc<AtomicUsize>,
    call_deadline: Option<Duration>,
) {
    let mut state = InFlight {
        commands,
        waiting: HashMap::new(),
        capacity,
        bytes,
    };
    let mut closing = false;
    let mut reconnected = false;
    let mut batch: Vec<Command> = Vec::with_capacity(BATCH_LIMIT);
    loop {
        loop {
            batch.clear();
            let mut disconnected = false;
            while batch.len() < BATCH_LIMIT {
                match state.commands.try_recv() {
                    Ok(command) => batch.push(command),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
            if !batch.is_empty() {
                dispatch_batch(&mut client, &mut state, &mut batch);
            }
            if disconnected {
                closing = true;
                break;
            }
            if batch.capacity() == BATCH_LIMIT && batch.len() == BATCH_LIMIT {
                continue;
            }
            break;
        }
        let _ = call_deadline;
        expire(&mut client, &mut state);
        if closing && state.waiting.is_empty() {
            let _ = client.close();
            return;
        }
        if state.waiting.is_empty() && !closing {
            match state.commands.recv_timeout(READ_SLICE) {
                Ok(command) => {
                    batch.clear();
                    batch.push(command);
                    while batch.len() < BATCH_LIMIT {
                        match state.commands.try_recv() {
                            Ok(command) => batch.push(command),
                            Err(_) => break,
                        }
                    }
                    dispatch_batch(&mut client, &mut state, &mut batch);
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => closing = true,
            }
            continue;
        }
        match client.read_frame() {
            Ok(Some(incoming)) => {
                reconnected = false;
                for item in incoming {
                    route(&mut client, &mut state, item);
                }
            }
            Ok(None) | Err(ClientError::Timeout) => {
                if client.clock().is_virtual() {
                    client.clock().sleep(READ_SLICE);
                }
            }
            Err(error) if matches!(error, ClientError::Network(_)) && !reconnected => {
                reconnected = true;
                recover(&mut client, &mut state);
            }
            Err(error) => {
                fail_all(&mut state, error);
                let _ = client.close();
                return;
            }
        }
    }
}

fn dispatch_batch(client: &mut MtProtoClient, state: &mut InFlight, batch: &mut Vec<Command>) {
    for index in (0..batch.len()).rev() {
        if batch[index].cancelled.load(Ordering::SeqCst) {
            let command = batch.swap_remove(index);
            state.release(command.body.len());
            let _ = command.reply.send(Outcome::Failed(ClientError::Cancelled));
        }
    }
    if batch.is_empty() {
        return;
    }
    let now = client.now();
    if batch.len() == 1 {
        dispatch_one(client, state, &batch[0], now);
        return;
    }
    let bodies: Vec<(Vec<u8>, bool)> = batch
        .iter()
        .map(|command| (command.body.clone(), command.content_related))
        .collect();
    match client.encode_container(&bodies, now) {
        Ok((payload, ids)) if ids.len() == batch.len() => {
            if client.send_payload(&payload).is_err() {
                for command in batch.iter() {
                    state.release(command.body.len());
                    let _ = command.reply.send(Outcome::Failed(ClientError::Closed));
                }
                return;
            }
            for (command, message_id) in batch.iter().zip(ids) {
                let deadline = command
                    .cutoff
                    .map_or(client.clock().now() + command.timeout, |cutoff| {
                        (client.clock().now() + command.timeout).min(cutoff)
                    });
                state.waiting.insert(
                    message_id,
                    Waiting {
                        reply: command.reply.clone(),
                        deadline,
                        window: command.timeout,
                        cutoff: command.cutoff,
                        bytes: command.body.len(),
                    },
                );
            }
        }
        Ok(_) => {
            for command in batch.iter() {
                dispatch_one(client, state, command, now);
            }
        }
        Err(error) => {
            let reason = error.to_string();
            for command in batch.iter() {
                state.release(command.body.len());
                let _ = command.reply.send(Outcome::Failed(ClientError::Aborted {
                    reason: reason.clone(),
                }));
            }
        }
    }
}

fn dispatch_one(client: &mut MtProtoClient, state: &mut InFlight, command: &Command, at: i64) {
    let bytes = command.body.len();
    let (payload, message_id) = match client.encode(&command.body, command.content_related, at) {
        Ok(encoded) => encoded,
        Err(error) => {
            state.release(bytes);
            let _ = command.reply.send(Outcome::Failed(error));
            return;
        }
    };
    if let Err(error) = client.send_payload(&payload) {
        state.release(bytes);
        let _ = command.reply.send(Outcome::Failed(error));
        return;
    }
    state.waiting.insert(
        message_id,
        Waiting {
            reply: command.reply.clone(),
            deadline: command
                .cutoff
                .map_or(client.clock().now() + command.timeout, |cutoff| {
                    (client.clock().now() + command.timeout).min(cutoff)
                }),
            window: command.timeout,
            cutoff: command.cutoff,
            bytes,
        },
    );
}

impl InFlight {
    fn release(&self, bytes: usize) {
        self.capacity.fetch_sub(1, Ordering::SeqCst);
        if bytes > 0 {
            self.bytes.fetch_sub(bytes, Ordering::SeqCst);
        }
    }
}

fn route(client: &mut MtProtoClient, state: &mut InFlight, incoming: Incoming) {
    match incoming {
        Incoming::RpcResult { request_id, body } => {
            settle(client, state, request_id, Outcome::Body(body.to_vec()))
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

fn resend_one(client: &mut MtProtoClient, state: &mut InFlight, message_id: i64) {
    let Some(body) = client.body_of(message_id) else {
        finish(
            client,
            state,
            message_id,
            Outcome::Failed(ClientError::Unconfirmed { message_id }),
        );
        return;
    };
    let at = client.now();
    let encoded = client.encode(&body, true, at);
    let (payload, new_id) = match encoded {
        Ok(encoded) => encoded,
        Err(error) => {
            finish(client, state, message_id, Outcome::Failed(error));
            return;
        }
    };
    if let Err(error) = client.send_payload(&payload) {
        finish(client, state, message_id, Outcome::Failed(error));
        return;
    }
    if let Some(entry) = state.waiting.remove(&message_id) {
        state.waiting.insert(new_id, entry);
    }
}

fn recover(client: &mut MtProtoClient, state: &mut InFlight) {
    if client.reconnect().is_err() {
        fail_all(
            state,
            ClientError::Aborted {
                reason: "the connection could not be re-established".to_string(),
            },
        );
        return;
    }
    let pending: Vec<i64> = state.waiting.keys().copied().collect();
    for message_id in pending {
        match client.confirm(message_id) {
            Ok(crate::client::Recovery::Wait) => {}
            Ok(crate::client::Recovery::Resend) => resend_one(client, state, message_id),
            Err(error) => finish(client, state, message_id, Outcome::Failed(error)),
        }
    }
}

fn finish(client: &mut MtProtoClient, state: &mut InFlight, message_id: i64, outcome: Outcome) {
    if let Some(entry) = state.waiting.remove(&message_id) {
        state.release(entry.bytes);
        client.expire(message_id);
        let _ = entry.reply.send(outcome);
    }
}

fn settle(client: &mut MtProtoClient, state: &mut InFlight, message_id: i64, outcome: Outcome) {
    if let Some(entry) = state.waiting.remove(&message_id) {
        state.release(entry.bytes);
        let _ = client.acknowledge(message_id);
        if entry.reply.send(outcome).is_err() {
            client.expire(message_id);
        }
    }
}

fn expire(client: &mut MtProtoClient, state: &mut InFlight) {
    let now = client.clock().now();
    let expired: Vec<i64> = state
        .waiting
        .iter()
        .filter(|(_, entry)| entry.deadline <= now)
        .map(|(id, _)| *id)
        .collect();
    for id in expired {
        if let Some(entry) = state.waiting.get(&id) {
            if entry
                .cutoff
                .is_some_and(|cutoff| client.clock().now() >= cutoff)
            {
                finish(
                    client,
                    state,
                    id,
                    Outcome::Failed(ClientError::DeadlineExceeded),
                );
                continue;
            }
        }
        let recovered = client.confirm(id);
        match recovered {
            Ok(crate::client::Recovery::Wait) => {
                if let Some(entry) = state.waiting.get_mut(&id) {
                    let next = client.clock().now() + entry.window;
                    entry.deadline = entry.cutoff.map_or(next, |cutoff| next.min(cutoff));
                }
            }
            Ok(crate::client::Recovery::Resend) => resend_one(client, state, id),
            Err(error) => finish(client, state, id, Outcome::Failed(error)),
        }
    }
}

fn fail_all(state: &mut InFlight, error: ClientError) {
    let reason = error.to_string();
    let ids: Vec<i64> = state.waiting.keys().copied().collect();
    for id in ids {
        if let Some(entry) = state.waiting.remove(&id) {
            state.release(entry.bytes);
            let _ = entry.reply.send(Outcome::Failed(ClientError::Aborted {
                reason: reason.clone(),
            }));
        }
    }
}
