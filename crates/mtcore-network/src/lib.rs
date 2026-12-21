#![forbid(unsafe_code)]

mod obfuscate;

pub use obfuscate::{
    ObfuscatedError, ObfuscatedHeader, ObfuscatedStream, ObfuscationTarget, encode_dc_id, prepare,
};

use mtcore_buffer::{BufferError, LimitedBuffer};
use mtcore_framing::{Decode, Decoder, Encoder, FrameError, Item, Transport, client_preamble};
use mtcore_types::{MemoryBudget, ResourceLimits};
use std::io::{self, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::time::Duration;

#[derive(Debug)]
pub enum NetworkError {
    Io(io::Error),
    Frame(FrameError),
    Buffer(BufferError),
    EndOfStream,
    TruncatedStream,
    Closed,
    InvalidConfig,
}
impl std::fmt::Display for NetworkError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "network I/O error: {error}"),
            Self::Frame(error) => write!(formatter, "invalid transport frame: {error:?}"),
            Self::Buffer(error) => write!(formatter, "input buffer error: {error:?}"),
            Self::EndOfStream => formatter.write_str("connection closed by peer"),
            Self::TruncatedStream => formatter.write_str("connection closed with incomplete input"),
            Self::Closed => formatter.write_str("transport is closed"),
            Self::InvalidConfig => formatter.write_str("invalid transport configuration"),
        }
    }
}
impl std::error::Error for NetworkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Debug)]
enum Stream {
    Plain(Box<TcpStream>),
    Obfuscated(Box<ObfuscatedStream>),
}

impl Stream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => std::io::Read::read(stream, buffer),
            Self::Obfuscated(stream) => stream.read(buffer),
        }
    }

    fn write_vectored(&mut self, slices: &[std::io::IoSlice<'_>]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => std::io::Write::write_vectored(stream, slices),
            Self::Obfuscated(stream) => stream.write_vectored(slices),
        }
    }

    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.write_all(data),
            Self::Obfuscated(stream) => stream.write_all(data),
        }
    }

    fn shutdown(&mut self, how: Shutdown) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.shutdown(how),
            Self::Obfuscated(stream) => stream.shutdown(how),
        }
    }
}

pub trait Link: Send {
    fn send(&mut self, payload: &[u8], padding: &[u8], quick_ack: bool)
    -> Result<(), NetworkError>;
    fn send_frame(&mut self, payload: &[u8]) -> Result<(), NetworkError>;
    fn process_next(&mut self, visitor: &mut dyn FnMut(Item<'_>)) -> Result<bool, NetworkError>;
    fn read_more(&mut self) -> Result<usize, NetworkError>;
    fn set_read_timeout(&mut self, timeout: Duration) -> Result<(), NetworkError>;
    fn close(&mut self) -> Result<(), NetworkError>;
    fn is_closed(&self) -> bool;
}

#[derive(Debug)]
pub struct TcpTransport {
    stream: Stream,
    transport: Transport,
    input: LimitedBuffer,
    decoder: Decoder,
    encoder: Encoder,
    budget: MemoryBudget,
    max_buffer_bytes: usize,
    closed: bool,
}

impl TcpTransport {
    pub fn connect(
        address: SocketAddr,
        transport: Transport,
        limits: ResourceLimits,
        budget: MemoryBudget,
        timeout: Duration,
    ) -> Result<Self, NetworkError> {
        if timeout.is_zero() || limits.max_buffer_bytes == 0 {
            return Err(NetworkError::InvalidConfig);
        }
        let mut stream = TcpStream::connect_timeout(&address, timeout).map_err(NetworkError::Io)?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(NetworkError::Io)?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(NetworkError::Io)?;
        stream
            .write_all(client_preamble(transport))
            .map_err(NetworkError::Io)?;
        Ok(Self {
            transport,
            stream: Stream::Plain(Box::new(stream)),
            input: LimitedBuffer::with_budget(limits.max_buffer_bytes, &budget),
            decoder: Decoder::new(transport, limits.max_frame_bytes),
            encoder: Encoder::new(transport, limits.max_frame_bytes),
            budget,
            max_buffer_bytes: limits.max_buffer_bytes,
            closed: false,
        })
    }

    pub fn connect_obfuscated(
        address: SocketAddr,
        transport: Transport,
        target: ObfuscationTarget,
        limits: ResourceLimits,
        budget: MemoryBudget,
        timeout: Duration,
        random: &mut dyn mtcore_crypto::RandomSource,
    ) -> Result<Self, NetworkError> {
        if timeout.is_zero() || limits.max_buffer_bytes == 0 {
            return Err(NetworkError::InvalidConfig);
        }
        let tag = match transport {
            Transport::Abridged => 0xefef_efef,
            Transport::Intermediate => 0xeeee_eeee,
            Transport::PaddedIntermediate => 0xdddd_dddd,
            Transport::Full => return Err(NetworkError::InvalidConfig),
        };
        let stream =
            ObfuscatedStream::connect(address, tag, target, timeout, random).map_err(|error| {
                match error {
                    ObfuscatedError::Io(error) => NetworkError::Io(error),
                    ObfuscatedError::Crypto(_) => NetworkError::InvalidConfig,
                }
            })?;
        Ok(Self {
            transport,
            stream: Stream::Obfuscated(Box::new(stream)),
            input: LimitedBuffer::with_budget(limits.max_buffer_bytes, &budget),
            decoder: Decoder::new(transport, limits.max_frame_bytes),
            encoder: Encoder::new(transport, limits.max_frame_bytes),
            budget,
            max_buffer_bytes: limits.max_buffer_bytes,
            closed: false,
        })
    }

    pub fn send(
        &mut self,
        payload: &[u8],
        padding: &[u8],
        quick_ack: bool,
    ) -> Result<(), NetworkError> {
        if self.closed {
            return Err(NetworkError::Closed);
        }
        let frame = self
            .encoder
            .encode_budgeted(payload, padding, quick_ack, &self.budget)
            .map_err(NetworkError::Frame)?;
        if let Err(error) = self.stream.write_all(frame.as_slice()) {
            self.closed = true;
            let _ = self.stream.shutdown(Shutdown::Both);
            return Err(NetworkError::Io(error));
        }
        Ok(())
    }

    pub fn send_frame(&mut self, payload: &[u8]) -> Result<(), NetworkError> {
        if self.closed {
            return Err(NetworkError::Closed);
        }
        let framing = match (&self.stream, self.transport) {
            (Stream::Obfuscated(_), _) => None,
            (Stream::Plain(_), Transport::Intermediate) => Some(4usize),
            (Stream::Plain(_), Transport::Abridged) if payload.len() / 4 < 127 => Some(1usize),
            _ => None,
        };
        let Some(width) = framing else {
            return self.send(payload, &[], false);
        };
        let mut header = [0u8; 4];
        match width {
            1 => header[0] = (payload.len() / 4) as u8,
            _ => header[..4].copy_from_slice(&(payload.len() as u32).to_le_bytes()),
        }
        let budget = self.budget.clone();
        self.send_vectored(&header[..width], payload, &budget)
    }

    pub fn send_vectored(
        &mut self,
        header: &[u8],
        payload: &[u8],
        budget: &mtcore_types::MemoryBudget,
    ) -> Result<(), NetworkError> {
        if self.closed {
            return Err(NetworkError::Closed);
        }
        let total = header.len().saturating_add(payload.len());
        let mut reservation = budget.reservation();
        reservation
            .try_grow(total)
            .map_err(|_| NetworkError::InvalidConfig)?;
        let mut written_header = 0usize;
        let mut written_payload = 0usize;
        while written_header < header.len() || written_payload < payload.len() {
            let slices = [
                std::io::IoSlice::new(&header[written_header..]),
                std::io::IoSlice::new(&payload[written_payload..]),
            ];
            match self.stream.write_vectored(&slices) {
                Ok(0) => {
                    self.closed = true;
                    let _ = self.stream.shutdown(Shutdown::Both);
                    return Err(NetworkError::EndOfStream);
                }
                Ok(count) => {
                    let header_left = header.len() - written_header;
                    if count <= header_left {
                        written_header += count;
                    } else {
                        written_header = header.len();
                        written_payload += count - header_left;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => {
                    self.closed = true;
                    let _ = self.stream.shutdown(Shutdown::Both);
                    return Err(NetworkError::Io(error));
                }
            }
        }
        Ok(())
    }

    pub fn read_more(&mut self) -> Result<usize, NetworkError> {
        if self.closed {
            return Err(NetworkError::Closed);
        }
        let available = self.max_buffer_bytes.saturating_sub(self.input.len());
        if available == 0 {
            return Err(NetworkError::Buffer(BufferError::LimitExceeded));
        }
        let mut data = [0u8; 8192];
        let length = available.min(data.len());
        let n = match self.stream.read(&mut data[..length]) {
            Ok(n) => n,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                return Err(NetworkError::Io(error));
            }
            Err(error) => {
                self.closed = true;
                return Err(NetworkError::Io(error));
            }
        };
        if n == 0 {
            self.closed = true;
            return if self.input.is_empty() {
                Err(NetworkError::EndOfStream)
            } else {
                Err(NetworkError::TruncatedStream)
            };
        }
        if let Err(error) = self.input.extend(&data[..n]) {
            self.closed = true;
            let _ = self.stream.shutdown(Shutdown::Both);
            return Err(NetworkError::Buffer(error));
        }
        Ok(n)
    }

    pub fn process_next(&mut self, handler: impl FnOnce(Item<'_>)) -> Result<bool, NetworkError> {
        if self.closed {
            return Err(NetworkError::Closed);
        }
        let consumed = match self.decoder.decode(self.input.as_slice()) {
            Ok(Decode::Incomplete) => return Ok(false),
            Ok(Decode::Item { consumed, item }) => {
                handler(item);
                consumed
            }
            Err(error) => {
                self.closed = true;
                let _ = self.stream.shutdown(Shutdown::Both);
                return Err(NetworkError::Frame(error));
            }
        };
        self.input.consume(consumed).map_err(NetworkError::Buffer)?;
        Ok(true)
    }

    pub fn set_read_timeout(&mut self, timeout: Duration) -> Result<(), NetworkError> {
        match &mut self.stream {
            Stream::Plain(stream) => stream
                .set_read_timeout(Some(timeout))
                .map_err(NetworkError::Io),
            Stream::Obfuscated(stream) => {
                stream.set_read_timeout(timeout).map_err(NetworkError::Io)
            }
        }
    }

    pub fn close(&mut self) -> io::Result<()> {
        self.closed = true;
        self.stream.shutdown(Shutdown::Both)
    }
}

impl Link for Box<dyn Link> {
    fn send(
        &mut self,
        payload: &[u8],
        padding: &[u8],
        quick_ack: bool,
    ) -> Result<(), NetworkError> {
        (**self).send(payload, padding, quick_ack)
    }

    fn send_frame(&mut self, payload: &[u8]) -> Result<(), NetworkError> {
        (**self).send_frame(payload)
    }

    fn process_next(&mut self, visitor: &mut dyn FnMut(Item<'_>)) -> Result<bool, NetworkError> {
        (**self).process_next(visitor)
    }

    fn read_more(&mut self) -> Result<usize, NetworkError> {
        (**self).read_more()
    }

    fn set_read_timeout(&mut self, timeout: Duration) -> Result<(), NetworkError> {
        (**self).set_read_timeout(timeout)
    }

    fn close(&mut self) -> Result<(), NetworkError> {
        (**self).close()
    }

    fn is_closed(&self) -> bool {
        (**self).is_closed()
    }
}

impl Link for TcpTransport {
    fn send(
        &mut self,
        payload: &[u8],
        padding: &[u8],
        quick_ack: bool,
    ) -> Result<(), NetworkError> {
        TcpTransport::send(self, payload, padding, quick_ack)
    }

    fn send_frame(&mut self, payload: &[u8]) -> Result<(), NetworkError> {
        TcpTransport::send_frame(self, payload)
    }

    fn process_next(&mut self, visitor: &mut dyn FnMut(Item<'_>)) -> Result<bool, NetworkError> {
        TcpTransport::process_next(self, visitor)
    }

    fn read_more(&mut self) -> Result<usize, NetworkError> {
        TcpTransport::read_more(self)
    }

    fn set_read_timeout(&mut self, timeout: Duration) -> Result<(), NetworkError> {
        TcpTransport::set_read_timeout(self, timeout)
    }

    fn close(&mut self) -> Result<(), NetworkError> {
        TcpTransport::close(self).map_err(NetworkError::Io)
    }

    fn is_closed(&self) -> bool {
        self.closed
    }
}
