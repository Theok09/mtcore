#![forbid(unsafe_code)]

mod client;

pub use client::{ClientConfig, ClientError, InitConnection, MtProtoClient};

use mtcore_buffer::{BufferError, LimitedBuffer};
use mtcore_framing::{Decode, Decoder, Encoder, FrameError, Item, Transport, client_preamble};
use mtcore_types::{MemoryBudget, ResourceLimits};
use std::io::{self, Read, Write};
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
pub struct TcpTransport {
    stream: TcpStream,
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
            stream,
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

    pub fn close(&mut self) -> io::Result<()> {
        self.closed = true;
        self.stream.shutdown(Shutdown::Both)
    }
}
