use mtcore_crypto::{AesCtr, CryptoError, RandomSource};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::time::Duration;

const HEADER_BYTES: usize = 64;
const FORBIDDEN_FIRST: [u32; 7] = [
    0x4441_4548,
    0x5453_4f50,
    0x2054_4547,
    0x4954_504f,
    0xdddd_dddd,
    0xeeee_eeee,
    0x0201_0316,
];

#[derive(Debug)]
pub struct ObfuscatedHeader {
    pub wire: [u8; HEADER_BYTES],
    outbound_key: [u8; 32],
    outbound_iv: [u8; 16],
    inbound_key: [u8; 32],
    inbound_iv: [u8; 16],
}

pub fn prepare(tag: u32, random: &mut dyn RandomSource) -> Result<ObfuscatedHeader, CryptoError> {
    for _ in 0..16 {
        let mut plaintext = [0u8; HEADER_BYTES];
        random.fill(&mut plaintext)?;
        plaintext[56..60].copy_from_slice(&tag.to_le_bytes());
        plaintext[60..64].copy_from_slice(&[0u8; 4]);
        let mut mask_key = [0u8; 32];
        mask_key.copy_from_slice(&plaintext[8..40]);
        let mut mask_iv = [0u8; 16];
        mask_iv.copy_from_slice(&plaintext[40..56]);
        let mut wire = plaintext;
        let mut mask = AesCtr::new(&mask_key, &mask_iv);
        mask.apply(&mut wire[..56]);
        if wire[0] == 0xef {
            continue;
        }
        let first = u32::from_le_bytes(wire[..4].try_into().unwrap_or_default());
        if FORBIDDEN_FIRST.contains(&first) {
            continue;
        }
        let second = u32::from_le_bytes(wire[4..8].try_into().unwrap_or_default());
        if second == 0 {
            continue;
        }
        let (outbound_key, outbound_iv, inbound_key, inbound_iv) = derive(&wire);
        return Ok(ObfuscatedHeader {
            wire,
            outbound_key,
            outbound_iv,
            inbound_key,
            inbound_iv,
        });
    }
    Err(CryptoError::Entropy)
}

fn derive(header: &[u8; HEADER_BYTES]) -> ([u8; 32], [u8; 16], [u8; 32], [u8; 16]) {
    let mut reversed = *header;
    reversed.reverse();
    let mut outbound_key = [0u8; 32];
    outbound_key.copy_from_slice(&header[8..40]);
    let mut outbound_iv = [0u8; 16];
    outbound_iv.copy_from_slice(&header[40..56]);
    let mut inbound_key = [0u8; 32];
    inbound_key.copy_from_slice(&reversed[8..40]);
    let mut inbound_iv = [0u8; 16];
    inbound_iv.copy_from_slice(&reversed[40..56]);
    (outbound_key, outbound_iv, inbound_key, inbound_iv)
}

#[derive(Debug)]
pub struct ObfuscatedStream {
    stream: TcpStream,
    inbound: AesCtr,
    outbound: AesCtr,
}

impl ObfuscatedStream {
    pub fn connect(
        address: SocketAddr,
        tag: u32,
        timeout: Duration,
        random: &mut dyn RandomSource,
    ) -> Result<Self, ObfuscatedError> {
        let header = prepare(tag, random).map_err(ObfuscatedError::Crypto)?;
        let mut stream =
            TcpStream::connect_timeout(&address, timeout).map_err(ObfuscatedError::Io)?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(ObfuscatedError::Io)?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(ObfuscatedError::Io)?;
        stream
            .write_all(&header.wire)
            .map_err(ObfuscatedError::Io)?;
        Ok(Self {
            stream,
            inbound: AesCtr::new(&header.inbound_key, &header.inbound_iv),
            outbound: AesCtr::new(&header.outbound_key, &header.outbound_iv),
        })
    }

    pub fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.stream.read(buffer)?;
        self.inbound.apply(&mut buffer[..read]);
        Ok(read)
    }

    pub fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        let mut encrypted = data.to_vec();
        self.outbound.apply(&mut encrypted);
        self.stream.write_all(&encrypted)
    }

    pub fn shutdown(&mut self, how: Shutdown) -> io::Result<()> {
        self.stream.shutdown(how)
    }
}

#[derive(Debug)]
pub enum ObfuscatedError {
    Io(io::Error),
    Crypto(CryptoError),
}

impl std::fmt::Display for ObfuscatedError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "obfuscated transport I/O error: {error}"),
            Self::Crypto(error) => write!(formatter, "obfuscated transport key error: {error}"),
        }
    }
}

impl std::error::Error for ObfuscatedError {}

#[cfg(test)]
mod tests {
    use super::*;

    struct Cyclic(u8);

    impl RandomSource for Cyclic {
        fn fill(&mut self, bytes: &mut [u8]) -> Result<(), CryptoError> {
            for byte in bytes.iter_mut() {
                *byte = self.0;
                self.0 = self.0.wrapping_add(29);
            }
            Ok(())
        }
    }

    fn peer_streams(wire: &[u8; HEADER_BYTES]) -> (AesCtr, AesCtr) {
        let mut reversed = *wire;
        reversed.reverse();
        let mut inbound_key = [0u8; 32];
        inbound_key.copy_from_slice(&wire[8..40]);
        let mut inbound_iv = [0u8; 16];
        inbound_iv.copy_from_slice(&wire[40..56]);
        let mut outbound_key = [0u8; 32];
        outbound_key.copy_from_slice(&reversed[8..40]);
        let mut outbound_iv = [0u8; 16];
        outbound_iv.copy_from_slice(&reversed[40..56]);
        (
            AesCtr::new(&inbound_key, &inbound_iv),
            AesCtr::new(&outbound_key, &outbound_iv),
        )
    }

    #[test]
    fn header_keeps_the_transport_tag_in_the_clear() {
        let mut random = Cyclic(7);
        let header = prepare(0xeeee_eeee, &mut random).expect("header");
        assert_eq!(&header.wire[56..60], &0xeeee_eeeeu32.to_le_bytes());
        assert_eq!(&header.wire[60..64], &[0u8; 4]);
        assert_ne!(header.wire[0], 0xef);
        let first = u32::from_le_bytes(header.wire[..4].try_into().unwrap());
        assert!(!FORBIDDEN_FIRST.contains(&first));
    }

    #[test]
    fn both_directions_round_trip() {
        let mut random = Cyclic(3);
        let header = prepare(0xdddd_dddd, &mut random).expect("header");
        let (mut peer_inbound, mut peer_outbound) = peer_streams(&header.wire);
        let mut client_outbound = AesCtr::new(&header.outbound_key, &header.outbound_iv);
        let mut client_inbound = AesCtr::new(&header.inbound_key, &header.inbound_iv);
        let mut outgoing = b"hello server".to_vec();
        client_outbound.apply(&mut outgoing);
        peer_inbound.apply(&mut outgoing);
        assert_eq!(outgoing, b"hello server");
        let mut incoming = b"hello client".to_vec();
        peer_outbound.apply(&mut incoming);
        client_inbound.apply(&mut incoming);
        assert_eq!(incoming, b"hello client");
    }
}
