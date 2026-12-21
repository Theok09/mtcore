use mtcore_crypto::{AesCtr, CryptoError, RandomSource};
use std::io::{self, IoSlice, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::time::Duration;

const HEADER_BYTES: usize = 64;
const KEY_RANGE: (usize, usize) = (8, 40);
const IV_RANGE: (usize, usize) = (40, 56);
const TAG_RANGE: (usize, usize) = (56, 60);
const DC_RANGE: (usize, usize) = (60, 62);
const TEST_DC_OFFSET: i32 = 10_000;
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
    pub outbound: AesCtr,
    pub inbound: AesCtr,
    encoded_dc: i16,
    tag: u32,
}

impl ObfuscatedHeader {
    pub fn encoded_dc(&self) -> i16 {
        self.encoded_dc
    }

    pub fn tag(&self) -> u32 {
        self.tag
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObfuscationTarget {
    pub dc_id: i32,
    pub test: bool,
}

pub fn encode_dc_id(dc_id: i32, test: bool) -> i16 {
    let shifted = if test { dc_id + TEST_DC_OFFSET } else { dc_id };
    shifted as i16
}

pub fn prepare(
    tag: u32,
    target: ObfuscationTarget,
    random: &mut dyn RandomSource,
) -> Result<ObfuscatedHeader, CryptoError> {
    for _ in 0..64 {
        let mut init = [0u8; HEADER_BYTES];
        random.fill(&mut init)?;
        init[TAG_RANGE.0..TAG_RANGE.1].copy_from_slice(&tag.to_le_bytes());
        init[DC_RANGE.0..DC_RANGE.1]
            .copy_from_slice(&encode_dc_id(target.dc_id, target.test).to_le_bytes());
        if init[0] == 0xef {
            continue;
        }
        let first = u32::from_le_bytes(init[..4].try_into().unwrap_or_default());
        if FORBIDDEN_FIRST.contains(&first) {
            continue;
        }
        let second = u32::from_le_bytes(init[4..8].try_into().unwrap_or_default());
        if second == 0 {
            continue;
        }
        let mut reversed = init;
        reversed.reverse();
        let mut outbound_key = [0u8; 32];
        outbound_key.copy_from_slice(&init[KEY_RANGE.0..KEY_RANGE.1]);
        let mut outbound_iv = [0u8; 16];
        outbound_iv.copy_from_slice(&init[IV_RANGE.0..IV_RANGE.1]);
        let mut inbound_key = [0u8; 32];
        inbound_key.copy_from_slice(&reversed[KEY_RANGE.0..KEY_RANGE.1]);
        let mut inbound_iv = [0u8; 16];
        inbound_iv.copy_from_slice(&reversed[IV_RANGE.0..IV_RANGE.1]);
        let mut outbound = AesCtr::new(&outbound_key, &outbound_iv);
        let mut sealed = init;
        outbound.apply(&mut sealed);
        let mut wire = init;
        wire[TAG_RANGE.0..].copy_from_slice(&sealed[TAG_RANGE.0..]);
        return Ok(ObfuscatedHeader {
            wire,
            outbound,
            inbound: AesCtr::new(&inbound_key, &inbound_iv),
            encoded_dc: encode_dc_id(target.dc_id, target.test),
            tag,
        });
    }
    Err(CryptoError::Entropy)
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
        target: ObfuscationTarget,
        timeout: Duration,
        random: &mut dyn RandomSource,
    ) -> Result<Self, ObfuscatedError> {
        let header = prepare(tag, target, random).map_err(ObfuscatedError::Crypto)?;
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
            inbound: header.inbound,
            outbound: header.outbound,
        })
    }

    pub fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.stream.read(buffer)?;
        self.inbound.apply(&mut buffer[..read]);
        Ok(read)
    }

    pub fn write_vectored(&mut self, slices: &[IoSlice<'_>]) -> io::Result<usize> {
        let total: usize = slices.iter().map(|slice| slice.len()).sum();
        let mut joined = Vec::with_capacity(total);
        for slice in slices {
            joined.extend_from_slice(slice);
        }
        self.outbound.apply(&mut joined);
        self.stream.write_all(&joined)?;
        Ok(total)
    }

    pub fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        let mut encrypted = data.to_vec();
        self.outbound.apply(&mut encrypted);
        self.stream.write_all(&encrypted)
    }

    pub fn set_read_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.stream.set_read_timeout(Some(timeout))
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

    struct Peer {
        plaintext: [u8; HEADER_BYTES],
        inbound: AesCtr,
        outbound: AesCtr,
    }

    fn peer(wire: &[u8; HEADER_BYTES]) -> Peer {
        let mut plaintext = *wire;
        let mut inbound_key = [0u8; 32];
        inbound_key.copy_from_slice(&wire[KEY_RANGE.0..KEY_RANGE.1]);
        let mut inbound_iv = [0u8; 16];
        inbound_iv.copy_from_slice(&wire[IV_RANGE.0..IV_RANGE.1]);
        let mut inbound = AesCtr::new(&inbound_key, &inbound_iv);
        let mut sealed = *wire;
        inbound.apply(&mut sealed);
        plaintext[TAG_RANGE.0..].copy_from_slice(&sealed[TAG_RANGE.0..]);
        let mut reversed = plaintext;
        reversed.reverse();
        let mut outbound_key = [0u8; 32];
        outbound_key.copy_from_slice(&reversed[KEY_RANGE.0..KEY_RANGE.1]);
        let mut outbound_iv = [0u8; 16];
        outbound_iv.copy_from_slice(&reversed[IV_RANGE.0..IV_RANGE.1]);
        let mut inbound = AesCtr::new(&inbound_key, &inbound_iv);
        let mut drain = [0u8; HEADER_BYTES];
        inbound.apply(&mut drain);
        Peer {
            plaintext,
            inbound,
            outbound: AesCtr::new(&outbound_key, &outbound_iv),
        }
    }

    #[test]
    fn the_key_material_travels_in_the_clear() {
        let mut random = Cyclic(7);
        let header = prepare(
            0xeeee_eeee,
            ObfuscationTarget {
                dc_id: 2,
                test: false,
            },
            &mut random,
        )
        .expect("header");
        let peer = peer(&header.wire);
        assert_eq!(
            &peer.plaintext[TAG_RANGE.0..TAG_RANGE.1],
            &0xeeee_eeeeu32.to_le_bytes()
        );
        assert_eq!(peer.plaintext[DC_RANGE.0..DC_RANGE.1], 2i16.to_le_bytes());
        assert_ne!(header.wire[TAG_RANGE.0..], peer.plaintext[TAG_RANGE.0..]);
        assert_eq!(header.tag(), 0xeeee_eeee);
        assert_ne!(header.wire[0], 0xef);
        let first = u32::from_le_bytes(header.wire[..4].try_into().unwrap());
        assert!(!FORBIDDEN_FIRST.contains(&first));
        assert_ne!(header.wire[4..8], [0u8; 4]);
    }

    #[test]
    fn test_data_centres_are_shifted() {
        assert_eq!(encode_dc_id(2, false), 2);
        assert_eq!(encode_dc_id(2, true), 10_002);
        assert_eq!(encode_dc_id(-2, false), -2);
        let mut random = Cyclic(5);
        let header = prepare(
            0xefef_efef,
            ObfuscationTarget {
                dc_id: 2,
                test: true,
            },
            &mut random,
        )
        .expect("header");
        assert_eq!(header.encoded_dc(), 10_002);
        assert_eq!(
            peer(&header.wire).plaintext[DC_RANGE.0..DC_RANGE.1],
            10_002i16.to_le_bytes()
        );
    }

    #[test]
    fn both_directions_round_trip_after_the_header() {
        let mut random = Cyclic(3);
        let header = prepare(
            0xdddd_dddd,
            ObfuscationTarget {
                dc_id: 4,
                test: false,
            },
            &mut random,
        )
        .expect("header");
        let mut peer = peer(&header.wire);
        let mut client_outbound = header.outbound;
        let mut client_inbound = header.inbound;
        let mut outgoing = b"hello server".to_vec();
        client_outbound.apply(&mut outgoing);
        peer.inbound.apply(&mut outgoing);
        assert_eq!(outgoing, b"hello server");
        let mut incoming = b"hello client".to_vec();
        peer.outbound.apply(&mut incoming);
        client_inbound.apply(&mut incoming);
        assert_eq!(incoming, b"hello client");
    }
}
