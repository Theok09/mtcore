#![allow(dead_code)]

use mtcore_crypto::{
    CryptoError, RandomSource, RsaPublicKey, ige_decrypt, ige_encrypt, modpow, sha1, sha256,
};
use mtcore_protocol::AuthKey;

pub const FIXTURE_MODULUS: &str = "91cef4d33b87671734340b7f0c3523207b4313432ee5d48e861590ed36b53324874a3ea9cb0dbebdd87c5e3ce29b510dd67253095240fac0e42dd5e78ae569c0dfc4aed8dbb45e2bc780e3d854169732f5b188dbfe55a36645d4952285f3c70a58d9d580e535e3aaf2929a9a63099fef2995e65bc819288750af81374f4bf5bd69c86923a160c947207a3cb87ff24a9435bf76f13c780f5e05dd26a4ef23621a441ab3e7974e66c5628de9b65029ffa295e8540d0d09e1d5df1de235fab9c63f62000f4651b162af2d74820330fea6e10bb9fe08e41e3547f5f113875312e5896235adaac56c69180876b99ae5597cb63b08176e7d0506cfb4262fc68a38fac9";

pub const FIXTURE_PRIVATE_EXPONENT: &str = "011a12850f1fda925511689dd4ea88e1abb4c9ce39ea40353483b0b4ee3327d80892b1cf082b0a2c3698d8007748ebafa2557a55a972b6c262e70ac5056a6ee6677a7dc4c342456ce8c4cb53fcecafc7518e7e25857241ba19e07da105689e7230523318168355fd5a786ba52b86ecd7ba9578a86c666e4539819e051c3b0b78184b445b800cf527cd2f9c980368d29635c7402e737ec076aa65388ff17df428cec643b94390641fc275c563495d2e38b7dc05b26e6e02aad094ff651824036e71415c3873b7acd6e7eee68b0b6ad7f65fe66a71737c76aca757b73f29292c84b33ee1e043a17f7975181197a7a5e75de509699ed227044bd8b03df022f182f5";

pub const KNOWN_PRIME: &str = "C71CAEB9C6B1C9048E6C522F70F13F73980D40238E3E21C14934D037563D930F48198A0AA7C14058229493D22530F4DBFA336F6E0AC925139543AED44CCE7C3720FD51F69458705AC68CD4FE6B6B13ABDC9746512969328454F18FAF8C595F642477FE96BB2A941D5BCD1D4AC8CC49880708FA9B378E3C4F3A9060BEE67CF9A4A4A695811051907E162753B56B0F6B410DBA74D8A84B2A14B3144E0EF1284754FD17ED950D5965B4B9DD46582DB1178D169C6BC465B0D6FF9CA3928FEF5B9AE4E418FC15E83EBEA0F87FA9FF5EED70050DED2849F47BF959D956850CE929851F0D8115F635B105EE2E4E15D04B2454BF6F4FADF034B10403119CD8E3B92FCC5B";

pub fn hex(input: &str) -> Vec<u8> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    assert!(bytes.len() % 2 == 0);
    let mut output = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let high = (pair[0] as char).to_digit(16).expect("hex");
        let low = (pair[1] as char).to_digit(16).expect("hex");
        output.push((high << 4 | low) as u8);
    }
    output
}

pub fn fixture_key() -> RsaPublicKey {
    RsaPublicKey::from_modulus_exponent(&hex(FIXTURE_MODULUS), 65537).expect("key")
}

pub fn fixture_decrypt(target: &[u8]) -> Vec<u8> {
    let output = modpow(
        target,
        &hex(FIXTURE_PRIVATE_EXPONENT),
        &hex(FIXTURE_MODULUS),
    )
    .expect("private operation");
    let mut fixed = vec![0u8; 256];
    fixed[256 - output.len()..].copy_from_slice(&output);
    fixed
}

pub fn temporary_key(new_nonce: &[u8; 32], server_nonce: &[u8; 16]) -> ([u8; 32], [u8; 32]) {
    let mut forward = Vec::new();
    forward.extend_from_slice(new_nonce);
    forward.extend_from_slice(server_nonce);
    let mut backward = Vec::new();
    backward.extend_from_slice(server_nonce);
    backward.extend_from_slice(new_nonce);
    let forward_hash = sha1(&forward);
    let backward_hash = sha1(&backward);
    let mut key = [0u8; 32];
    key[..20].copy_from_slice(&forward_hash);
    key[20..].copy_from_slice(&backward_hash[..12]);
    let mut doubled = Vec::new();
    doubled.extend_from_slice(new_nonce);
    doubled.extend_from_slice(new_nonce);
    let double_hash = sha1(&doubled);
    let mut iv = [0u8; 32];
    iv[..8].copy_from_slice(&backward_hash[12..20]);
    iv[8..28].copy_from_slice(&double_hash);
    iv[28..].copy_from_slice(&new_nonce[..4]);
    (key, iv)
}

pub fn read_tl_bytes(input: &[u8], position: &mut usize) -> Vec<u8> {
    let first = input[*position];
    let (header, length) = if first < 254 {
        (1usize, usize::from(first))
    } else {
        (
            4usize,
            usize::from(input[*position + 1])
                | usize::from(input[*position + 2]) << 8
                | usize::from(input[*position + 3]) << 16,
        )
    };
    let start = *position + header;
    let value = input[start..start + length].to_vec();
    *position = start + length + (4 - (header + length) % 4) % 4;
    value
}

pub fn tl_bytes(value: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    if value.len() < 254 {
        output.push(value.len() as u8);
    } else {
        output.push(254);
        output.push(value.len() as u8);
        output.push((value.len() >> 8) as u8);
        output.push((value.len() >> 16) as u8);
    }
    output.extend_from_slice(value);
    while output.len() % 4 != 0 {
        output.push(0);
    }
    output
}

pub fn pow_mod(base: &[u8], exponent: &[u8], modulus: &[u8]) -> Vec<u8> {
    let value = modpow(base, exponent, modulus).expect("modular exponentiation");
    let mut fixed = vec![0u8; 256];
    fixed[256 - value.len()..].copy_from_slice(&value);
    fixed
}

pub fn message_keys(auth_key: &AuthKey, msg_key: &[u8], offset: usize) -> ([u8; 32], [u8; 32]) {
    let key = auth_key.as_bytes();
    let mut first_input = Vec::with_capacity(52);
    first_input.extend_from_slice(msg_key);
    first_input.extend_from_slice(&key[offset..offset + 36]);
    let first = sha256(&first_input);
    let mut second_input = Vec::with_capacity(52);
    second_input.extend_from_slice(&key[40 + offset..76 + offset]);
    second_input.extend_from_slice(msg_key);
    let second = sha256(&second_input);
    let mut aes_key = [0u8; 32];
    aes_key[..8].copy_from_slice(&first[..8]);
    aes_key[8..24].copy_from_slice(&second[8..24]);
    aes_key[24..].copy_from_slice(&first[24..32]);
    let mut aes_iv = [0u8; 32];
    aes_iv[..8].copy_from_slice(&second[..8]);
    aes_iv[8..24].copy_from_slice(&first[8..24]);
    aes_iv[24..].copy_from_slice(&second[24..32]);
    (aes_key, aes_iv)
}

pub struct ServerMessage {
    pub msg_id: i64,
    pub seq_no: i32,
    pub body: Vec<u8>,
}

pub fn open_client_payload(auth_key: &AuthKey, payload: &[u8]) -> Vec<ServerMessage> {
    assert_eq!(&payload[..8], &auth_key.id().to_le_bytes());
    let msg_key = &payload[8..24];
    let mut plaintext = payload[24..].to_vec();
    let (key, iv) = message_keys(auth_key, msg_key, 0);
    let mut decrypted = plaintext.clone();
    ige_decrypt(&key, &iv, &mut decrypted).expect("client payload");
    plaintext = decrypted;
    let declared = i32::from_le_bytes(plaintext[28..32].try_into().unwrap()) as usize;
    let body = plaintext[32..32 + declared].to_vec();
    let msg_id = i64::from_le_bytes(plaintext[16..24].try_into().unwrap());
    let seq_no = i32::from_le_bytes(plaintext[24..28].try_into().unwrap());
    if u32::from_le_bytes(body[..4].try_into().unwrap()) != 0x73f1_f8dc {
        return vec![ServerMessage {
            msg_id,
            seq_no,
            body,
        }];
    }
    let mut position = 4;
    let following = u32::from_le_bytes(body[position..position + 4].try_into().unwrap());
    if following == 0x1cb5_c415 {
        position += 4;
    }
    let count = u32::from_le_bytes(body[position..position + 4].try_into().unwrap()) as usize;
    position += 4;
    let mut messages = Vec::with_capacity(count);
    for _ in 0..count {
        let inner_id = i64::from_le_bytes(body[position..position + 8].try_into().unwrap());
        let inner_seq = i32::from_le_bytes(body[position + 8..position + 12].try_into().unwrap());
        let length =
            i32::from_le_bytes(body[position + 12..position + 16].try_into().unwrap()) as usize;
        let inner = body[position + 16..position + 16 + length].to_vec();
        position += 16 + length;
        messages.push(ServerMessage {
            msg_id: inner_id,
            seq_no: inner_seq,
            body: inner,
        });
    }
    messages
}

pub fn seal_server_payload(
    auth_key: &AuthKey,
    salt: i64,
    session_id: i64,
    msg_id: i64,
    seq_no: i32,
    body: &[u8],
    random: &mut dyn RandomSource,
) -> Vec<u8> {
    let base = 32 + body.len();
    let padding = 12 + (16 - (base + 12) % 16) % 16;
    let mut plaintext = Vec::new();
    plaintext.extend_from_slice(&salt.to_le_bytes());
    plaintext.extend_from_slice(&session_id.to_le_bytes());
    plaintext.extend_from_slice(&msg_id.to_le_bytes());
    plaintext.extend_from_slice(&seq_no.to_le_bytes());
    plaintext.extend_from_slice(&(body.len() as i32).to_le_bytes());
    plaintext.extend_from_slice(body);
    let start = plaintext.len();
    plaintext.resize(start + padding, 0);
    random.fill(&mut plaintext[start..]).expect("padding");
    let mut key_input = Vec::new();
    key_input.extend_from_slice(&auth_key.as_bytes()[96..128]);
    key_input.extend_from_slice(&plaintext);
    let msg_key: [u8; 16] = sha256(&key_input)[8..24].try_into().unwrap();
    let (key, iv) = message_keys(auth_key, &msg_key, 8);
    ige_encrypt(&key, &iv, &mut plaintext).expect("server payload");
    let mut payload = Vec::new();
    payload.extend_from_slice(&auth_key.id().to_le_bytes());
    payload.extend_from_slice(&msg_key);
    payload.extend_from_slice(&plaintext);
    payload
}

pub struct FixedRandom(pub u8);

impl RandomSource for FixedRandom {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), CryptoError> {
        for byte in bytes.iter_mut() {
            *byte = self.0;
            self.0 = self.0.wrapping_add(17);
        }
        Ok(())
    }
}

pub struct RelayPlan {
    pub drop_client_frame: Option<usize>,
    pub close_after_client_frame: Option<usize>,
    pub connections: usize,
}

impl Default for RelayPlan {
    fn default() -> Self {
        Self {
            drop_client_frame: None,
            close_after_client_frame: None,
            connections: 1,
        }
    }
}

pub fn spawn_lossy_relay(
    upstream: std::net::SocketAddr,
    drop_client_frame: usize,
) -> std::net::SocketAddr {
    spawn_relay(
        upstream,
        RelayPlan {
            drop_client_frame: Some(drop_client_frame),
            ..RelayPlan::default()
        },
    )
}

pub fn spawn_relay(upstream: std::net::SocketAddr, plan: RelayPlan) -> std::net::SocketAddr {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = TcpListener::bind("127.0.0.1:0").expect("relay listener");
    let address = listener.local_addr().expect("relay address");
    let served = Arc::new(AtomicUsize::new(0));
    std::thread::spawn(move || {
        for _ in 0..plan.connections {
            let Ok((client, _)) = listener.accept() else {
                break;
            };
            let Ok(upstream) = TcpStream::connect(upstream) else {
                break;
            };
            served.fetch_add(1, Ordering::SeqCst);
            let mut client_reader = client.try_clone().expect("client clone");
            let mut upstream_writer = upstream.try_clone().expect("upstream clone");
            let close_after = plan.close_after_client_frame;
            let drop_frame = plan.drop_client_frame;
            let close_handle = client.try_clone().expect("close clone");
            let up = std::thread::spawn(move || {
                let mut preamble = [0u8; 4];
                if client_reader.read_exact(&mut preamble).is_err() {
                    return;
                }
                if upstream_writer.write_all(&preamble).is_err() {
                    return;
                }
                let mut index = 0usize;
                loop {
                    let mut header = [0u8; 4];
                    if client_reader.read_exact(&mut header).is_err() {
                        break;
                    }
                    let length = u32::from_le_bytes(header) as usize;
                    let mut payload = vec![0u8; length];
                    if client_reader.read_exact(&mut payload).is_err() {
                        break;
                    }
                    index += 1;
                    if drop_frame == Some(index) {
                        continue;
                    }
                    if upstream_writer.write_all(&header).is_err()
                        || upstream_writer.write_all(&payload).is_err()
                    {
                        break;
                    }
                    if close_after == Some(index) {
                        let _ = close_handle.shutdown(std::net::Shutdown::Both);
                        break;
                    }
                }
            });
            let mut upstream_reader = upstream.try_clone().expect("upstream reader");
            let mut client_writer = client;
            let mut buffer = [0u8; 4096];
            std::thread::spawn(move || {
                if up.join().is_ok() {
                    let _ = upstream.shutdown(std::net::Shutdown::Both);
                }
            });
            loop {
                match upstream_reader.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => {
                        if client_writer.write_all(&buffer[..count]).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    });
    address
}

pub struct TestServer {
    pub auth_key: AuthKey,
    pub salt: i64,
    pub session_id: i64,
    next_msg_id: i64,
    random: FixedRandom,
    pub received: Vec<i64>,
    pub executed: Vec<u8>,
    pub answered: Vec<i64>,
    pub lose_response: bool,
    pub lose_ack: bool,
    pub hold_state: bool,
    pub unknown_state: bool,
    delivered: Vec<(i64, u8)>,
}

impl TestServer {
    pub fn new(auth_key: AuthKey, salt: i64, session_id: i64, unix_time: i64) -> Self {
        Self {
            auth_key,
            salt,
            session_id,
            next_msg_id: (unix_time << 32) + 1,
            random: FixedRandom(31),
            received: Vec::new(),
            executed: Vec::new(),
            answered: Vec::new(),
            lose_response: false,
            lose_ack: false,
            hold_state: false,
            unknown_state: false,
            delivered: Vec::new(),
        }
    }

    fn next_id(&mut self) -> i64 {
        self.next_msg_id += 4;
        self.next_msg_id
    }

    fn seal(&mut self, body: &[u8], seq_no: i32) -> Vec<u8> {
        let msg_id = self.next_id();
        let payload = seal_server_payload(
            &self.auth_key,
            self.salt,
            self.session_id,
            msg_id,
            seq_no,
            body,
            &mut self.random,
        );
        let mut framed = Vec::with_capacity(payload.len() + 4);
        framed.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        framed.extend_from_slice(&payload);
        framed
    }

    pub fn result(&mut self, request_id: i64, payload: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0xf35c_6d01u32.to_le_bytes());
        body.extend_from_slice(&request_id.to_le_bytes());
        body.extend_from_slice(payload);
        self.seal(&body, 1)
    }

    pub fn container(&mut self, entries: &[(i64, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x73f1_f8dcu32.to_le_bytes());
        body.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for (request_id, payload) in entries {
            let mut inner = Vec::new();
            inner.extend_from_slice(&0xf35c_6d01u32.to_le_bytes());
            inner.extend_from_slice(&request_id.to_le_bytes());
            inner.extend_from_slice(payload);
            while inner.len() % 4 != 0 {
                inner.push(0);
            }
            let msg_id = self.next_id();
            body.extend_from_slice(&msg_id.to_le_bytes());
            body.extend_from_slice(&1i32.to_le_bytes());
            body.extend_from_slice(&(inner.len() as i32).to_le_bytes());
            body.extend_from_slice(&inner);
        }
        self.seal(&body, 1)
    }

    pub fn state_info(&mut self, request_id: i64, statuses: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x04de_b57du32.to_le_bytes());
        body.extend_from_slice(&request_id.to_le_bytes());
        body.push(statuses.len() as u8);
        body.extend_from_slice(statuses);
        while body.len() % 4 != 0 {
            body.push(0);
        }
        self.seal(&body, 1)
    }

    pub fn ack(&mut self, ids: &[i64]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x62d6_b869u32.to_le_bytes());
        body.extend_from_slice(&(ids.len() as u32).to_le_bytes());
        for id in ids {
            body.extend_from_slice(&id.to_le_bytes());
        }
        self.seal(&body, 0)
    }

    pub fn handle(&mut self, frame: &[u8]) -> Vec<Vec<u8>> {
        let Ok(messages) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            open_client_payload(&self.auth_key, frame)
        })) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut content_ids: Vec<i64> = Vec::new();
        for message in messages {
            self.received.push(message.msg_id);
            if message.body.len() < 4 {
                continue;
            }
            let constructor = u32::from_le_bytes(message.body[..4].try_into().unwrap_or_default());
            match constructor {
                0xda69_fb52 => {
                    if self.hold_state {
                        continue;
                    }
                    let mut statuses = Vec::new();
                    let mut replay = Vec::new();
                    for window in message.body[8..].chunks_exact(8) {
                        let asked = i64::from_le_bytes(window.try_into().unwrap_or_default());
                        if self.unknown_state {
                            statuses.push(1);
                        } else if let Some((id, marker)) =
                            self.delivered.iter().find(|(id, _)| *id == asked)
                        {
                            statuses.push(4 | 32);
                            replay.push((*id, *marker));
                        } else if self.received.contains(&asked) {
                            statuses.push(4 | 32);
                        } else {
                            statuses.push(2);
                        }
                    }
                    if !statuses.is_empty() {
                        out.push(self.state_info(message.msg_id, &statuses));
                    }
                    for (id, marker) in replay {
                        out.push(self.result(id, &[marker, 0xa5, 0, 0]));
                    }
                    continue;
                }
                0x62d6_b869 | 0x62d6_b459 | 0x7abe_77ec | 0x7d86_1a08 => continue,
                _ => {}
            }
            let marker = message.body[0];
            self.executed.push(marker);
            if self.lose_response {
                self.delivered.push((message.msg_id, marker));
                continue;
            }
            self.answered.push(message.msg_id);
            content_ids.push(message.msg_id);
            out.push(self.result(message.msg_id, &[marker, 0xa5, 0, 0]));
        }
        if !content_ids.is_empty() && !self.lose_ack {
            out.push(self.ack(&content_ids));
        }
        out
    }
}
