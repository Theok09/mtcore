mod support;

use mtcore_client::{ClientConfig, ClientError, ConcurrentClient, InitConnection, MtProtoClient};
use mtcore_crypto::{sha1, sha256};
use mtcore_framing::Transport;
use mtcore_protocol::AuthKey;
use mtcore_types::{MemoryBudget, ResourceLimits};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;
use support::{
    FixedRandom, KNOWN_PRIME, fixture_decrypt, fixture_key, hex, open_client_payload, pow_mod,
    read_tl_bytes, seal_server_payload, temporary_key, tl_bytes,
};

const GENERATOR: u32 = 3;

struct MockServer {
    stream: TcpStream,
    server_nonce: [u8; 16],
    new_nonce: [u8; 32],
    auth_key: AuthKey,
    salt: i64,
    session_id: i64,
    msg_id: i64,
    seq_no: u32,
    random: FixedRandom,
    prime: Option<&'static str>,
}

impl MockServer {
    fn read_frame(&mut self) -> Vec<u8> {
        let mut header = [0u8; 4];
        self.stream.read_exact(&mut header).expect("frame header");
        let length = u32::from_le_bytes(header) as usize;
        let mut payload = vec![0u8; length];
        self.stream.read_exact(&mut payload).expect("frame body");
        payload
    }

    fn write_frame(&mut self, payload: &[u8]) {
        let mut framed = Vec::with_capacity(payload.len() + 4);
        framed.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        framed.extend_from_slice(payload);
        self.stream.write_all(&framed).expect("write frame");
    }

    fn send_unencrypted(&mut self, body: Vec<u8>) {
        self.msg_id += 4;
        let mut payload = Vec::with_capacity(20 + body.len());
        payload.extend_from_slice(&[0u8; 8]);
        payload.extend_from_slice(&self.msg_id.to_le_bytes());
        payload.extend_from_slice(&(body.len() as u32).to_le_bytes());
        payload.extend_from_slice(&body);
        self.write_frame(&payload);
    }

    fn handshake(mut self) -> Self {
        let mut preamble = [0u8; 4];
        self.stream.read_exact(&mut preamble).expect("preamble");
        assert_eq!(preamble, [0xee; 4]);
        let request = self.read_frame();
        let body = &request[20..];
        assert_eq!(
            u32::from_le_bytes(body[..4].try_into().unwrap()),
            0xbe7e_8ef1
        );
        let client_nonce: [u8; 16] = body[4..20].try_into().unwrap();
        let mut res_pq = Vec::new();
        res_pq.extend_from_slice(&0x0516_2463u32.to_le_bytes());
        res_pq.extend_from_slice(&client_nonce);
        res_pq.extend_from_slice(&self.server_nonce);
        res_pq.extend_from_slice(&[8, 0x2e, 0x9c, 0xdb, 0x98, 0xc8, 0x0c, 0xda, 0x4b, 0, 0, 0]);
        res_pq.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
        res_pq.extend_from_slice(&1u32.to_le_bytes());
        res_pq.extend_from_slice(&fixture_key().fingerprint().to_le_bytes());
        self.send_unencrypted(res_pq);
        let request = self.read_frame();
        let body = &request[20..];
        assert_eq!(
            u32::from_le_bytes(body[..4].try_into().unwrap()),
            0xd712_e4be
        );
        let mut position = 36;
        let _p = read_tl_bytes(body, &mut position);
        let _q = read_tl_bytes(body, &mut position);
        position += 8;
        let encrypted = read_tl_bytes(body, &mut position);
        let decrypted = fixture_decrypt(&encrypted);
        let mask = sha256(&decrypted[32..]);
        let mut temporary = [0u8; 32];
        for index in 0..32 {
            temporary[index] = decrypted[index] ^ mask[index];
        }
        let mut inner = decrypted[32..].to_vec();
        mtcore_crypto::ige_decrypt(&temporary, &[0u8; 32], &mut inner).expect("inner data");
        let mut padded = vec![0u8; 192];
        for index in 0..192 {
            padded[index] = inner[191 - index];
        }
        let constructor = u32::from_le_bytes(padded[..4].try_into().unwrap());
        assert!(matches!(constructor, 0xa9f5_5f95 | 0x56fd_df88));
        let mut position = 4;
        let _pq = read_tl_bytes(&padded, &mut position);
        let _p = read_tl_bytes(&padded, &mut position);
        let _q = read_tl_bytes(&padded, &mut position);
        self.new_nonce = padded[position + 32..position + 64].try_into().unwrap();
        let private = hex("030507090b0d0f11131517191b1d1f21232527292b2d2f31");
        let prime = hex(self.prime.unwrap_or(KNOWN_PRIME));
        let g_a = pow_mod(&GENERATOR.to_be_bytes(), &private, &prime);
        let mut answer = Vec::new();
        answer.extend_from_slice(&0xb589_0dbau32.to_le_bytes());
        answer.extend_from_slice(&client_nonce);
        answer.extend_from_slice(&self.server_nonce);
        answer.extend_from_slice(&GENERATOR.to_le_bytes());
        answer.extend_from_slice(&tl_bytes(&prime));
        answer.extend_from_slice(&tl_bytes(&g_a));
        answer.extend_from_slice(&1_783_001_185i32.to_le_bytes());
        let mut payload = Vec::new();
        payload.extend_from_slice(&sha1(&answer));
        payload.extend_from_slice(&answer);
        while payload.len() % 16 != 0 {
            payload.push(0x33);
        }
        let (key, iv) = temporary_key(&self.new_nonce, &self.server_nonce);
        mtcore_crypto::ige_encrypt(&key, &iv, &mut payload).expect("answer");
        let mut response = Vec::new();
        response.extend_from_slice(&0xd0e8_075cu32.to_le_bytes());
        response.extend_from_slice(&client_nonce);
        response.extend_from_slice(&self.server_nonce);
        response.extend_from_slice(&tl_bytes(&payload));
        self.send_unencrypted(response);
        if self.prime.is_some() {
            return self;
        }
        let request = self.read_frame();
        let body = &request[20..];
        assert_eq!(
            u32::from_le_bytes(body[..4].try_into().unwrap()),
            0xf504_5f1f
        );
        let mut position = 36;
        let encrypted = read_tl_bytes(body, &mut position);
        let (key, iv) = temporary_key(&self.new_nonce, &self.server_nonce);
        let mut plaintext = encrypted;
        mtcore_crypto::ige_decrypt(&key, &iv, &mut plaintext).expect("client data");
        let mut position = 20 + 44;
        let g_b = read_tl_bytes(&plaintext, &mut position);
        let auth_key = pow_mod(&g_b, &private, &prime);
        self.auth_key = AuthKey::new(auth_key.try_into().unwrap());
        let mut confirmation = Vec::new();
        confirmation.extend_from_slice(&0x3bcb_f734u32.to_le_bytes());
        confirmation.extend_from_slice(&client_nonce);
        confirmation.extend_from_slice(&self.server_nonce);
        confirmation.extend_from_slice(&self.auth_key.nonce_hash(&self.new_nonce, 1));
        self.send_unencrypted(confirmation);
        self.salt = {
            let mut salt = [0u8; 8];
            for index in 0..8 {
                salt[index] = self.new_nonce[index] ^ self.server_nonce[index];
            }
            i64::from_le_bytes(salt)
        };
        self
    }

    fn next_seq(&mut self, content_related: bool) -> i32 {
        let base = self.seq_no * 2;
        if content_related {
            self.seq_no += 1;
            (base + 1) as i32
        } else {
            base as i32
        }
    }

    fn send_encrypted(&mut self, body: &[u8], content_related: bool) {
        self.msg_id += 4;
        let seq_no = self.next_seq(content_related);
        let payload = seal_server_payload(
            &self.auth_key,
            self.salt,
            self.session_id,
            self.msg_id,
            seq_no,
            body,
            &mut self.random,
        );
        self.write_frame(&payload);
    }

    fn send_encrypted_corrupted(&mut self, body: &[u8], content_related: bool) {
        self.msg_id += 4;
        let seq_no = self.next_seq(content_related);
        let mut payload = seal_server_payload(
            &self.auth_key,
            self.salt,
            self.session_id,
            self.msg_id,
            seq_no,
            body,
            &mut self.random,
        );
        if let Some(last) = payload.last_mut() {
            *last ^= 0xff;
        }
        self.write_frame(&payload);
    }

    fn read_frame_ok(&mut self) -> Option<Vec<u8>> {
        let mut header = [0u8; 4];
        match self.stream.read_exact(&mut header) {
            Ok(()) => {}
            Err(_) => return None,
        }
        let length = u32::from_le_bytes(header) as usize;
        let mut payload = vec![0u8; length];
        self.stream.read_exact(&mut payload).ok()?;
        Some(payload)
    }

    fn expect_requests_ok(&mut self) -> Option<Vec<support::ServerMessage>> {
        let payload = self.read_frame_ok()?;
        let messages = open_client_payload(&self.auth_key, &payload);
        self.session_id = {
            let mut decoded = payload[24..].to_vec();
            let (key, iv) = support::message_keys(&self.auth_key, &payload[8..24], 0);
            mtcore_crypto::ige_decrypt(&key, &iv, &mut decoded).expect("decode");
            i64::from_le_bytes(decoded[8..16].try_into().unwrap())
        };
        Some(messages)
    }

    fn expect_requests(&mut self) -> Vec<support::ServerMessage> {
        let payload = self.read_frame();
        let messages = open_client_payload(&self.auth_key, &payload);
        self.session_id = {
            let mut decoded = payload[24..].to_vec();
            let (key, iv) = support::message_keys(&self.auth_key, &payload[8..24], 0);
            mtcore_crypto::ige_decrypt(&key, &iv, &mut decoded).expect("decode");
            i64::from_le_bytes(decoded[8..16].try_into().unwrap())
        };
        messages
    }
}

fn rpc_result(request_id: i64, result: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0xf35c_6d01u32.to_le_bytes());
    body.extend_from_slice(&request_id.to_le_bytes());
    body.extend_from_slice(result);
    body
}

#[test]
fn handshake_session_and_rpc_over_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let (done_sender, done_receiver) = mpsc::channel();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let server = MockServer {
            stream,
            server_nonce: [0x5a; 16],
            new_nonce: [0; 32],
            auth_key: AuthKey::new([0; 256]),
            salt: 0,
            session_id: 0,
            msg_id: (1_783_001_185i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(1),
            prime: None,
        };
        let mut server = server.handshake();
        done_sender.send(server.auth_key.id()).unwrap();
        let requests = server.expect_requests();
        let request = requests
            .iter()
            .find(|message| {
                u32::from_le_bytes(message.body[..4].try_into().unwrap()) == 0x1234_5678
            })
            .expect("first request");
        server.send_encrypted(&rpc_result(request.msg_id, &[9, 9, 9, 4]), true);
        let requests = server.expect_requests();
        let request = requests
            .iter()
            .find(|message| {
                u32::from_le_bytes(message.body[..4].try_into().unwrap()) == 0x7abe_77ec
            })
            .expect("ping request");
        let mut pong = Vec::new();
        pong.extend_from_slice(&0x3477_73c5u32.to_le_bytes());
        pong.extend_from_slice(&request.msg_id.to_le_bytes());
        pong.extend_from_slice(&request.body[4..12]);
        server.send_encrypted(&pong, true);
        let mut updates = Vec::new();
        updates.extend_from_slice(&0x74ae_4240u32.to_le_bytes());
        updates.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
        updates.extend_from_slice(&0u32.to_le_bytes());
        updates.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
        updates.extend_from_slice(&0u32.to_le_bytes());
        updates.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
        updates.extend_from_slice(&0u32.to_le_bytes());
        updates.extend_from_slice(&1_783_001_186i32.to_le_bytes());
        updates.extend_from_slice(&7i32.to_le_bytes());
        server.send_encrypted(&updates, true);
        let requests = server.expect_requests();
        let request = requests
            .iter()
            .find(|message| {
                u32::from_le_bytes(message.body[..4].try_into().unwrap()) == 0xdead_beef
            })
            .expect("third request");
        server.send_encrypted(&rpc_result(request.msg_id, &[1, 2, 3, 4]), true);
        server.auth_key
    });
    let mut client = MtProtoClient::connect(ClientConfig {
        address,
        dc: 2,
        test: true,
        transport: Transport::Intermediate,
        limits: ResourceLimits::default(),
        budget: MemoryBudget::new(8 * 1024 * 1024),
        timeout: Duration::from_secs(10),
        server_keys: vec![fixture_key()],
        session_id: Some(42),
        obfuscate: false,
        temporary_key_expiry: None,
        max_attempts: 3,
        max_flood_wait: std::time::Duration::from_secs(0),
        resume: None,
    })
    .expect("connect");
    let server_key_id = done_receiver.recv().expect("server key");
    assert_eq!(client.auth_key().expect("auth key").id(), server_key_id);
    assert_eq!(client.session().expect("session").session_id(), 42);
    assert_eq!(client.server_time(), 1_783_001_185);
    let response = client.invoke(&[0x78, 0x56, 0x34, 0x12]).expect("invoke");
    assert_eq!(response, vec![9, 9, 9, 4]);
    assert_eq!(client.ping(777).expect("ping"), 777);
    let follow_up = client
        .invoke(&[0xef, 0xbe, 0xad, 0xde])
        .expect("second invoke");
    assert_eq!(follow_up, vec![1, 2, 3, 4]);
    let update = client.next_update().expect("queued update");
    assert_eq!(
        u32::from_le_bytes(update[..4].try_into().unwrap()),
        0x74ae_4240
    );
    let server_key = handle.join().expect("server task");
    assert_eq!(
        client.auth_key().expect("auth key").as_bytes().as_slice(),
        server_key.as_bytes().as_slice()
    );
}

#[test]
fn rpc_errors_surface_to_the_caller() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let server = MockServer {
            stream,
            server_nonce: [0x21; 16],
            new_nonce: [0; 32],
            auth_key: AuthKey::new([0; 256]),
            salt: 0,
            session_id: 0,
            msg_id: (1_783_001_185i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(3),
            prime: None,
        };
        let mut server = server.handshake();
        let requests = server.expect_requests();
        let mut error = Vec::new();
        error.extend_from_slice(&0x2144_ca19u32.to_le_bytes());
        error.extend_from_slice(&401i32.to_le_bytes());
        error.extend_from_slice(&tl_bytes(b"AUTH_KEY_INVALID"));
        server.send_encrypted(&rpc_result(requests[0].msg_id, &error), true);
    });
    let mut client = MtProtoClient::connect(ClientConfig {
        address,
        dc: 2,
        test: true,
        transport: Transport::Intermediate,
        limits: ResourceLimits::default(),
        budget: MemoryBudget::new(8 * 1024 * 1024),
        timeout: Duration::from_secs(10),
        server_keys: vec![fixture_key()],
        session_id: None,
        obfuscate: std::env::var("MTCORE_OBFUSCATE").is_ok(),
        temporary_key_expiry: std::env::var("MTCORE_TEMPORARY_KEY")
            .ok()
            .and_then(|value| value.parse::<i32>().ok()),
        max_attempts: 3,
        max_flood_wait: std::time::Duration::from_secs(0),
        resume: None,
    })
    .expect("connect");
    let result = client.invoke(&[1, 2, 3, 4]);
    match result {
        Err(ClientError::Rpc { code, message }) => {
            assert_eq!(code, 401);
            assert_eq!(message, "AUTH_KEY_INVALID");
        }
        other => panic!("unexpected result: {other:?}"),
    }
    handle.join().expect("server");
}

fn config_with_flood_wait(address: std::net::SocketAddr, max_flood_wait: Duration) -> ClientConfig {
    ClientConfig {
        address,
        dc: 2,
        test: true,
        transport: Transport::Intermediate,
        limits: ResourceLimits::default(),
        budget: MemoryBudget::new(8 * 1024 * 1024),
        timeout: Duration::from_secs(10),
        server_keys: vec![fixture_key()],
        session_id: None,
        obfuscate: false,
        temporary_key_expiry: None,
        max_attempts: 3,
        max_flood_wait,
        resume: None,
    }
}

fn rpc_error_body(code: i32, text: &[u8]) -> Vec<u8> {
    let mut error = Vec::new();
    error.extend_from_slice(&0x2144_ca19u32.to_le_bytes());
    error.extend_from_slice(&code.to_le_bytes());
    error.extend_from_slice(&tl_bytes(text));
    error
}

#[test]
fn flood_wait_errors_are_reported_when_the_budget_is_zero() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let server = MockServer {
            stream,
            server_nonce: [0x22; 16],
            new_nonce: [0; 32],
            auth_key: AuthKey::new([0; 256]),
            salt: 0,
            session_id: 0,
            msg_id: (1_783_001_185i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(4),
            prime: None,
        };
        let mut server = server.handshake();
        let requests = server.expect_requests();
        let error = rpc_error_body(420, b"FLOOD_WAIT_5");
        server.send_encrypted(&rpc_result(requests[0].msg_id, &error), true);
    });
    let mut client =
        MtProtoClient::connect(config_with_flood_wait(address, Duration::from_secs(0)))
            .expect("connect");
    match client.invoke(&[1, 2, 3, 4]) {
        Err(ClientError::FloodWait { seconds }) => assert_eq!(seconds, 5),
        other => panic!("unexpected result: {other:?}"),
    }
    handle.join().expect("server");
}

#[test]
fn flood_waits_are_awaited_and_the_request_is_resent() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let server = MockServer {
            stream,
            server_nonce: [0x23; 16],
            new_nonce: [0; 32],
            auth_key: AuthKey::new([0; 256]),
            salt: 0,
            session_id: 0,
            msg_id: (1_783_001_185i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(5),
            prime: None,
        };
        let mut server = server.handshake();
        let first = server.expect_requests();
        let error = rpc_error_body(420, b"FLOOD_WAIT_1");
        server.send_encrypted(&rpc_result(first[0].msg_id, &error), true);
        let second = server.expect_requests();
        let resent = second
            .iter()
            .find(|message| message.body.ends_with(&[1, 2, 3, 4]))
            .expect("the rejected request is resent");
        server.send_encrypted(&rpc_result(resent.msg_id, &[9, 9, 9, 9]), true);
    });
    let mut client =
        MtProtoClient::connect(config_with_flood_wait(address, Duration::from_secs(5)))
            .expect("connect");
    let started = std::time::Instant::now();
    let response = client.invoke(&[1, 2, 3, 4]).expect("response");
    assert_eq!(response, vec![9, 9, 9, 9]);
    assert!(started.elapsed() >= Duration::from_millis(900));
    handle.join().expect("server");
}

fn gzip_payload(payload: &[u8]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(payload).unwrap();
    let compressed = encoder.finish().unwrap();
    let mut body = Vec::new();
    body.extend_from_slice(&0x3072_cfa1u32.to_le_bytes());
    body.push(compressed.len() as u8);
    body.extend_from_slice(&compressed);
    while body.len() % 4 != 0 {
        body.push(0);
    }
    body
}

fn bad_message(bad_message_id: i64, code: i32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0xa7ef_f811u32.to_le_bytes());
    body.extend_from_slice(&bad_message_id.to_le_bytes());
    body.extend_from_slice(&1i32.to_le_bytes());
    body.extend_from_slice(&code.to_le_bytes());
    body
}

#[test]
fn retries_after_a_rejected_message() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let server = MockServer {
            stream,
            server_nonce: [9; 16],
            new_nonce: [0; 32],
            auth_key: AuthKey::new([0; 256]),
            salt: 0,
            session_id: 0,
            msg_id: (1_783_001_185i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(9),
            prime: None,
        };
        let mut server = server.handshake();
        let requests = server.expect_requests();
        let request = requests.last().expect("first request");
        server.send_encrypted(&bad_message(request.msg_id, 16), true);
        let requests = server.expect_requests();
        let request = requests
            .iter()
            .find(|message| {
                u32::from_le_bytes(message.body[..4].try_into().unwrap()) == 0x1234_5678
            })
            .expect("retried request");
        server.send_encrypted(&rpc_result(request.msg_id, &[7, 7, 7, 4]), true);
    });
    let mut client = MtProtoClient::connect(ClientConfig {
        address,
        dc: 2,
        test: true,
        transport: Transport::Intermediate,
        limits: ResourceLimits::default(),
        budget: MemoryBudget::new(8 * 1024 * 1024),
        timeout: Duration::from_secs(10),
        server_keys: vec![fixture_key()],
        session_id: Some(11),
        obfuscate: false,
        temporary_key_expiry: None,
        max_attempts: 3,
        max_flood_wait: std::time::Duration::from_secs(0),
        resume: None,
    })
    .expect("connect");
    assert_eq!(
        client.invoke(&[0x78, 0x56, 0x34, 0x12]).unwrap(),
        vec![7, 7, 7, 4]
    );
    handle.join().unwrap();
}

#[test]
fn surfaces_migration_errors_and_gzip_results() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let server = MockServer {
            stream,
            server_nonce: [0x31; 16],
            new_nonce: [0; 32],
            auth_key: AuthKey::new([0; 256]),
            salt: 0,
            session_id: 0,
            msg_id: (1_783_001_185i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(0x31),
            prime: None,
        };
        let mut server = server.handshake();
        let requests = server.expect_requests();
        let request = requests.last().unwrap();
        let mut error = Vec::new();
        error.extend_from_slice(&0x2144_ca19u32.to_le_bytes());
        error.extend_from_slice(&401i32.to_le_bytes());
        error.extend_from_slice(&tl_bytes(b"PHONE_MIGRATE_2"));
        server.send_encrypted(&rpc_result(request.msg_id, &error), true);
        let requests = server.expect_requests();
        let request = requests.last().unwrap();
        server.send_encrypted(
            &rpc_result(request.msg_id, &gzip_payload(&[4, 3, 2, 1])),
            true,
        );
    });
    let mut client = MtProtoClient::connect(ClientConfig {
        address,
        dc: 2,
        test: true,
        transport: Transport::Intermediate,
        limits: ResourceLimits::default(),
        budget: MemoryBudget::new(8 * 1024 * 1024),
        timeout: Duration::from_secs(10),
        server_keys: vec![fixture_key()],
        session_id: Some(12),
        obfuscate: false,
        temporary_key_expiry: None,
        max_attempts: 2,
        max_flood_wait: std::time::Duration::from_secs(0),
        resume: None,
    })
    .expect("connect");
    match client.invoke(&[1, 2, 3, 4]) {
        Err(ClientError::Migration { dc }) => assert_eq!(dc, 2),
        other => panic!("unexpected result: {other:?}"),
    }
    assert_eq!(client.invoke(&[9, 9, 9, 9]).unwrap(), vec![4, 3, 2, 1]);
    handle.join().unwrap();
}

#[test]
fn resumes_a_saved_session_without_a_handshake() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let first = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let server = MockServer {
            stream,
            server_nonce: [0x44; 16],
            new_nonce: [0; 32],
            auth_key: AuthKey::new([0; 256]),
            salt: 0,
            session_id: 0,
            msg_id: (1_783_001_185i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(0x44),
            prime: None,
        };
        let mut server = server.handshake();
        let requests = server.expect_requests();
        let request = requests.last().unwrap();
        server.send_encrypted(&rpc_result(request.msg_id, &[1, 1, 1, 4]), true);
        (server.auth_key.clone(), server.salt, server.session_id)
    });
    let config = || ClientConfig {
        address,
        dc: 2,
        test: true,
        transport: Transport::Intermediate,
        limits: ResourceLimits::default(),
        budget: MemoryBudget::new(8 * 1024 * 1024),
        timeout: Duration::from_secs(10),
        server_keys: vec![fixture_key()],
        session_id: Some(21),
        obfuscate: false,
        temporary_key_expiry: None,
        max_attempts: 2,
        max_flood_wait: std::time::Duration::from_secs(0),
        resume: None,
    };
    let mut client = MtProtoClient::connect(config()).expect("connect");
    assert_eq!(client.invoke(&[1, 2, 3, 4]).unwrap(), vec![1, 1, 1, 4]);
    let saved = client.save(b"session secret").expect("save");
    let stored = mtcore_storage::open(b"session secret", &saved).expect("open");
    assert_eq!(stored.session, client.session().expect("session").state());
    assert_eq!(stored.dc, 2);
    let (auth_key, salt, session_id) = first.join().unwrap();
    assert_eq!(stored.auth_key, auth_key);
    assert_eq!(stored.session.salt, salt);
    assert_eq!(stored.session.session_id, session_id);

    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let resumed_key = stored.auth_key.clone();
    let resumed_salt = stored.session.salt;
    let resumed_session = stored.session.session_id;
    let now = current_unix_time();
    assert!(now - i64::from(stored.server_time) > 300);
    let second = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut preamble = [0u8; 4];
        let mut stream = stream;
        std::io::Read::read_exact(&mut stream, &mut preamble).expect("preamble");
        let mut server = MockServer {
            stream,
            server_nonce: [0; 16],
            new_nonce: [0; 32],
            auth_key: resumed_key,
            salt: resumed_salt,
            session_id: resumed_session,
            msg_id: (now << 32) + 1,
            seq_no: 0,
            random: FixedRandom(0x55),
            prime: None,
        };
        let requests = server.expect_requests();
        let request = requests.last().unwrap();
        server.send_encrypted(&rpc_result(request.msg_id, &[2, 2, 2, 4]), true);
        assert!(((request.msg_id >> 32) - now).abs() <= 30);
    });
    let mut resumed = MtProtoClient::connect(ClientConfig {
        address,
        resume: Some(mtcore_client::ResumeState {
            auth_key: stored.auth_key.clone(),
            session: stored.session,
            dc: stored.dc,
            server_time: stored.server_time,
        }),
        ..config()
    })
    .expect("resume");
    assert_eq!(resumed.invoke(&[5, 6, 7, 8]).unwrap(), vec![2, 2, 2, 4]);
    second.join().unwrap();
}

fn current_unix_time() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("wall clock")
        .as_secs() as i64
}

fn state_info(request_id: i64, statuses: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x04de_b57du32.to_le_bytes());
    body.extend_from_slice(&request_id.to_le_bytes());
    body.push(statuses.len() as u8);
    body.extend_from_slice(statuses);
    while body.len() % 4 != 0 {
        body.push(0);
    }
    body
}

#[test]
fn a_request_confirmed_missing_is_resent_with_a_new_id() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let (sender, receiver) = mpsc::channel();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let server = MockServer {
            stream,
            server_nonce: [0x24; 16],
            new_nonce: [0; 32],
            auth_key: AuthKey::new([0; 256]),
            salt: 0,
            session_id: 0,
            msg_id: (1_783_001_185i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(6),
            prime: None,
        };
        let mut server = server.handshake();
        let first = server.expect_requests();
        let request = first
            .iter()
            .find(|message| message.body.ends_with(&[7, 7, 7, 7]))
            .expect("request");
        let first_id = request.msg_id;
        let state = server.expect_requests();
        let state_request = state
            .iter()
            .find(|message| {
                message.body.len() >= 4
                    && u32::from_le_bytes(message.body[..4].try_into().unwrap()) == 0xda69_fb52
            })
            .expect("state request");
        let asked = i64::from_le_bytes(state_request.body[8..16].try_into().expect("status id"));
        assert_eq!(asked, first_id);
        server.send_encrypted(&state_info(state_request.msg_id, &[2]), false);
        let resent = server.expect_requests();
        let request = resent
            .iter()
            .find(|message| message.body.ends_with(&[7, 7, 7, 7]))
            .expect("resent request");
        let second_id = request.msg_id;
        sender.send((first_id, second_id)).expect("send ids");
        server.send_encrypted(&rpc_result(second_id, &[4, 3, 2, 1]), true);
    });
    let mut config = config_with_flood_wait(address, Duration::from_secs(0));
    config.timeout = Duration::from_millis(1500);
    config.max_attempts = 4;
    let mut client = MtProtoClient::connect(config).expect("connect");
    let response = client.invoke(&[7, 7, 7, 7]).expect("response");
    assert_eq!(response, vec![4, 3, 2, 1]);
    let (first_id, second_id) = receiver.recv().expect("ids");
    assert_ne!(first_id, second_id);
    handle.join().expect("server");
}

#[test]
fn multiplexes_two_requests_in_one_container() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let server = MockServer {
            stream,
            server_nonce: [0x25; 16],
            new_nonce: [0; 32],
            auth_key: AuthKey::new([0; 256]),
            salt: 0,
            session_id: 0,
            msg_id: (1_783_001_185i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(7),
            prime: None,
        };
        let mut server = server.handshake();
        let requests = server.expect_requests();
        assert_eq!(requests.len(), 2);
        let first = requests
            .iter()
            .find(|message| message.body.ends_with(&[1, 1, 1, 1]))
            .expect("first query");
        let second = requests
            .iter()
            .find(|message| message.body.ends_with(&[2, 2, 2, 2]))
            .expect("second query");
        server.send_encrypted(&rpc_result(second.msg_id, &[0x22, 0x22, 0x22, 0x22]), true);
        server.send_encrypted(&rpc_result(first.msg_id, &[0x11, 0x11, 0x11, 0x11]), true);
    });
    let mut client =
        MtProtoClient::connect(config_with_flood_wait(address, Duration::from_secs(0)))
            .expect("connect");
    let init = InitConnection {
        layer: 181,
        api_id: 42,
        device_model: "model",
        system_version: "1.0",
        app_version: "0.1",
        system_lang_code: "en",
        lang_pack: "",
        lang_code: "en",
    };
    let results = client
        .invoke_batch(&[&[1, 1, 1, 1], &[2, 2, 2, 2]], &init)
        .expect("batch");
    assert_eq!(
        results,
        vec![vec![0x11, 0x11, 0x11, 0x11], vec![0x22, 0x22, 0x22, 0x22]]
    );
    handle.join().expect("server");
}

#[test]
fn a_duplicate_response_is_ignored_without_breaking_the_session() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let server = MockServer {
            stream,
            server_nonce: [0x26; 16],
            new_nonce: [0; 32],
            auth_key: AuthKey::new([0; 256]),
            salt: 0,
            session_id: 0,
            msg_id: (1_783_001_185i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(8),
            prime: None,
        };
        let mut server = server.handshake();
        let first = server.expect_requests();
        let request = first
            .iter()
            .find(|message| message.body.ends_with(&[0xaa, 0, 0, 0]))
            .expect("first query");
        server.send_encrypted(&rpc_result(request.msg_id, &[1, 1, 1, 1]), true);
        server.send_encrypted(&rpc_result(request.msg_id, &[1, 1, 1, 1]), true);
        let second = server.expect_requests();
        let request = second
            .iter()
            .find(|message| message.body.ends_with(&[0xbb, 0, 0, 0]))
            .expect("second query");
        server.send_encrypted(&rpc_result(request.msg_id, &[2, 2, 2, 2]), true);
    });
    let mut client =
        MtProtoClient::connect(config_with_flood_wait(address, Duration::from_secs(0)))
            .expect("connect");
    assert_eq!(
        client.invoke(&[0xaa, 0, 0, 0]).expect("first"),
        vec![1, 1, 1, 1]
    );
    assert_eq!(
        client.invoke(&[0xbb, 0, 0, 0]).expect("second"),
        vec![2, 2, 2, 2]
    );
    handle.join().expect("server");
}

#[test]
fn a_corrupted_response_is_rejected_and_the_session_survives() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let server = MockServer {
            stream,
            server_nonce: [0x27; 16],
            new_nonce: [0; 32],
            auth_key: AuthKey::new([0; 256]),
            salt: 0,
            session_id: 0,
            msg_id: (1_783_001_185i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(9),
            prime: None,
        };
        let mut server = server.handshake();
        let first = server.expect_requests();
        let request = first
            .iter()
            .find(|message| message.body.ends_with(&[0xcc, 0, 0, 0]))
            .expect("first query");
        server.send_encrypted_corrupted(&rpc_result(request.msg_id, &[1, 1, 1, 1]), true);
        let second = server.expect_requests();
        let request = second
            .iter()
            .find(|message| message.body.ends_with(&[0xdd, 0, 0, 0]))
            .expect("second query");
        server.send_encrypted(&rpc_result(request.msg_id, &[3, 3, 3, 3]), true);
    });
    let mut client =
        MtProtoClient::connect(config_with_flood_wait(address, Duration::from_secs(0)))
            .expect("connect");
    let error = client.invoke(&[0xcc, 0, 0, 0]).expect_err("corrupt reply");
    assert!(
        format!("{error:?}").contains("InvalidMessageKey"),
        "unexpected error: {error:?}"
    );
    assert_eq!(
        client.invoke(&[0xdd, 0, 0, 0]).expect("recovery"),
        vec![3, 3, 3, 3]
    );
    handle.join().expect("server");
}

#[test]
fn a_message_the_server_already_has_is_not_resent() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let (sender, receiver) = mpsc::channel();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let server = MockServer {
            stream,
            server_nonce: [0x28; 16],
            new_nonce: [0; 32],
            auth_key: AuthKey::new([0; 256]),
            salt: 0,
            session_id: 0,
            msg_id: (1_783_001_185i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(10),
            prime: None,
        };
        let mut server = server.handshake();
        let first = server.expect_requests();
        let request = first
            .iter()
            .find(|message| message.body.ends_with(&[9, 9, 9, 9]))
            .expect("request");
        let first_id = request.msg_id;
        let state = server.expect_requests();
        let state_request = state
            .iter()
            .find(|message| {
                message.body.len() >= 4
                    && u32::from_le_bytes(message.body[..4].try_into().unwrap()) == 0xda69_fb52
            })
            .expect("state request");
        server.send_encrypted(&state_info(state_request.msg_id, &[4]), false);
        thread::sleep(Duration::from_millis(150));
        server.send_encrypted(&rpc_result(first_id, &[5, 5, 5, 5]), true);
        sender.send(()).expect("done");
    });
    let mut config = config_with_flood_wait(address, Duration::from_secs(0));
    config.timeout = Duration::from_millis(1500);
    config.max_attempts = 4;
    let mut client = MtProtoClient::connect(config).expect("connect");
    assert_eq!(
        client.invoke(&[9, 9, 9, 9]).expect("response"),
        vec![5, 5, 5, 5]
    );
    receiver.recv().expect("server done");
    handle.join().expect("server");
}

#[test]
fn independent_requests_do_not_block_each_other() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let server = MockServer {
            stream,
            server_nonce: [0x31; 16],
            new_nonce: [0; 32],
            auth_key: AuthKey::new([0; 256]),
            salt: 0,
            session_id: 0,
            msg_id: (1_783_001_185i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(11),
            prime: None,
        };
        let mut server = server.handshake();
        let mut found = Vec::new();
        while found.len() < 2 {
            for message in server.expect_requests() {
                if message.body.ends_with(&[0xa1, 0, 0, 0])
                    || message.body.ends_with(&[0xb2, 0, 0, 0])
                {
                    found.push(message);
                }
            }
        }
        let slow = found
            .iter()
            .find(|message| message.body.ends_with(&[0xa1, 0, 0, 0]))
            .expect("slow query")
            .msg_id;
        let fast = found
            .iter()
            .find(|message| message.body.ends_with(&[0xb2, 0, 0, 0]))
            .expect("fast query")
            .msg_id;
        server.send_encrypted(&rpc_result(fast, &[0x22, 0x22, 0x22, 0x22]), true);
        thread::sleep(Duration::from_millis(400));
        server.send_encrypted(&rpc_result(slow, &[0x11, 0x11, 0x11, 0x11]), true);
    });
    let client = MtProtoClient::connect(config_with_flood_wait(address, Duration::from_secs(0)))
        .expect("connect");
    let mut engine = ConcurrentClient::start(client, 4).expect("engine");
    let slow = engine
        .submit(vec![0xa1, 0, 0, 0], true, Duration::from_secs(5))
        .expect("slow submit");
    let fast = engine
        .submit(vec![0xb2, 0, 0, 0], true, Duration::from_secs(5))
        .expect("fast submit");
    let mut fast_result = None;
    for _ in 0..200 {
        if let Some(result) = fast.try_wait() {
            fast_result = Some(result);
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        fast_result
            .expect("fast completed first")
            .expect("fast body"),
        vec![0x22, 0x22, 0x22, 0x22]
    );
    assert_eq!(
        slow.wait().expect("slow body"),
        vec![0x11, 0x11, 0x11, 0x11]
    );
    engine.shutdown();
    handle.join().expect("server");
}

#[test]
fn exceeding_the_in_flight_limit_is_reported() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let server = MockServer {
            stream,
            server_nonce: [0x32; 16],
            new_nonce: [0; 32],
            auth_key: AuthKey::new([0; 256]),
            salt: 0,
            session_id: 0,
            msg_id: (1_783_001_185i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(12),
            prime: None,
        };
        let mut server = server.handshake();
        let _ = server.expect_requests();
        thread::sleep(Duration::from_millis(600));
    });
    let client = MtProtoClient::connect(config_with_flood_wait(address, Duration::from_secs(0)))
        .expect("connect");
    let engine = ConcurrentClient::start(client, 2).expect("engine");
    let first = engine
        .submit(vec![2, 0, 0, 0], true, Duration::from_millis(400))
        .expect("first");
    let second = engine
        .submit(vec![3, 0, 0, 0], true, Duration::from_millis(400))
        .expect("second");
    assert_eq!(engine.in_flight(), 2);
    match engine.submit(vec![4, 0, 0, 0], true, Duration::from_millis(400)) {
        Err(ClientError::Overloaded) => {}
        other => panic!("expected overload, got {:?}", other.is_ok()),
    }
    assert!(matches!(
        first.wait(),
        Err(ClientError::Unconfirmed { .. }) | Err(ClientError::Timeout)
    ));
    assert!(matches!(
        second.wait(),
        Err(ClientError::Unconfirmed { .. }) | Err(ClientError::Timeout)
    ));
    handle.join().expect("server");
}

#[test]
fn an_unanswered_request_is_reported_unconfirmed_not_executed_twice() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let server = MockServer {
            stream,
            server_nonce: [0x33; 16],
            new_nonce: [0; 32],
            auth_key: AuthKey::new([0; 256]),
            salt: 0,
            session_id: 0,
            msg_id: (1_783_001_185i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(13),
            prime: None,
        };
        let mut server = server.handshake();
        let _ = server.expect_requests();
        thread::sleep(Duration::from_millis(500));
    });
    let client = MtProtoClient::connect(config_with_flood_wait(address, Duration::from_secs(0)))
        .expect("connect");
    let mut engine = ConcurrentClient::start(client, 4).expect("engine");
    let started = std::time::Instant::now();
    let pending = engine
        .submit(vec![5, 0, 0, 0], true, Duration::from_millis(200))
        .expect("submit");
    assert!(matches!(
        pending.wait(),
        Err(ClientError::Unconfirmed { .. }) | Err(ClientError::Timeout)
    ));
    assert!(started.elapsed() < Duration::from_secs(2));
    engine.shutdown();
    handle.join().expect("server");
}

#[test]
fn an_untrusted_prime_restarts_the_handshake_on_a_fresh_connection() {
    const UNSAFE_PRIME: &str = "c71caeb9c6b1c9048e6c522f70f13f73980d40238e3e21c14934d037563d930f48198a0aa7c14058229493d22530f4dbfa336f6e0ac925139543aed44cce7c3720fd51f69458705ac68cd4fe6b6b13abdc9746512969328454f18faf8c595f642477fe96bb2a941d5bcd1d4ac8cc49880708fa9b378e3c4f3a9060bee67cf9a4a4a695811051907e162753b56b0f6b410dba74d8a84b2a14b3144e0ef1284754fd17ed950d5965b4b9dd46582db1178d169c6bc465b0d6ff9ca3928fef5b9ae4e418fc15e83ebea0f87fa9ff5eed70050ded2849f47bf959d956850ce929851f0d8115f635b105ee2e4e15d04b2454bf6f4fadf034b10403119cd8e3b92fcc50";
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("first accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let bad = MockServer {
            stream,
            server_nonce: [0x41; 16],
            new_nonce: [0; 32],
            auth_key: AuthKey::new([0; 256]),
            salt: 0,
            session_id: 0,
            msg_id: (1_783_001_185i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(21),
            prime: Some(UNSAFE_PRIME),
        };
        let _ = bad.handshake();
        let (stream, _) = listener.accept().expect("second accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let server = MockServer {
            stream,
            server_nonce: [0x42; 16],
            new_nonce: [0; 32],
            auth_key: AuthKey::new([0; 256]),
            salt: 0,
            session_id: 0,
            msg_id: (1_783_001_185i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(22),
            prime: None,
        };
        let mut server = server.handshake();
        let requests = server.expect_requests();
        let query = requests
            .iter()
            .find(|message| message.body.ends_with(&[9, 9, 9, 9]))
            .expect("query");
        server.send_encrypted(&rpc_result(query.msg_id, &[7, 7, 7, 7]), true);
    });
    let mut client =
        MtProtoClient::connect(config_with_flood_wait(address, Duration::from_secs(0)))
            .expect("connect retries");
    assert_eq!(
        client.invoke(&[9, 9, 9, 9]).expect("response"),
        vec![7, 7, 7, 7]
    );
    handle.join().expect("server");
}

#[test]
fn a_late_duplicate_answer_never_leaks_into_the_next_request() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let server = MockServer {
            stream,
            server_nonce: [0x51; 16],
            new_nonce: [0; 32],
            auth_key: AuthKey::new([0; 256]),
            salt: 0,
            session_id: 0,
            msg_id: (1_783_001_185i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(31),
            prime: None,
        };
        let mut server = server.handshake();
        let first = server.expect_requests();
        let query = first
            .iter()
            .find(|message| message.body.ends_with(&[0x66, 0, 0, 0]))
            .expect("first query");
        server.send_encrypted(&rpc_result(query.msg_id, &[0xab, 0xab, 0xab, 0xab]), true);
        server.send_encrypted(&rpc_result(query.msg_id, &[0xab, 0xab, 0xab, 0xab]), true);
        let second = server.expect_requests();
        let query = second
            .iter()
            .find(|message| message.body.ends_with(&[0x77, 0, 0, 0]))
            .expect("second query");
        server.send_encrypted(&rpc_result(query.msg_id, &[0xcd, 0xcd, 0xcd, 0xcd]), true);
    });
    let mut client =
        MtProtoClient::connect(config_with_flood_wait(address, Duration::from_secs(0)))
            .expect("connect");
    assert_eq!(
        client.invoke(&[0x66, 0, 0, 0]).expect("first"),
        vec![0xab, 0xab, 0xab, 0xab]
    );
    assert_eq!(
        client.invoke(&[0x77, 0, 0, 0]).expect("second"),
        vec![0xcd, 0xcd, 0xcd, 0xcd]
    );
    handle.join().expect("server");
}

const BUCKET_MICROS: u64 = 4;
const BUCKETS: usize = 4_096;

struct Latency {
    buckets: Vec<u32>,
    overflow: u64,
    count: u64,
}

impl Latency {
    fn new() -> Self {
        Self {
            buckets: vec![0; BUCKETS],
            overflow: 0,
            count: 0,
        }
    }

    fn record(&mut self, sample: Duration) {
        self.count += 1;
        let micros = sample.as_micros() as u64;
        let index = (micros / BUCKET_MICROS) as usize;
        if index < BUCKETS {
            self.buckets[index] += 1;
        } else {
            self.overflow += 1;
        }
    }

    fn percentile(&self, fraction: f64) -> Duration {
        if self.count == 0 {
            return Duration::ZERO;
        }
        let target = (self.count as f64 * fraction).ceil() as u64;
        let mut seen = 0u64;
        for (index, count) in self.buckets.iter().enumerate() {
            seen += u64::from(*count);
            if seen >= target {
                return Duration::from_micros(index as u64 * BUCKET_MICROS);
            }
        }
        Duration::from_micros(BUCKETS as u64 * BUCKET_MICROS)
    }

    fn reported(&self) -> u64 {
        self.count
    }
}

fn resident_kib() -> u64 {
    std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()
        .and_then(|output| String::from_utf8_lossy(&output.stdout).trim().parse().ok())
        .unwrap_or(0)
}

#[test]
fn sustained_traffic_reports_latency_and_memory() {
    let total: usize = std::env::var("MTCORE_STRESS_REQUESTS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(240);
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut server = mock_server(stream, 0x40, 11).handshake();
        let mut answered = 0usize;
        while answered < total {
            let Some(messages) = server.expect_requests_ok() else {
                break;
            };
            for message in messages {
                let query = message.body.len() >= 4 && message.body[1..3] == [0xee, 0x01];
                server.send_encrypted(&rpc_result(message.msg_id, &[8, 1, 2, 3]), true);
                if query {
                    answered += 1;
                }
            }
        }
        answered
    });
    let client =
        MtProtoClient::connect(relay_config(address, Duration::from_secs(5), 3)).expect("connect");
    let window: usize = std::env::var("MTCORE_STRESS_INFLIGHT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(32);
    let engine = ConcurrentClient::start(client, window).expect("engine");
    let rss_before = resident_kib();
    let started = std::time::Instant::now();
    let mut latencies = Latency::new();
    let mut completed: Vec<u64> = vec![0; total.div_ceil(64)];
    let mut completed_count = 0usize;
    let mark = |index: usize, completed: &mut Vec<u64>| {
        let word = index / 64;
        let bit = 1u64 << (index % 64);
        assert!(
            completed[word] & bit == 0,
            "request {index} completed twice"
        );
        completed[word] |= bit;
    };
    let mut pending = Vec::new();
    for index in 0..total {
        let submitted = std::time::Instant::now();
        pending.push((
            submitted,
            index,
            engine
                .submit(
                    vec![index as u8, 0xee, 0x01, 0x00],
                    true,
                    Duration::from_secs(5),
                )
                .expect("submit"),
        ));
        if pending.len() == window {
            for (at, index, entry) in pending.drain(..) {
                assert_eq!(entry.wait().expect("body"), vec![8, 1, 2, 3]);
                mark(index, &mut completed);
                completed_count += 1;
                latencies.record(at.elapsed());
            }
        }
    }
    for (at, index, entry) in pending.drain(..) {
        assert_eq!(entry.wait().expect("body"), vec![8, 1, 2, 3]);
        mark(index, &mut completed);
        completed_count += 1;
        latencies.record(at.elapsed());
    }
    let elapsed = started.elapsed();
    let rss_after = resident_kib();
    println!(
        "stress: {} requests in {:?} ({:.0} req/s) p50 {:?} p95 {:?} p99 {:?} p999 {:?} rss {} -> {} KiB",
        total,
        elapsed,
        total as f64 / elapsed.as_secs_f64(),
        latencies.percentile(0.50),
        latencies.percentile(0.95),
        latencies.percentile(0.99),
        latencies.percentile(0.999),
        rss_before,
        rss_after
    );
    assert_eq!(latencies.reported(), total as u64);
    assert_eq!(completed_count, total);
    assert_eq!(completed_count as u64, latencies.reported());
    assert!(engine.in_flight() == 0);
    drop(engine);
    assert_eq!(handle.join().expect("server"), total);
}

#[test]
fn a_dropped_request_is_resent_under_a_new_id_after_the_state_check() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let server_address = listener.local_addr().unwrap();
    let (done_sender, done_receiver) = mpsc::channel();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let server = MockServer {
            stream,
            server_nonce: [0x5a; 16],
            new_nonce: [0; 32],
            auth_key: AuthKey::new([0; 256]),
            salt: 0,
            session_id: 0,
            msg_id: (1_783_001_185i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(1),
            prime: None,
        };
        let mut server = server.handshake();
        done_sender.send(()).unwrap();
        let mut executed = 0usize;
        let mut resent_id = 0i64;
        for _ in 0..8 {
            for message in server.expect_requests() {
                match u32::from_le_bytes(message.body[..4].try_into().unwrap()) {
                    0x2bad_2bad => {
                        executed += 1;
                        resent_id = message.msg_id;
                    }
                    0xda69_fb52 => {
                        let asked =
                            i64::from_le_bytes(message.body[8..16].try_into().expect("status id"));
                        server.send_encrypted(&state_info(message.msg_id, &[2]), false);
                        assert_ne!(asked, 0);
                    }
                    _ => {}
                }
            }
            if executed > 0 {
                break;
            }
        }
        server.send_encrypted(&rpc_result(resent_id, &[7, 7, 7, 7]), true);
        executed
    });
    let address = support::spawn_lossy_relay(server_address, 4);
    let mut client = MtProtoClient::connect(ClientConfig {
        address,
        dc: 2,
        test: true,
        transport: Transport::Intermediate,
        limits: ResourceLimits::default(),
        budget: MemoryBudget::new(8 * 1024 * 1024),
        timeout: Duration::from_millis(400),
        server_keys: vec![fixture_key()],
        session_id: Some(42),
        obfuscate: false,
        temporary_key_expiry: None,
        max_attempts: 5,
        max_flood_wait: Duration::from_secs(0),
        resume: None,
    })
    .expect("connect");
    done_receiver.recv().expect("handshake");
    let response = client
        .invoke(&[0xad, 0x2b, 0xad, 0x2b])
        .expect("invoke survives a dropped frame");
    assert_eq!(response, vec![7, 7, 7, 7]);
    assert_eq!(handle.join().expect("server"), 1);
}

fn relay_config(address: std::net::SocketAddr, timeout: Duration, attempts: u32) -> ClientConfig {
    ClientConfig {
        address,
        dc: 2,
        test: true,
        transport: Transport::Intermediate,
        limits: ResourceLimits::default(),
        budget: MemoryBudget::new(8 * 1024 * 1024),
        timeout,
        server_keys: vec![fixture_key()],
        session_id: Some(42),
        obfuscate: false,
        temporary_key_expiry: None,
        max_attempts: attempts,
        max_flood_wait: Duration::from_secs(0),
        resume: None,
    }
}

fn mock_server(stream: TcpStream, nonce: u8, random: u8) -> MockServer {
    stream.set_nodelay(true).expect("TCP_NODELAY");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    MockServer {
        stream,
        server_nonce: [nonce; 16],
        new_nonce: [0; 32],
        auth_key: AuthKey::new([0; 256]),
        salt: 0,
        session_id: 0,
        msg_id: (1_783_001_185i64 << 32) + 1,
        seq_no: 0,
        random: FixedRandom(random),
        prime: None,
    }
}

#[test]
fn a_lost_response_is_not_asked_for_twice() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let server_address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut server = mock_server(stream, 0x31, 2).handshake();
        let mut executed = 0usize;
        let mut answered = 0i64;
        loop {
            for message in server.expect_requests() {
                match u32::from_le_bytes(message.body[..4].try_into().unwrap()) {
                    0x3bad_3bad => {
                        executed += 1;
                        answered = message.msg_id;
                    }
                    0xda69_fb52 => {
                        server.send_encrypted(&state_info(message.msg_id, &[4 | 32 | 8]), false);
                    }
                    _ => {}
                }
            }
            if executed > 0 {
                break;
            }
        }
        server.send_encrypted(&rpc_result(answered, &[5, 5, 5, 5]), true);
        executed
    });
    let address = support::spawn_relay(
        server_address,
        support::RelayPlan {
            drop_client_frame: None,
            close_after_client_frame: None,
            connections: 1,
        },
    );
    let mut client = MtProtoClient::connect(relay_config(address, Duration::from_millis(400), 4))
        .expect("connect");
    let response = client
        .invoke(&[0xad, 0x3b, 0xad, 0x3b])
        .expect("the answer arrives after the retransmission");
    assert_eq!(response, vec![5, 5, 5, 5]);
    assert_eq!(handle.join().expect("server"), 1);
}

#[test]
fn an_unknown_message_state_is_reported_instead_of_retransmitted() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let server_address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut server = mock_server(stream, 0x32, 3).handshake();
        server
            .stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("server read timeout");
        let mut executed = 0usize;
        while let Some(messages) = server.expect_requests_ok() {
            for message in messages {
                if u32::from_le_bytes(message.body[..4].try_into().unwrap()) == 0x4bad_4bad {
                    executed += 1;
                }
            }
        }
        executed
    });
    let address = support::spawn_relay(
        server_address,
        support::RelayPlan {
            drop_client_frame: Some(4),
            close_after_client_frame: None,
            connections: 1,
        },
    );
    let mut client =
        MtProtoClient::connect(relay_config(address, Duration::from_secs(1), 2)).expect("connect");
    match client.invoke(&[0xad, 0x4b, 0xad, 0x4b]) {
        Err(ClientError::Unconfirmed { .. }) => {}
        other => panic!("expected an unconfirmed error, got {other:?}"),
    }
    drop(client);
    assert_eq!(handle.join().expect("server"), 0);
}

#[test]
fn a_request_whose_body_left_the_outbox_is_not_retransmitted() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let server_address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut server = mock_server(stream, 0x33, 4).handshake();
        server
            .stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        let mut executed = 0usize;
        while let Some(messages) = server.expect_requests_ok() {
            for message in messages {
                match u32::from_le_bytes(message.body[..4].try_into().unwrap()) {
                    0x5bad_5bad => {
                        executed += 1;
                    }
                    0xda69_fb52 => {
                        server.send_encrypted(&state_info(message.msg_id, &[2]), false);
                    }
                    _ => {}
                }
            }
        }
        executed
    });
    let address = support::spawn_relay(
        server_address,
        support::RelayPlan {
            drop_client_frame: Some(4),
            close_after_client_frame: None,
            connections: 1,
        },
    );
    let mut client =
        MtProtoClient::connect(relay_config(address, Duration::from_secs(2), 3)).expect("connect");
    client.set_outbox_limit(0);
    match client.invoke(&[0xad, 0x5b, 0xad, 0x5b]) {
        Err(ClientError::Unconfirmed { .. }) => {}
        other => panic!("expected an unconfirmed error, got {other:?}"),
    }
    drop(client);
    assert_eq!(handle.join().expect("server"), 0);
}

#[test]
fn a_disconnect_during_transmission_is_recovered_on_a_new_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let server_address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("first connection");
        let mut first = mock_server(stream, 0x34, 5).handshake();
        let mut answered = 0i64;
        let mut executed = 0usize;
        while let Some(messages) = first.expect_requests_ok() {
            for message in messages {
                if u32::from_le_bytes(message.body[..4].try_into().unwrap()) == 0x6bad_6bad {
                    executed += 1;
                    answered = message.msg_id;
                }
            }
            if executed > 0 {
                break;
            }
        }
        let auth_key = first.auth_key.clone();
        let salt = first.salt;
        drop(first);
        let (mut stream, _) = listener.accept().expect("second connection");
        let mut preamble = [0u8; 4];
        use std::io::Read as _;
        stream.read_exact(&mut preamble).expect("second preamble");
        assert_eq!(preamble, [0xee; 4]);
        let mut second = MockServer {
            stream,
            server_nonce: [0x34; 16],
            new_nonce: [0; 32],
            auth_key,
            salt,
            session_id: 0,
            msg_id: (1_783_001_186i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(6),
            prime: None,
        };
        if let Some(messages) = second.expect_requests_ok() {
            for message in messages {
                if u32::from_le_bytes(message.body[..4].try_into().unwrap()) == 0xda69_fb52 {
                    second.send_encrypted(&state_info(message.msg_id, &[4 | 8 | 32]), false);
                    second.send_encrypted(&rpc_result(answered, &[9, 9, 9, 9]), true);
                }
            }
        }
        executed
    });
    let mut client =
        MtProtoClient::connect(relay_config(server_address, Duration::from_secs(2), 4))
            .expect("connect");
    let response = client
        .invoke(&[0xad, 0x6b, 0xad, 0x6b])
        .expect("the answer arrives on the new connection");
    assert_eq!(response, vec![9, 9, 9, 9]);
    assert_eq!(handle.join().expect("server"), 1);
}

#[test]
fn the_byte_budget_refuses_work_before_the_memory_is_spent() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut server, _) = {
            let (stream, _) = listener.accept().expect("accept");
            (mock_server(stream, 0x35, 7).handshake(), ())
        };
        while let Some(messages) = server.expect_requests_ok() {
            let mut answered = 0;
            for message in messages {
                server.send_encrypted(&rpc_result(message.msg_id, &[1, 1, 1, 1]), true);
                answered += 1;
            }
            if answered == 0 {
                break;
            }
        }
    });
    let client =
        MtProtoClient::connect(relay_config(address, Duration::from_secs(2), 3)).expect("connect");
    let engine = ConcurrentClient::start_with_budget(client, 8, 64).expect("engine");
    assert!(engine.is_ready(32));
    let first = engine
        .submit(vec![7u8; 32], true, Duration::from_secs(5))
        .expect("first");
    assert_eq!(engine.queued_bytes(), 32);
    assert!(engine.is_ready(32));
    let _second = engine
        .submit(vec![7u8; 32], true, Duration::from_secs(5))
        .expect("second");
    assert_eq!(engine.queued_bytes(), 64);
    assert!(!engine.is_ready(1));
    assert_eq!(engine.available_bytes(), 0);
    match engine.submit(vec![7u8; 8], true, Duration::from_secs(5)) {
        Err(ClientError::Overloaded) => {}
        other => panic!("expected overload, got {:?}", other.is_ok()),
    }
    assert_eq!(first.wait().expect("first body"), vec![1, 1, 1, 1]);
    for _ in 0..200 {
        if engine.queued_bytes() < 64 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(engine.available_bytes() > 0);
    handle.join().expect("server");
}

#[test]
fn a_cancelled_request_never_reaches_the_server() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut server = mock_server(stream, 0x36, 8).handshake();
        let mut seen = 0usize;
        while let Some(messages) = server.expect_requests_ok() {
            for message in messages {
                if u32::from_le_bytes(message.body[..4].try_into().unwrap()) == 0xc0de_c0de {
                    seen += 1;
                }
                server.send_encrypted(&rpc_result(message.msg_id, &[3, 3, 3, 3]), true);
            }
        }
        seen
    });
    let client =
        MtProtoClient::connect(relay_config(address, Duration::from_secs(2), 3)).expect("connect");
    let engine = ConcurrentClient::start(client, 4).expect("engine");
    let pending = engine
        .submit(vec![0xde, 0xc0, 0xde, 0xc0], true, Duration::from_secs(2))
        .expect("submit");
    pending.cancel();
    assert!(matches!(pending.wait(), Err(ClientError::Cancelled)));
    let request = engine
        .submit(vec![0xaa, 0xbb, 0xcc, 0xdd], true, Duration::from_secs(2))
        .expect("second submit");
    assert_eq!(request.wait().expect("second body"), vec![3, 3, 3, 3]);
    drop(engine);
    assert_eq!(handle.join().expect("server"), 0);
}

#[test]
fn queued_requests_share_one_container() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut server = mock_server(stream, 0x37, 9).handshake();
        let mut largest = 0usize;
        let mut total = 0usize;
        while let Some(messages) = server.expect_requests_ok() {
            largest = largest.max(messages.len());
            for message in messages {
                total += 1;
                server.send_encrypted(&rpc_result(message.msg_id, &[4, 4, 4, 4]), true);
            }
            if total >= 4 {
                break;
            }
        }
        (largest, total)
    });
    let client =
        MtProtoClient::connect(relay_config(address, Duration::from_secs(2), 3)).expect("connect");
    let engine = ConcurrentClient::start(client, 8).expect("engine");
    let mut pending = Vec::new();
    for index in 0..4u8 {
        pending.push(
            engine
                .submit(vec![index, 0xd0, 0x00, 0x00], true, Duration::from_secs(5))
                .expect("submit"),
        );
    }
    for entry in pending {
        assert_eq!(entry.wait().expect("body"), vec![4, 4, 4, 4]);
    }
    drop(engine);
    let (largest, total) = handle.join().expect("server");
    assert_eq!(total, 4);
    assert!(largest >= 2, "the batch held {largest} messages");
}

#[test]
fn a_request_with_a_deadline_gives_up_without_unbounded_retries() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut server = mock_server(stream, 0x41, 12).handshake();
        let mut seen = 0usize;
        while let Some(messages) = server.expect_requests_ok() {
            for message in messages {
                if message.body.len() >= 4 && message.body[1..3] == [0xde, 0xad] {
                    seen += 1;
                }
            }
        }
        seen
    });
    let mut client =
        MtProtoClient::connect(relay_config(address, Duration::from_secs(2), 8)).expect("connect");
    client.set_call_deadline(Some(Duration::from_millis(400)));
    let started = std::time::Instant::now();
    match client.invoke(&[0xad, 0xde, 0xad, 0x02]) {
        Err(ClientError::DeadlineExceeded) | Err(ClientError::Unconfirmed { .. }) => {}
        other => panic!("expected the call to give up, got {other:?}"),
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(3),
        "the call took {elapsed:?}"
    );
    let copies = handle.join().expect("server");
    assert!(copies <= 8, "the server saw {copies} copies");
}

#[test]
fn concurrent_requests_survive_a_disconnect_and_are_executed_once() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let server_address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("first connection");
        let mut first = mock_server(stream, 0x42, 13).handshake();
        let mut executed = 0usize;
        let mut answered: Vec<(i64, u8)> = Vec::new();
        if let Some(messages) = first.expect_requests_ok() {
            for message in messages {
                if message.body.len() >= 4 {
                    executed += 1;
                    answered.push((message.msg_id, message.body[0]));
                }
            }
        }
        let auth_key = first.auth_key.clone();
        let salt = first.salt;
        drop(first);
        let (mut stream, _) = listener.accept().expect("second connection");
        let mut preamble = [0u8; 4];
        use std::io::Read as _;
        stream.read_exact(&mut preamble).expect("preamble");
        let mut second = MockServer {
            stream,
            server_nonce: [0x42; 16],
            new_nonce: [0; 32],
            auth_key,
            salt,
            session_id: 0,
            msg_id: (1_783_001_187i64 << 32) + 1,
            seq_no: 0,
            random: FixedRandom(14),
            prime: None,
        };
        while let Some(messages) = second.expect_requests_ok() {
            for message in messages {
                let constructor = u32::from_le_bytes(message.body[..4].try_into().unwrap());
                if constructor == 0xda69_fb52 {
                    let asked = i64::from_le_bytes(message.body[8..16].try_into().unwrap());
                    let answer = answered.iter().find(|(id, _)| *id == asked);
                    let status = if answer.is_some() { 4 | 32 } else { 2 };
                    second.send_encrypted(&state_info(message.msg_id, &[status]), false);
                    if let Some((id, marker)) = answer {
                        second.send_encrypted(&rpc_result(*id, &[*marker, 0x5a, 0, 0]), true);
                    }
                } else if constructor == 0x0000_7100
                    || constructor == 0x0000_7101
                    || constructor == 0x0000_7102
                {
                    executed += 1;
                    let marker = message.body[0];
                    second.send_encrypted(&rpc_result(message.msg_id, &[marker, 0x5a, 0, 0]), true);
                }
            }
        }
        executed
    });
    let client = MtProtoClient::connect(relay_config(server_address, Duration::from_secs(2), 6))
        .expect("connect");
    let engine = ConcurrentClient::start(client, 4).expect("engine");
    let mut pending = Vec::new();
    for marker in 0..3u8 {
        pending.push((
            marker,
            engine
                .submit(vec![marker, 0x71, 0x00, 0x00], true, Duration::from_secs(3))
                .expect("submit"),
        ));
    }
    for (marker, entry) in pending {
        let body = match entry.wait() {
            Ok(body) => body,
            Err(error) => panic!("request {marker} failed: {error:?}"),
        };
        assert_eq!(body, vec![marker, 0x5a, 0x00, 0x00]);
    }
    drop(engine);
    let executed = handle.join().expect("server");
    assert_eq!(executed, 3);
}

#[test]
fn recovery_never_extends_past_the_callers_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut server = mock_server(stream, 0x44, 16).handshake();
        while let Some(messages) = server.expect_requests_ok() {
            for message in messages {
                std::hint::black_box(message.msg_id);
            }
        }
    });
    let client =
        MtProtoClient::connect(relay_config(address, Duration::from_secs(2), 8)).expect("connect");
    let engine =
        ConcurrentClient::start_full(client, 4, usize::MAX, Some(Duration::from_millis(500)))
            .expect("engine");
    let started = std::time::Instant::now();
    let pending = engine
        .submit(
            vec![0x11, 0x22, 0x00, 0x00],
            true,
            Duration::from_millis(100),
        )
        .expect("submit");
    match pending.wait() {
        Err(ClientError::DeadlineExceeded) | Err(ClientError::Unconfirmed { .. }) => {}
        other => panic!("expected a bounded failure, got {other:?}"),
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(1500),
        "recovery extended the call to {elapsed:?}"
    );
    drop(engine);
    let _ = handle.join();
}

type SharedServer = std::sync::Arc<std::sync::Mutex<support::TestServer>>;

fn scripted_session(
    nonce: u8,
    random: u8,
) -> (
    MtProtoClient,
    SharedServer,
    std::sync::Arc<mtcore_client::VirtualClock>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        if let Ok(stream) = listener.accept() {
            drop(stream);
        }
    });
    let auth_key = AuthKey::new([nonce | 1; 256]);
    let session_id = 0x5a00_0000i64 + i64::from(nonce);
    let salt = 0x2b00_0000i64 + i64::from(random);
    let now = current_unix_time();
    let mut config = relay_config(address, Duration::from_secs(2), 4);
    config.resume = Some(mtcore_client::ResumeState {
        auth_key: auth_key.clone(),
        session: mtcore_protocol::SessionState {
            session_id,
            salt,
            seq_no: 0,
            last_msg_id: 0,
        },
        dc: 2,
        server_time: 1_783_001_200,
    });
    let mut client = MtProtoClient::connect(config).expect("connect");
    let clock = std::sync::Arc::new(mtcore_client::VirtualClock::new());
    client.swap_clock(clock.clone());
    let server = std::sync::Arc::new(std::sync::Mutex::new(support::TestServer::new(
        auth_key, salt, session_id, now,
    )));
    (client, server, clock)
}

fn scripted_link_custom<F>(
    server: &SharedServer,
    transport: Transport,
    mut respond: F,
) -> mtcore_client::scripted::ScriptedLink
where
    F: FnMut(
            &mut support::TestServer,
            Vec<support::ServerMessage>,
        ) -> Vec<mtcore_client::scripted::Event>
        + Send
        + 'static,
{
    use mtcore_client::scripted::ScriptedLink;
    let shared = server.clone();
    let mut link = ScriptedLink::new(transport);
    link.on_send(Box::new(move |frame: &[u8]| {
        let mut server = shared.lock().unwrap();
        let Ok(messages) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            open_client_payload(&server.auth_key, frame)
        })) else {
            return Vec::new();
        };
        server
            .received
            .extend(messages.iter().map(|message| message.msg_id));
        respond(&mut server, messages)
    }));
    link
}

fn scripted_link(
    server: &SharedServer,
    transport: Transport,
) -> mtcore_client::scripted::ScriptedLink {
    use mtcore_client::scripted::{Event, ScriptedLink};
    let shared = server.clone();
    let mut link = ScriptedLink::new(transport);
    link.on_send(Box::new(move |frame: &[u8]| {
        shared
            .lock()
            .unwrap()
            .handle(frame)
            .into_iter()
            .map(|frame| Event::Deliver { frame, pieces: 1 })
            .collect()
    }));
    link
}

#[test]
fn a_scripted_request_is_answered_without_real_time_passing() {
    let (mut client, server, clock) = scripted_session(0x46, 18);
    client.swap_link(Box::new(scripted_link(&server, Transport::Intermediate)));
    let engine = ConcurrentClient::start(client, 4).expect("engine");
    let started = std::time::Instant::now();
    let pending = engine
        .submit(
            vec![0x01, 0xa5, 0x00, 0x00],
            true,
            Duration::from_millis(200),
        )
        .expect("submit");
    let body = pending.wait().expect("answer");
    assert_eq!(body, vec![0x01, 0xa5, 0, 0]);
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(clock.elapsed(), Duration::ZERO);
    drop(engine);
}

#[test]
fn a_fragmented_scripted_answer_is_reassembled() {
    use mtcore_client::scripted::{Event, ScriptedLink};
    let (mut client, server, _clock) = scripted_session(0x47, 19);
    let mut link = ScriptedLink::new(Transport::Intermediate);
    link.on_send(Box::new(move |frame: &[u8]| {
        server
            .lock()
            .unwrap()
            .handle(frame)
            .into_iter()
            .map(|frame| Event::Deliver { frame, pieces: 4 })
            .collect()
    }));
    client.swap_link(Box::new(link));
    let engine = ConcurrentClient::start(client, 4).expect("engine");
    let pending = engine
        .submit(
            vec![0x02, 0xa5, 0x00, 0x00],
            true,
            Duration::from_millis(200),
        )
        .expect("submit");
    assert_eq!(pending.wait().expect("answer"), vec![0x02, 0xa5, 0, 0]);
    drop(engine);
}

#[test]
fn a_lost_response_is_recovered_from_the_reporting_status() {
    let (mut client, server, _clock) = scripted_session(0x48, 20);
    server.lock().unwrap().lose_response = true;
    client.swap_link(Box::new(scripted_link(&server, Transport::Intermediate)));
    let engine = ConcurrentClient::start_full(client, 4, usize::MAX, Some(Duration::from_secs(30)))
        .expect("engine");
    let pending = engine
        .submit(
            vec![0x03, 0xa5, 0x00, 0x00],
            true,
            Duration::from_millis(100),
        )
        .expect("submit");
    let body = pending.wait().unwrap_or_else(|error| panic!("{error:?}"));
    assert_eq!(body, vec![0x03, 0xa5, 0, 0]);
    drop(engine);
}

#[test]
fn an_unknown_state_is_reported_instead_of_being_retransmitted() {
    let (mut client, server, _clock) = scripted_session(0x49, 21);
    {
        let mut server = server.lock().unwrap();
        server.lose_response = true;
        server.unknown_state = true;
    }
    client.swap_link(Box::new(scripted_link(&server, Transport::Intermediate)));
    let engine = ConcurrentClient::start(client, 4).expect("engine");
    let pending = engine
        .submit(
            vec![0x04, 0xa5, 0x00, 0x00],
            true,
            Duration::from_millis(100),
        )
        .expect("submit");
    match pending.wait() {
        Err(ClientError::Unconfirmed { .. }) | Err(ClientError::DeadlineExceeded) => {}
        other => panic!("expected an honest failure, got {other:?}"),
    }
    drop(engine);
}

#[test]
fn a_deadline_expires_at_the_instant_the_caller_named() {
    let (mut client, server, clock) = scripted_session(0x4a, 22);
    {
        let mut server = server.lock().unwrap();
        server.lose_response = true;
        server.hold_state = true;
    }
    client.swap_link(Box::new(scripted_link(&server, Transport::Intermediate)));
    let engine =
        ConcurrentClient::start_full(client, 4, usize::MAX, Some(Duration::from_millis(200)))
            .expect("engine");
    let pending = engine
        .submit(vec![0x06, 0xa5, 0x00, 0x00], true, Duration::from_secs(30))
        .expect("submit");
    match pending.wait() {
        Err(ClientError::DeadlineExceeded) => {}
        other => panic!("expected the caller deadline, got {other:?}"),
    }
    assert_eq!(clock.elapsed(), Duration::from_millis(200));
    drop(engine);
}

#[test]
fn a_partial_container_is_not_dispatched_before_it_is_complete() {
    let (mut client, server, _clock) = scripted_session(0x4b, 23);
    client.swap_link(Box::new(scripted_link_custom(
        &server,
        Transport::Intermediate,
        |server, messages| {
            let entries: Vec<(i64, [u8; 4])> = messages
                .iter()
                .filter(|message| message.body.len() >= 4)
                .map(|message| (message.msg_id, [message.body[0], 0xa5, 0, 0]))
                .collect();
            if entries.is_empty() {
                return Vec::new();
            }
            let borrowed: Vec<(i64, &[u8])> = entries
                .iter()
                .map(|(id, body)| (*id, body.as_slice()))
                .collect();
            vec![mtcore_client::scripted::Event::Deliver {
                frame: server.container(&borrowed),
                pieces: 9,
            }]
        },
    )));
    let engine = ConcurrentClient::start(client, 4).expect("engine");
    let first = engine
        .submit(
            vec![0x11, 0xa5, 0x00, 0x00],
            true,
            Duration::from_millis(200),
        )
        .expect("submit");
    let second = engine
        .submit(
            vec![0x12, 0xa5, 0x00, 0x00],
            true,
            Duration::from_millis(200),
        )
        .expect("submit");
    assert_eq!(first.wait().expect("first answer"), vec![0x11, 0xa5, 0, 0]);
    assert_eq!(
        second.wait().expect("second answer"),
        vec![0x12, 0xa5, 0, 0]
    );
    drop(engine);
}

#[test]
fn a_mixed_state_report_keeps_each_status_separate() {
    let (mut client, server, _clock) = scripted_session(0x4c, 24);
    client.swap_link(Box::new(scripted_link_custom(
        &server,
        Transport::Intermediate,
        |server, messages| {
            let request = match messages.first() {
                Some(message) => message.msg_id,
                None => return Vec::new(),
            };
            vec![mtcore_client::scripted::Event::Deliver {
                frame: server.state_info(request, &[4 | 32, 1, 2]),
                pieces: 1,
            }]
        },
    )));
    let state = client
        .query_message_state(&[7, 8, 9])
        .expect("state report");
    assert_eq!(state.statuses, vec![36, 1, 2]);
    drop(client);
}

#[test]
fn answers_arriving_out_of_order_reach_the_right_request() {
    let (mut client, server, _clock) = scripted_session(0x4d, 25);
    client.swap_link(Box::new(scripted_link_custom(
        &server,
        Transport::Intermediate,
        |server, messages| {
            let mut out = Vec::new();
            for message in messages.iter().rev() {
                if message.body.len() < 4 {
                    continue;
                }
                let marker = message.body[0];
                out.push(mtcore_client::scripted::Event::Deliver {
                    frame: server.result(message.msg_id, &[marker, 0xa5, 0, 0]),
                    pieces: 1,
                });
            }
            out
        },
    )));
    let engine = ConcurrentClient::start(client, 4).expect("engine");
    let first = engine
        .submit(
            vec![0x21, 0xa5, 0x00, 0x00],
            true,
            Duration::from_millis(200),
        )
        .expect("submit");
    let second = engine
        .submit(
            vec![0x22, 0xa5, 0x00, 0x00],
            true,
            Duration::from_millis(200),
        )
        .expect("submit");
    assert_eq!(first.wait().expect("first answer"), vec![0x21, 0xa5, 0, 0]);
    assert_eq!(
        second.wait().expect("second answer"),
        vec![0x22, 0xa5, 0, 0]
    );
    drop(engine);
}

#[test]
fn repeated_disconnects_keep_every_pending_request() {
    let (mut client, server, _clock) = scripted_session(0x4e, 26);
    let drops = std::sync::Arc::new(std::sync::Mutex::new(0usize));
    {
        let drops = drops.clone();
        client.swap_link(Box::new(scripted_link_custom(
            &server,
            Transport::Intermediate,
            move |server, messages| repeated_drop_responder(server, messages, &drops),
        )));
    }
    {
        let shared = server.clone();
        client.set_link_factory(Box::new(move || {
            let drops = drops.clone();
            Box::new(scripted_link_custom(
                &shared,
                Transport::Intermediate,
                move |server, messages| repeated_drop_responder(server, messages, &drops),
            ))
        }));
    }
    let engine = ConcurrentClient::start_full(client, 4, usize::MAX, Some(Duration::from_secs(30)))
        .expect("engine");
    let first = engine
        .submit(vec![0x31, 0xa5, 0x00, 0x00], true, Duration::from_secs(10))
        .expect("submit");
    let second = engine
        .submit(vec![0x32, 0xa5, 0x00, 0x00], true, Duration::from_secs(10))
        .expect("submit");
    assert_eq!(first.wait().expect("first answer"), vec![0x31, 0xa5, 0, 0]);
    assert_eq!(
        second.wait().expect("second answer"),
        vec![0x32, 0xa5, 0, 0]
    );
    drop(engine);
}

fn repeated_drop_responder(
    server: &mut support::TestServer,
    messages: Vec<support::ServerMessage>,
    drops: &std::sync::Arc<std::sync::Mutex<usize>>,
) -> Vec<mtcore_client::scripted::Event> {
    use mtcore_client::scripted::Event;
    let mut out = Vec::new();
    for message in messages {
        if message.body.len() < 4 {
            continue;
        }
        let constructor = u32::from_le_bytes(message.body[..4].try_into().unwrap_or_default());
        if constructor == 0xda69_fb52 {
            let asked = message.body[8..].chunks_exact(8).count();
            let statuses = vec![2u8; asked];
            if !statuses.is_empty() {
                out.push(Event::Deliver {
                    frame: server.state_info(message.msg_id, &statuses),
                    pieces: 1,
                });
            }
            continue;
        }
        if matches!(
            constructor,
            0x62d6_b869 | 0x62d6_b459 | 0x7abe_77ec | 0x7d86_1a08
        ) {
            continue;
        }
        if matches!(
            constructor,
            0x62d6_b869 | 0x62d6_b459 | 0x7abe_77ec | 0x7d86_1a08
        ) {
            continue;
        }
        let mut count = drops.lock().unwrap();
        if *count < 2 {
            *count += 1;
            out.push(Event::Disconnect);
            continue;
        }
        drop(count);
        let marker = message.body[0];
        out.push(Event::Deliver {
            frame: server.result(message.msg_id, &[marker, 0xa5, 0, 0]),
            pieces: 1,
        });
    }
    out
}

#[test]
fn a_lost_ack_does_not_stop_the_answer() {
    let (mut client, server, _clock) = scripted_session(0x4f, 27);
    server.lock().unwrap().lose_ack = true;
    client.swap_link(Box::new(scripted_link(&server, Transport::Intermediate)));
    let engine = ConcurrentClient::start(client, 4).expect("engine");
    let pending = engine
        .submit(
            vec![0x41, 0xa5, 0x00, 0x00],
            true,
            Duration::from_millis(200),
        )
        .expect("submit");
    assert_eq!(
        pending.wait().expect("answer without ack"),
        vec![0x41, 0xa5, 0, 0]
    );
    drop(engine);
}

#[test]
fn a_request_beyond_the_byte_budget_is_refused_instead_of_allocated() {
    let (mut client, server, _clock) = scripted_session(0x50, 28);
    server.lock().unwrap().lose_response = true;
    client.swap_link(Box::new(scripted_link(&server, Transport::Intermediate)));
    let engine = ConcurrentClient::start_with_budget(client, 4, 64).expect("engine");
    let refused = engine.submit(vec![0x51; 256], true, Duration::from_millis(100));
    match refused {
        Err(ClientError::Overloaded) => {}
        Err(error) => panic!("expected the byte budget to refuse the body, got {error:?}"),
        Ok(pending) => match pending.wait() {
            Err(ClientError::Overloaded) => {}
            other => panic!("expected the byte budget to refuse the body, got {other:?}"),
        },
    }
    drop(engine);
}

#[test]
fn a_held_answer_is_not_overwritten_by_later_traffic() {
    let (mut client, server, _clock) = scripted_session(0x51, 29);
    client.swap_link(Box::new(scripted_link(&server, Transport::Intermediate)));
    let engine = ConcurrentClient::start(client, 4).expect("engine");
    let held = engine
        .submit(
            vec![0x61, 0xa5, 0x00, 0x00],
            true,
            Duration::from_millis(200),
        )
        .expect("submit");
    let second = engine
        .submit(
            vec![0x62, 0xa5, 0x00, 0x00],
            true,
            Duration::from_millis(200),
        )
        .expect("submit");
    let third = engine
        .submit(
            vec![0x63, 0xa5, 0x00, 0x00],
            true,
            Duration::from_millis(200),
        )
        .expect("submit");
    assert_eq!(second.wait().expect("second"), vec![0x62, 0xa5, 0, 0]);
    assert_eq!(third.wait().expect("third"), vec![0x63, 0xa5, 0, 0]);
    assert_eq!(held.wait().expect("held"), vec![0x61, 0xa5, 0, 0]);
    drop(engine);
}

#[test]
fn a_dropped_send_is_resent_without_a_second_execution_of_the_same_id() {
    let (mut client, server, _clock) = scripted_session(0x52, 30);
    let drops = std::sync::Arc::new(std::sync::Mutex::new(0usize));
    {
        let drops = drops.clone();
        client.swap_link(Box::new(scripted_link_custom(
            &server,
            Transport::Intermediate,
            move |server, messages| drop_once_responder(server, messages, &drops),
        )));
    }
    {
        let shared = server.clone();
        let drops = drops.clone();
        client.set_link_factory(Box::new(move || {
            let drops = drops.clone();
            Box::new(scripted_link_custom(
                &shared,
                Transport::Intermediate,
                move |server, messages| drop_once_responder(server, messages, &drops),
            ))
        }));
    }
    let engine = ConcurrentClient::start_full(client, 4, usize::MAX, Some(Duration::from_secs(30)))
        .expect("engine");
    let pending = engine
        .submit(vec![0x71, 0xa5, 0x00, 0x00], true, Duration::from_secs(10))
        .expect("submit");
    assert_eq!(pending.wait().expect("answer"), vec![0x71, 0xa5, 0, 0]);
    drop(engine);
    let server = server.lock().unwrap();
    assert_eq!(server.executed, vec![0x71]);
    assert_eq!(server.answered.len(), 1);
    let mut ids = server.received.clone();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), server.received.len());
}

fn drop_once_responder(
    server: &mut support::TestServer,
    messages: Vec<support::ServerMessage>,
    drops: &std::sync::Arc<std::sync::Mutex<usize>>,
) -> Vec<mtcore_client::scripted::Event> {
    use mtcore_client::scripted::Event;
    let mut out = Vec::new();
    for message in messages {
        if message.body.len() < 4 {
            continue;
        }
        let constructor = u32::from_le_bytes(message.body[..4].try_into().unwrap_or_default());
        if constructor == 0xda69_fb52 {
            let asked = message.body[8..].chunks_exact(8).count();
            let statuses = vec![2u8; asked];
            if !statuses.is_empty() {
                out.push(Event::Deliver {
                    frame: server.state_info(message.msg_id, &statuses),
                    pieces: 1,
                });
            }
            continue;
        }
        if matches!(
            constructor,
            0x62d6_b869 | 0x62d6_b459 | 0x7abe_77ec | 0x7d86_1a08
        ) {
            continue;
        }
        let mut count = drops.lock().unwrap();
        if *count == 0 {
            *count += 1;
            out.push(Event::Disconnect);
            continue;
        }
        drop(count);
        server.executed.push(message.body[0]);
        server.answered.push(message.msg_id);
        out.push(Event::Deliver {
            frame: server.result(message.msg_id, &[message.body[0], 0xa5, 0, 0]),
            pieces: 1,
        });
    }
    out
}
