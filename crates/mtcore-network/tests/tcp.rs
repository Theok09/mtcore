use mtcore_framing::{Encoder, FrameError, Item, Transport};
use mtcore_network::{NetworkError, TcpTransport};
use mtcore_types::{MemoryBudget, ResourceLimits};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener};
use std::thread;
use std::time::Duration;

fn listen() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}

#[test]
fn exchanges_fragmented_and_coalesced_frames() {
    let listener = listen();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut preamble = [0; 4];
        socket.read_exact(&mut preamble).unwrap();
        assert_eq!(preamble, [0xee; 4]);
        let mut request = [0; 8];
        socket.read_exact(&mut request).unwrap();
        assert_eq!(request, [4, 0, 0, 0, 1, 2, 3, 4]);
        let mut encoder = Encoder::new(Transport::Intermediate, 64);
        let first = encoder.encode(&[5, 6, 7, 8], &[]).unwrap();
        let second = encoder.encode(&[9, 10, 11, 12], &[]).unwrap();
        socket.write_all(&first[..3]).unwrap();
        socket.write_all(&first[3..]).unwrap();
        socket.write_all(&second).unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    });
    let budget = MemoryBudget::new(256);
    let limits = ResourceLimits {
        max_buffer_bytes: 64,
        max_frame_bytes: 64,
        ..Default::default()
    };
    let mut transport = TcpTransport::connect(
        address,
        Transport::Intermediate,
        limits,
        budget.clone(),
        Duration::from_secs(5),
    )
    .unwrap();
    transport.send(&[1, 2, 3, 4], &[], false).unwrap();
    let mut frames = Vec::new();
    loop {
        while transport
            .process_next(|item| {
                if let Item::Frame(data) = item {
                    frames.push(data.to_vec());
                }
            })
            .unwrap()
        {}
        match transport.read_more() {
            Ok(_) => {}
            Err(NetworkError::EndOfStream) => break,
            other => panic!("unexpected result: {other:?}"),
        }
    }
    assert_eq!(frames, vec![vec![5, 6, 7, 8], vec![9, 10, 11, 12]]);
    assert_eq!(budget.used(), 0);
    peer.join().unwrap();
}

#[test]
fn rejects_oversized_frame_and_closes() {
    let listener = listen();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut preamble = [0; 4];
        socket.read_exact(&mut preamble).unwrap();
        socket.write_all(&128u32.to_le_bytes()).unwrap();
    });
    let limits = ResourceLimits {
        max_buffer_bytes: 64,
        max_frame_bytes: 32,
        ..Default::default()
    };
    let mut transport = TcpTransport::connect(
        address,
        Transport::Intermediate,
        limits,
        MemoryBudget::new(64),
        Duration::from_secs(5),
    )
    .unwrap();
    while !matches!(
        transport.process_next(|_| {}),
        Err(NetworkError::Frame(FrameError::LimitExceeded))
    ) {
        transport.read_more().unwrap();
    }
    assert!(matches!(transport.read_more(), Err(NetworkError::Closed)));
    peer.join().unwrap();
}

#[test]
fn incomplete_frame_reports_truncated_eof() {
    let listener = listen();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut preamble = [0; 4];
        socket.read_exact(&mut preamble).unwrap();
        socket.write_all(&[4, 0, 0, 0, 1]).unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    });
    let mut transport = TcpTransport::connect(
        address,
        Transport::Intermediate,
        ResourceLimits::default(),
        MemoryBudget::new(64),
        Duration::from_secs(5),
    )
    .unwrap();
    loop {
        assert!(!transport.process_next(|_| {}).unwrap());
        match transport.read_more() {
            Ok(_) => (),
            Err(NetworkError::TruncatedStream) => break,
            other => panic!("unexpected result: {other:?}"),
        }
    }
    peer.join().unwrap();
}

#[test]
fn outgoing_frame_respects_shared_budget() {
    let listener = listen();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut preamble = [0; 4];
        socket.read_exact(&mut preamble).unwrap();
    });
    let budget = MemoryBudget::new(7);
    let mut transport = TcpTransport::connect(
        address,
        Transport::Intermediate,
        ResourceLimits::default(),
        budget.clone(),
        Duration::from_secs(5),
    )
    .unwrap();
    assert!(matches!(
        transport.send(&[1, 2, 3, 4], &[], false),
        Err(NetworkError::Frame(FrameError::LimitExceeded))
    ));
    assert_eq!(budget.used(), 0);
    peer.join().unwrap();
}

#[test]
fn input_budget_exhaustion_closes_and_releases_when_dropped() {
    let listener = listen();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut preamble = [0; 4];
        socket.read_exact(&mut preamble).unwrap();
        socket
            .write_all(&[8, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8])
            .unwrap();
        let _ = socket.shutdown(Shutdown::Write);
    });
    let budget = MemoryBudget::new(4);
    let mut transport = TcpTransport::connect(
        address,
        Transport::Intermediate,
        ResourceLimits::default(),
        budget.clone(),
        Duration::from_secs(5),
    )
    .unwrap();
    loop {
        assert!(!transport.process_next(|_| {}).unwrap());
        match transport.read_more() {
            Ok(_) => (),
            Err(NetworkError::Buffer(mtcore_buffer::BufferError::LimitExceeded)) => break,
            other => panic!("unexpected result: {other:?}"),
        }
    }
    assert!(matches!(transport.read_more(), Err(NetworkError::Closed)));
    drop(transport);
    assert_eq!(budget.used(), 0);
    peer.join().unwrap();
}
