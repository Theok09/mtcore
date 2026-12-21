use mtcore_buffer::{BufferError, LimitedBuffer};
use mtcore_tl::{EncodeError, TlWriter};
use mtcore_types::MemoryBudget;

#[test]
fn shared_budget_tracks_two_components_and_releases() {
    let budget = MemoryBudget::new(12);
    let mut buffer = LimitedBuffer::with_budget(20, &budget);
    let mut writer = TlWriter::with_budget(20, &budget);
    buffer.extend(b"12345678").unwrap();
    writer.write_u32(3).unwrap();
    assert_eq!(budget.used(), 12);
    assert_eq!(writer.write_u32(4), Err(EncodeError::LimitExceeded));
    assert_eq!(buffer.extend(b"x"), Err(BufferError::LimitExceeded));
    assert_eq!(buffer.as_slice(), b"12345678");
    assert_eq!(writer.as_slice(), &3u32.to_le_bytes());
    buffer.consume(4).unwrap();
    assert_eq!(budget.used(), 8);
    writer.write_u32(4).unwrap();
    assert_eq!(budget.used(), 12);
    let output = writer.into_vec();
    assert_eq!(output.len(), 8);
    assert_eq!(budget.used(), 4);
    drop(buffer);
    assert_eq!(budget.used(), 0);
}

#[test]
fn concurrent_reservations_cannot_exceed_budget() {
    let budget = MemoryBudget::new(100);
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let budget = budget.clone();
            std::thread::spawn(move || {
                for _ in 0..1000 {
                    let mut lease = budget.reservation();
                    if lease.try_grow(40).is_ok() {
                        assert!(budget.used() <= budget.limit());
                    }
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(budget.used(), 0);
}
