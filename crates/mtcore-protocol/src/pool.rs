use mtcore_types::MemoryBudget;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use zeroize::Zeroize;

pub struct BufferPool {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for BufferPool {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "buffer pool of {} byte class with {} free",
            self.shared.size_class,
            self.reusable()
        )
    }
}

struct Shared {
    free: Mutex<Vec<Vec<u8>>>,
    size_class: usize,
    limit: usize,
    reused: AtomicUsize,
    created: AtomicUsize,
    exhausted: AtomicUsize,
    budget: Option<MemoryBudget>,
    scrub: bool,
}

impl BufferPool {
    pub fn new(size_class: usize, limit: usize) -> Self {
        Self::with_budget(size_class, limit, None)
    }

    pub fn without_scrub(mut self) -> Self {
        if let Some(shared) = Arc::get_mut(&mut self.shared) {
            shared.scrub = false;
        }
        self
    }

    pub fn with_budget(size_class: usize, limit: usize, budget: Option<MemoryBudget>) -> Self {
        Self {
            shared: Arc::new(Shared {
                free: Mutex::new(Vec::new()),
                size_class: size_class.max(1),
                limit: limit.max(1),
                reused: AtomicUsize::new(0),
                created: AtomicUsize::new(0),
                exhausted: AtomicUsize::new(0),
                budget,
                scrub: true,
            }),
        }
    }

    pub fn try_take(&self) -> Option<PooledBuffer> {
        let reservation = match &self.shared.budget {
            Some(budget) => {
                let mut reservation = budget.reservation();
                match reservation.try_grow(self.shared.size_class) {
                    Ok(()) => Some(reservation),
                    Err(_) => {
                        self.shared.exhausted.fetch_add(1, Ordering::Relaxed);
                        return None;
                    }
                }
            }
            None => None,
        };
        let mut free = match self.shared.free.lock() {
            Ok(free) => free,
            Err(poisoned) => poisoned.into_inner(),
        };
        let buffer = match free.pop() {
            Some(buffer) => {
                self.shared.reused.fetch_add(1, Ordering::Relaxed);
                buffer
            }
            None => {
                self.shared.created.fetch_add(1, Ordering::Relaxed);
                Vec::with_capacity(self.shared.size_class)
            }
        };
        Some(PooledBuffer::wrap(
            buffer,
            Arc::clone(&self.shared),
            reservation,
        ))
    }

    pub fn exhausted(&self) -> usize {
        self.shared.exhausted.load(Ordering::Relaxed)
    }

    pub fn take(&self) -> PooledBuffer {
        let mut free = match self.shared.free.lock() {
            Ok(free) => free,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(buffer) = free.pop() {
            self.shared.reused.fetch_add(1, Ordering::Relaxed);
            return PooledBuffer::wrap(buffer, Arc::clone(&self.shared), None);
        }
        self.shared.created.fetch_add(1, Ordering::Relaxed);
        PooledBuffer::wrap(
            Vec::with_capacity(self.shared.size_class),
            Arc::clone(&self.shared),
            None,
        )
    }

    pub fn reusable(&self) -> usize {
        match self.shared.free.lock() {
            Ok(free) => free.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    pub fn reused(&self) -> usize {
        self.shared.reused.load(Ordering::Relaxed)
    }

    pub fn created(&self) -> usize {
        self.shared.created.load(Ordering::Relaxed)
    }

    pub fn size_class(&self) -> usize {
        self.shared.size_class
    }
}

pub struct PooledBuffer {
    inner: Arc<Inner>,
}

struct Inner {
    bytes: Option<Vec<u8>>,
    shared: Arc<Shared>,
    reservation: Option<mtcore_types::Reservation>,
}

impl PooledBuffer {
    fn wrap(
        buffer: Vec<u8>,
        shared: Arc<Shared>,
        reservation: Option<mtcore_types::Reservation>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                bytes: Some(buffer),
                shared,
                reservation,
            }),
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        match &self.inner.bytes {
            Some(bytes) => bytes.as_slice(),
            None => &[],
        }
    }

    pub fn len(&self) -> usize {
        self.as_slice().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn ensure_capacity(&mut self, needed: usize) -> &mut Vec<u8> {
        let inner = Arc::make_mut(&mut self.inner);
        let slot = inner.bytes.get_or_insert_with(Vec::new);
        if slot.capacity() < needed {
            slot.reserve(needed - slot.capacity());
        }
        slot
    }

    pub fn is_unique(&self) -> bool {
        Arc::strong_count(&self.inner) == 1
    }
}

impl std::fmt::Debug for PooledBuffer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "pooled buffer of {} bytes", self.len())
    }
}

impl Clone for PooledBuffer {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl Clone for Inner {
    fn clone(&self) -> Self {
        Self {
            bytes: self.bytes.clone(),
            shared: Arc::clone(&self.shared),
            reservation: None,
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        drop(self.reservation.take());
        let Some(mut buffer) = self.bytes.take() else {
            return;
        };
        if self.shared.scrub {
            buffer.zeroize();
        }
        buffer.clear();
        if buffer.capacity() < self.shared.size_class {
            return;
        }
        let mut free = match self.shared.free.lock() {
            Ok(free) => free,
            Err(poisoned) => poisoned.into_inner(),
        };
        if free.len() < self.shared.limit {
            free.push(buffer);
        }
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_shared_buffer_copies_instead_of_panicking() {
        let pool = BufferPool::new(4096, 4);
        let mut buffer = pool.take();
        buffer.ensure_capacity(8).extend_from_slice(b"shared!!");
        let mut copy = buffer.clone();
        assert!(!buffer.is_unique());
        copy.ensure_capacity(64).extend_from_slice(b"grown");
        assert_eq!(copy.len(), 13);
        assert_eq!(buffer.len(), 8);
        assert_eq!(buffer.as_slice(), b"shared!!");
    }
    use super::*;

    #[test]
    fn a_returned_buffer_is_handed_out_again() {
        let pool = BufferPool::new(4096, 8);
        {
            let mut buffer = pool.take();
            let slot = buffer.ensure_capacity(1024);
            slot.extend_from_slice(&[7u8; 1024]);
            assert_eq!(buffer.as_slice().len(), 1024);
        }
        assert_eq!(pool.reusable(), 1);
        let buffer = pool.take();
        assert!(buffer.as_slice().is_empty());
        assert_eq!(pool.reused(), 1);
        assert_eq!(pool.created(), 1);
    }

    #[test]
    fn a_buffer_shared_by_many_views_returns_once() {
        let pool = BufferPool::new(4096, 8);
        let mut buffer = pool.take();
        buffer.ensure_capacity(512).extend_from_slice(&[1u8; 512]);
        let first = buffer.clone();
        let second = buffer.clone();
        drop(buffer);
        assert!(!first.is_unique());
        assert_eq!(pool.reusable(), 0);
        drop(first);
        assert_eq!(pool.reusable(), 0);
        drop(second);
        assert_eq!(pool.reusable(), 1);
    }

    #[test]
    fn a_recycled_buffer_holds_no_plaintext_bytes() {
        let pool = BufferPool::new(256, 4);
        {
            let mut buffer = pool.take();
            buffer.ensure_capacity(64).extend_from_slice(&[0x5a; 64]);
        }
        let free = pool.shared.free.lock().expect("free list");
        let recycled = free.first().expect("a recycled buffer");
        assert!(recycled.capacity() >= 64);
        assert!(
            recycled.iter().all(|byte| *byte == 0),
            "the recycled buffer still holds plaintext"
        );
    }

    #[test]
    fn a_returned_buffer_no_longer_holds_plaintext() {
        let pool = BufferPool::new(512, 4);
        {
            let mut buffer = pool.take();
            buffer.ensure_capacity(64).extend_from_slice(&[0xab; 64]);
            assert!(buffer.as_slice().iter().all(|byte| *byte == 0xab));
        }
        let buffer = pool.take();
        assert!(buffer.as_slice().is_empty());
        assert_eq!(buffer.as_slice().len(), 0);
    }

    #[test]
    fn a_budget_stops_the_pool_from_handing_out_buffers() {
        let budget = mtcore_types::MemoryBudget::new(2048);
        let pool = BufferPool::with_budget(1024, 8, Some(budget));
        let first = pool.try_take().expect("first buffer");
        let second = pool.try_take().expect("second buffer");
        assert!(pool.try_take().is_none());
        assert_eq!(pool.exhausted(), 1);
        drop(first);
        assert!(pool.try_take().is_some());
        drop(second);
    }

    #[test]
    fn the_pool_holds_no_more_than_its_limit() {
        let pool = BufferPool::new(1024, 2);
        let buffers: Vec<PooledBuffer> = (0..5).map(|_| pool.take()).collect();
        drop(buffers);
        assert_eq!(pool.reusable(), 2);
        assert_eq!(pool.created(), 5);
    }
}
