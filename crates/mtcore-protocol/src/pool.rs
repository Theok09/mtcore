use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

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
}

impl BufferPool {
    pub fn new(size_class: usize, limit: usize) -> Self {
        Self {
            shared: Arc::new(Shared {
                free: Mutex::new(Vec::new()),
                size_class: size_class.max(1),
                limit: limit.max(1),
                reused: AtomicUsize::new(0),
                created: AtomicUsize::new(0),
            }),
        }
    }

    pub fn take(&self) -> PooledBuffer {
        let mut free = match self.shared.free.lock() {
            Ok(free) => free,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(buffer) = free.pop() {
            self.shared.reused.fetch_add(1, Ordering::Relaxed);
            return PooledBuffer::wrap(buffer, Arc::clone(&self.shared));
        }
        self.shared.created.fetch_add(1, Ordering::Relaxed);
        PooledBuffer::wrap(
            Vec::with_capacity(self.shared.size_class),
            Arc::clone(&self.shared),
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
}

impl PooledBuffer {
    fn wrap(buffer: Vec<u8>, shared: Arc<Shared>) -> Self {
        Self {
            inner: Arc::new(Inner {
                bytes: Some(buffer),
                shared,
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
        let inner = Arc::get_mut(&mut self.inner).expect("a buffer is unique while it is filled");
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

impl Drop for Inner {
    fn drop(&mut self) {
        let Some(mut buffer) = self.bytes.take() else {
            return;
        };
        if buffer.capacity() < self.shared.size_class {
            return;
        }
        buffer.clear();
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
    fn the_pool_holds_no_more_than_its_limit() {
        let pool = BufferPool::new(1024, 2);
        let buffers: Vec<PooledBuffer> = (0..5).map(|_| pool.take()).collect();
        drop(buffers);
        assert_eq!(pool.reusable(), 2);
        assert_eq!(pool.created(), 5);
    }
}
