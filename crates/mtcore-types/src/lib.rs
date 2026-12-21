#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceLimits {
    pub max_frame_bytes: usize,
    pub max_buffer_bytes: usize,
    pub max_pending_actions: usize,
    pub max_decode_depth: usize,
    pub max_vector_items: usize,
}
impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_frame_bytes: 1024 * 1024,
            max_buffer_bytes: 2 * 1024 * 1024,
            max_pending_actions: 64,
            max_decode_depth: 64,
            max_vector_items: 65536,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MemoryBudget {
    shared: std::sync::Arc<BudgetState>,
}

#[derive(Debug)]
struct BudgetState {
    limit: usize,
    used: std::sync::atomic::AtomicUsize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetExceeded;

#[derive(Debug)]
pub struct Reservation {
    shared: std::sync::Arc<BudgetState>,
    bytes: usize,
}

impl MemoryBudget {
    pub fn new(limit: usize) -> Self {
        Self {
            shared: std::sync::Arc::new(BudgetState {
                limit,
                used: std::sync::atomic::AtomicUsize::new(0),
            }),
        }
    }
    pub fn limit(&self) -> usize {
        self.shared.limit
    }
    pub fn used(&self) -> usize {
        self.shared.used.load(std::sync::atomic::Ordering::Acquire)
    }
    pub fn reservation(&self) -> Reservation {
        Reservation {
            shared: self.shared.clone(),
            bytes: 0,
        }
    }
}

impl Reservation {
    pub fn len(&self) -> usize {
        self.bytes
    }
    pub fn is_empty(&self) -> bool {
        self.bytes == 0
    }
    #[allow(deprecated)]
    pub fn try_grow(&mut self, amount: usize) -> Result<(), BudgetExceeded> {
        let next = self.bytes.checked_add(amount).ok_or(BudgetExceeded)?;
        self.shared
            .used
            .fetch_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |used| {
                    used.checked_add(amount)
                        .filter(|total| *total <= self.shared.limit)
                },
            )
            .map_err(|_| BudgetExceeded)?;
        self.bytes = next;
        Ok(())
    }
    pub fn shrink(&mut self, amount: usize) -> Result<(), BudgetExceeded> {
        let next = self.bytes.checked_sub(amount).ok_or(BudgetExceeded)?;
        self.shared
            .used
            .fetch_sub(amount, std::sync::atomic::Ordering::AcqRel);
        self.bytes = next;
        Ok(())
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        self.shared
            .used
            .fetch_sub(self.bytes, std::sync::atomic::Ordering::AcqRel);
    }
}
