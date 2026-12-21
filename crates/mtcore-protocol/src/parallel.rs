use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};

type Job = Box<dyn FnOnce() + Send + 'static>;

pub struct WorkerPool {
    senders: Vec<Sender<Job>>,
    handles: Vec<JoinHandle<()>>,
    next: usize,
}

impl WorkerPool {
    pub fn new(workers: usize) -> Self {
        let mut senders = Vec::with_capacity(workers);
        let mut handles = Vec::with_capacity(workers);
        for index in 0..workers {
            let (sender, receiver) = mpsc::channel::<Job>();
            let handle = thread::Builder::new()
                .name(format!("mtcore-decode-{index}"))
                .spawn(move || run(receiver));
            match handle {
                Ok(handle) => {
                    senders.push(sender);
                    handles.push(handle);
                }
                Err(_) => break,
            }
        }
        Self {
            senders,
            handles,
            next: 0,
        }
    }

    pub fn workers(&self) -> usize {
        self.senders.len()
    }

    pub fn submit(&mut self, job: Job) -> bool {
        if self.senders.is_empty() {
            return false;
        }
        let index = self.next % self.senders.len();
        self.next = self.next.wrapping_add(1);
        self.senders[index].send(job).is_ok()
    }

    pub fn shutdown(&mut self) {
        self.senders.clear();
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn run(receiver: Receiver<Job>) {
    while let Ok(job) = receiver.recv() {
        job();
    }
}

pub fn available_workers() -> usize {
    thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1)
}

pub fn plan_workers(frame_bytes: &[usize], maximum: usize) -> usize {
    let maximum = maximum.min(available_workers()).max(1);
    if maximum <= 1 || frame_bytes.is_empty() {
        return 1;
    }
    let total: usize = frame_bytes.iter().sum();
    let largest = frame_bytes.iter().copied().max().unwrap_or_default();
    if largest < MEDIUM_FRAME_BYTES || total < MEDIUM_BATCH_BYTES {
        return 1;
    }
    let by_bytes = total.div_ceil(MEDIUM_BATCH_BYTES);
    by_bytes.clamp(1, maximum)
}

const MEDIUM_FRAME_BYTES: usize = 1_024;
const MEDIUM_BATCH_BYTES: usize = 16 * 1_024;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn a_pool_runs_every_job_it_accepts() {
        let mut pool = WorkerPool::new(2);
        assert_eq!(pool.workers(), 2);
        let counter = Arc::new(AtomicUsize::new(0));
        for _ in 0..32 {
            let counter = Arc::clone(&counter);
            assert!(pool.submit(Box::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            })));
        }
        pool.shutdown();
        assert_eq!(counter.load(Ordering::SeqCst), 32);
    }

    #[test]
    fn a_pool_without_workers_refuses_jobs() {
        let mut pool = WorkerPool::new(0);
        assert_eq!(pool.workers(), 0);
        assert!(!pool.submit(Box::new(|| {})));
    }

    #[test]
    fn small_batches_stay_on_one_worker() {
        assert_eq!(plan_workers(&[128; 64], 4), 1);
        assert_eq!(plan_workers(&[], 4), 1);
        assert_eq!(plan_workers(&[4_096; 64], 1), 1);
    }

    #[test]
    fn large_batches_spread_across_workers() {
        let planned = plan_workers(&[4_096; 64], 4);
        assert!(planned >= 2, "planned {planned}");
        let planned = plan_workers(&[65_536; 8], 8);
        assert!(planned >= 2, "planned {planned}");
    }
}
