use std::collections::VecDeque;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChaosPlan {
    pub seed: u64,
    pub max_jitter_ms: u64,
    pub reorder_per_mille: u32,
    pub duplicate_per_mille: u32,
    pub drop_per_mille: u32,
    pub disconnect_after_frames: Option<usize>,
}

impl Default for ChaosPlan {
    fn default() -> Self {
        Self {
            seed: 1,
            max_jitter_ms: 0,
            reorder_per_mille: 0,
            duplicate_per_mille: 0,
            drop_per_mille: 0,
            disconnect_after_frames: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChaosEvent {
    Delivery { at_ms: u64, frame: Vec<u8> },
    Dropped { frame: Vec<u8> },
    Duplicated { at_ms: u64, frame: Vec<u8> },
    Disconnect { at_ms: u64 },
}

#[derive(Debug)]
pub struct ChaosLink {
    plan: ChaosPlan,
    state: u64,
    sent: usize,
    held: VecDeque<(u64, Vec<u8>)>,
    disconnected: bool,
}

impl ChaosLink {
    pub fn new(plan: ChaosPlan) -> Self {
        Self {
            plan,
            state: plan.seed,
            sent: 0,
            held: VecDeque::new(),
            disconnected: false,
        }
    }

    pub fn plan(&self) -> ChaosPlan {
        self.plan
    }

    pub fn held(&self) -> usize {
        self.held.len()
    }

    pub fn is_disconnected(&self) -> bool {
        self.disconnected
    }

    pub fn send(&mut self, now_ms: u64, frame: &[u8]) -> Vec<ChaosEvent> {
        let mut events = Vec::new();
        if self.disconnected {
            events.push(ChaosEvent::Dropped {
                frame: frame.to_vec(),
            });
            return events;
        }
        self.sent += 1;
        if let Some(limit) = self.plan.disconnect_after_frames {
            if self.sent > limit {
                self.disconnected = true;
                let at_ms = now_ms.saturating_add(self.jitter());
                events.push(ChaosEvent::Disconnect { at_ms });
                return events;
            }
        }
        if self.roll_time(self.plan.drop_per_mille) {
            events.push(ChaosEvent::Dropped {
                frame: frame.to_vec(),
            });
            return events;
        }
        let mut delay = self.jitter();
        if self.roll_time(self.plan.reorder_per_mille) {
            delay = delay.saturating_add(self.plan.max_jitter_ms.max(1));
        }
        let at_ms = now_ms.saturating_add(delay);
        self.held.push_back((at_ms, frame.to_vec()));
        if self.roll_time(self.plan.duplicate_per_mille) {
            let at_ms = at_ms.saturating_add(self.plan.max_jitter_ms.max(1));
            events.push(ChaosEvent::Duplicated {
                at_ms,
                frame: frame.to_vec(),
            });
            self.held.push_back((at_ms, frame.to_vec()));
        }
        events
    }

    pub fn release(&mut self, now_ms: u64) -> Vec<ChaosEvent> {
        let mut ready: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut index = 0;
        while index < self.held.len() {
            if self.held[index].0 <= now_ms {
                if let Some(entry) = self.held.remove(index) {
                    ready.push(entry);
                }
            } else {
                index += 1;
            }
        }
        ready.sort_by_key(|(at_ms, _)| *at_ms);
        ready
            .into_iter()
            .map(|(at_ms, frame)| ChaosEvent::Delivery { at_ms, frame })
            .collect()
    }

    fn jitter(&mut self) -> u64 {
        if self.plan.max_jitter_ms == 0 {
            return 0;
        }
        self.next() % (self.plan.max_jitter_ms + 1)
    }

    fn roll_time(&mut self, per_mille: u32) -> bool {
        if per_mille == 0 {
            return false;
        }
        (self.next() % 1000) < u64::from(per_mille.min(1000))
    }

    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mtcore_protocol::lifecycle::{Event, State};

    fn frames() -> Vec<Vec<u8>> {
        (0..8).map(|index| vec![index as u8; 4]).collect()
    }

    fn run(plan: ChaosPlan) -> Vec<(u64, Vec<u8>)> {
        let mut link = ChaosLink::new(plan);
        let mut delivered = Vec::new();
        for (index, frame) in frames().into_iter().enumerate() {
            let _ = link.send(index as u64, &frame);
            for event in link.release(index as u64 + 10) {
                if let ChaosEvent::Delivery { at_ms, frame } = event {
                    delivered.push((at_ms, frame));
                }
            }
        }
        delivered
    }

    #[test]
    fn the_same_seed_reproduces_the_same_delivery_trace() {
        let plan = ChaosPlan {
            seed: 7,
            max_jitter_ms: 9,
            reorder_per_mille: 400,
            duplicate_per_mille: 200,
            drop_per_mille: 100,
            disconnect_after_frames: None,
        };
        assert_eq!(run(plan), run(plan));
        let other = ChaosPlan { seed: 8, ..plan };
        assert_ne!(run(plan), run(other));
    }

    #[test]
    fn a_quiet_link_delivers_every_frame_in_order_without_delay() {
        let delivered = run(ChaosPlan::default());
        assert_eq!(delivered.len(), 8);
        for (index, (at_ms, frame)) in delivered.iter().enumerate() {
            assert_eq!(*at_ms, index as u64);
            assert_eq!(frame, &frames()[index]);
        }
    }

    #[test]
    fn jitter_and_reorder_change_order_but_not_the_frame_count() {
        let plan = ChaosPlan {
            seed: 3,
            max_jitter_ms: 6,
            reorder_per_mille: 1000,
            ..ChaosPlan::default()
        };
        let delivered = run(plan);
        assert_eq!(delivered.len(), 8);
        let mut seen: Vec<Vec<u8>> = delivered.iter().map(|(_, f)| f.clone()).collect();
        seen.sort();
        let mut expected = frames();
        expected.sort();
        assert_eq!(seen, expected);
        assert!(
            delivered
                .windows(2)
                .any(|pair| pair[0].0 > pair[1].0 || pair[0].1 != pair[1].1)
        );
    }

    #[test]
    fn drops_and_duplicates_are_reported_and_bounded() {
        let plan = ChaosPlan {
            seed: 11,
            max_jitter_ms: 3,
            reorder_per_mille: 0,
            duplicate_per_mille: 300,
            drop_per_mille: 300,
            disconnect_after_frames: None,
        };
        let mut link = ChaosLink::new(plan);
        let mut dropped = 0;
        let mut duplicated = 0;
        for (index, frame) in frames().into_iter().enumerate() {
            for event in link.send(index as u64, &frame) {
                match event {
                    ChaosEvent::Dropped { .. } => dropped += 1,
                    ChaosEvent::Duplicated { .. } => duplicated += 1,
                    _ => {}
                }
            }
        }
        assert!(dropped > 0 && dropped < 8);
        assert!(duplicated > 0);
    }

    #[test]
    fn a_link_can_be_cut_and_then_drops_everything() {
        let plan = ChaosPlan {
            seed: 5,
            disconnect_after_frames: Some(2),
            ..ChaosPlan::default()
        };
        let mut link = ChaosLink::new(plan);
        let mut disconnects = 0;
        for (index, frame) in frames().into_iter().enumerate() {
            for event in link.send(index as u64, &frame) {
                if matches!(event, ChaosEvent::Disconnect { .. }) {
                    disconnects += 1;
                }
            }
        }
        assert_eq!(disconnects, 1);
        assert!(link.is_disconnected());
        assert!(matches!(
            link.send(9, &[0xff; 4]).first(),
            Some(ChaosEvent::Dropped { .. })
        ));
    }

    #[test]
    fn the_kernel_survives_a_chaos_disconnect_and_a_fresh_connection() {
        let mut kernel =
            mtcore_protocol::lifecycle::Engine::new(mtcore_types::ResourceLimits::default());
        let mut actions = mtcore_protocol::lifecycle::Actions::default();
        kernel.step(Event::Start, &mut actions).expect("start");
        assert_eq!(kernel.state(), State::Connecting);
        actions.clear();
        kernel
            .step(Event::Connected, &mut actions)
            .expect("connected");
        assert_eq!(kernel.state(), State::Connected);
        let plan = ChaosPlan {
            seed: 21,
            disconnect_after_frames: Some(1),
            ..ChaosPlan::default()
        };
        let mut link = ChaosLink::new(plan);
        let mut cut = None;
        for (index, frame) in frames().into_iter().enumerate() {
            for event in link.send(index as u64, &frame) {
                if let ChaosEvent::Disconnect { at_ms } = event {
                    cut = Some(at_ms);
                }
            }
        }
        assert!(cut.is_some());
        actions.clear();
        kernel.step(Event::Close, &mut actions).expect("close");
        assert_eq!(kernel.state(), State::Closed);
        let mut restarted =
            mtcore_protocol::lifecycle::Engine::new(mtcore_types::ResourceLimits::default());
        restarted
            .step(Event::Start, &mut actions)
            .expect("restart start");
        assert_eq!(restarted.state(), State::Connecting);
        actions.clear();
        restarted
            .step(Event::Connected, &mut actions)
            .expect("restart connected");
        assert_eq!(restarted.state(), State::Connected);
    }
}
