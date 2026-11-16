//! Hybrid logical clocks (§2.3), after Kulkarni et al., *Logical Physical Clocks* (2014).
//!
//! An HLC timestamp is `(wall_ms, logical, node)`. It never runs backwards, stays close to physical
//! time, and orders every send before the matching receive, so causal order survives process
//! boundaries without synchronized clocks.

use std::time::{SystemTime, UNIX_EPOCH};

use sanitaire_schema::{ClockConfig, Hlc};

use crate::KernelError;

/// How far ahead of local physical time a remote timestamp may be before it is rejected. Without a
/// bound, one peer with a wrong (or malicious) clock could drag every clock it talks to into the
/// future.
pub const MAX_FORWARD_SKEW_MS: u64 = 60_000;

#[derive(Debug, Clone)]
enum Physical {
    System,
    Manual { next_ms: u64, step_ms: u64 },
}

impl Physical {
    fn now_ms(&mut self) -> u64 {
        match self {
            Self::System => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| {
                    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
                }),
            Self::Manual { next_ms, step_ms } => {
                let now = *next_ms;
                *next_ms = next_ms.saturating_add(*step_ms);
                now
            }
        }
    }
}

/// A hybrid logical clock owned by one node.
#[derive(Debug, Clone)]
pub struct HybridClock {
    node: String,
    physical: Physical,
    wall_ms: u64,
    logical: u32,
}

impl HybridClock {
    /// A clock for `node` that reads physical time as `config` says.
    #[must_use]
    pub fn new(node: impl Into<String>, config: &ClockConfig) -> Self {
        let physical = match config {
            ClockConfig::System => Physical::System,
            ClockConfig::Manual { start_ms, step_ms } => Physical::Manual {
                next_ms: *start_ms,
                step_ms: *step_ms,
            },
        };
        Self {
            node: node.into(),
            physical,
            wall_ms: 0,
            logical: 0,
        }
    }

    /// Timestamps a local event or send: the result is later than every timestamp this clock has
    /// issued or observed, and not earlier than physical time.
    pub fn tick(&mut self) -> Hlc {
        let physical = self.physical.now_ms();
        if physical > self.wall_ms {
            self.wall_ms = physical;
            self.logical = 0;
        } else {
            self.bump();
        }
        self.current()
    }

    /// Merges a timestamp received from another node, then timestamps the receive. The result is
    /// later than `remote`.
    ///
    /// # Errors
    /// Fails, leaving the clock unchanged, if `remote` is more than [`MAX_FORWARD_SKEW_MS`] ahead of
    /// local physical time.
    pub fn observe(&mut self, remote: &Hlc) -> Result<Hlc, KernelError> {
        let physical = self.physical.now_ms();
        if remote.wall_ms > physical.saturating_add(MAX_FORWARD_SKEW_MS) {
            return Err(KernelError::InvalidRequest(format!(
                "remote timestamp is {} ms ahead of local time",
                remote.wall_ms - physical
            )));
        }
        let wall = physical.max(self.wall_ms).max(remote.wall_ms);
        let logical = match (wall == self.wall_ms, wall == remote.wall_ms) {
            (true, true) => self.logical.max(remote.logical),
            (true, false) => self.logical,
            (false, true) => remote.logical,
            (false, false) => {
                self.wall_ms = wall;
                self.logical = 0;
                return Ok(self.current());
            }
        };
        self.wall_ms = wall;
        self.logical = logical;
        self.bump();
        Ok(self.current())
    }

    /// Moves the clock past `issued`, a timestamp this clock issued in an earlier run, without
    /// reading physical time. Used when a kernel resumes from its own log: the next tick is then
    /// later than every logged event even if the wall clock has since stepped backwards. Unlike
    /// [`HybridClock::observe`], this applies no skew bound, because the timestamp is the
    /// kernel's own.
    pub fn advance_past(&mut self, issued: &Hlc) {
        if (issued.wall_ms, issued.logical) > (self.wall_ms, self.logical) {
            self.wall_ms = issued.wall_ms;
            self.logical = issued.logical;
        }
    }

    /// The most recent timestamp, without advancing the clock.
    #[must_use]
    pub fn current(&self) -> Hlc {
        Hlc {
            wall_ms: self.wall_ms,
            logical: self.logical,
            node: self.node.clone(),
        }
    }

    fn bump(&mut self) {
        match self.logical.checked_add(1) {
            Some(logical) => self.logical = logical,
            // 4 billion events in one millisecond: borrow a millisecond rather than wrap.
            None => {
                self.wall_ms = self.wall_ms.saturating_add(1);
                self.logical = 0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn manual(start_ms: u64, step_ms: u64) -> HybridClock {
        HybridClock::new("k", &ClockConfig::Manual { start_ms, step_ms })
    }

    #[test]
    fn ticks_are_strictly_increasing_even_when_physical_time_stalls() {
        let mut clock = manual(1_000, 0);
        let first = clock.tick();
        let second = clock.tick();
        assert!(second > first);
        assert_eq!((second.wall_ms, second.logical), (1_000, 1));
    }

    #[test]
    fn a_receive_is_ordered_after_the_send() {
        let mut clock = manual(1_000, 1);
        let remote = Hlc {
            wall_ms: 1_500,
            logical: 7,
            node: "peer".into(),
        };
        let received = clock.observe(&remote).unwrap();
        assert!(received > remote);
        assert!(clock.tick() > received);
    }

    #[test]
    fn a_resumed_clock_ticks_after_its_own_history_even_if_time_went_backwards() {
        let mut clock = manual(1_000, 0);
        let issued = Hlc {
            wall_ms: 5_000,
            logical: 3,
            node: "k".into(),
        };
        clock.advance_past(&issued);
        assert!(clock.tick() > issued);
        // An older timestamp never moves the clock back.
        clock.advance_past(&Hlc {
            wall_ms: 10,
            logical: 0,
            node: "k".into(),
        });
        assert!(clock.current() > issued);
    }

    #[test]
    fn far_future_timestamps_are_rejected_without_moving_the_clock() {
        let mut clock = manual(1_000, 0);
        let before = clock.tick();
        let remote = Hlc {
            wall_ms: 1_000 + MAX_FORWARD_SKEW_MS + 1,
            logical: 0,
            node: "liar".into(),
        };
        assert!(clock.observe(&remote).is_err());
        assert_eq!(clock.current(), before);
    }
}
