//! Bounded, in-memory tier history for independently enrolled physical pools.
//! No filesystem traversal, trust resolution, persistence or execution authority.
pub const MAX_TIERS: usize = 64;
pub const MAX_SAMPLES: usize = 672;
pub const MAX_GAP_SECONDS: u64 = 1800;
pub const MAX_AGE_SECONDS: u64 = 1200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tier {
    pub id: u32,
    pub files: u64,
    pub directories: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Unknown,
    Observed {
        total_bytes: u64,
        available_bytes: u64,
        tiers: Vec<Tier>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sample {
    pub pool: [u8; 32],
    pub at: u64,
    pub state: State,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Append {
    Added,
    Duplicate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freshness {
    Empty,
    Future,
    Stale,
    Unknown,
    Observed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TierDelta {
    pub id: u32,
    pub files: i128,
    pub directories: i128,
    pub logical_bytes: i128,
    pub allocated_bytes: i128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trend {
    Insufficient,
    UnknownGap,
    ExcessiveGap,
    CapacityChanged,
    Compared {
        from: u64,
        to: u64,
        available_bytes: i128,
        tiers: Vec<TierDelta>,
    },
}

/// A single physical-pool enrollment. IDs are opaque, caller-supplied labels;
/// distinct IDs do not independently prove physical storage independence.
pub struct Series {
    pool: [u8; 32],
    tier_ids: Vec<u32>,
    samples: std::collections::VecDeque<Sample>,
}

impl Series {
    pub fn new(pool: [u8; 32], tier_ids: Vec<u32>) -> Result<Self, &'static str> {
        if pool == [0; 32]
            || tier_ids.is_empty()
            || tier_ids.len() > MAX_TIERS
            || tier_ids.contains(&0)
            || !tier_ids.windows(2).all(|w| w[0] < w[1])
        {
            return Err("invalid_tier_enrollment");
        }
        Ok(Self {
            pool,
            tier_ids,
            samples: std::collections::VecDeque::new(),
        })
    }

    /// Admits a single aggregate observation, not a verified inventory.
    /// The caller must independently authenticate pool, scope, and clock.
    pub fn append(&mut self, sample: Sample) -> Result<Append, &'static str> {
        if sample.pool != self.pool || sample.at == 0 {
            return Err("invalid_tier_sample_identity");
        }
        if let State::Observed {
            total_bytes,
            available_bytes,
            tiers,
        } = &sample.state
        {
            if *total_bytes == 0
                || available_bytes > total_bytes
                || tiers.len() != self.tier_ids.len()
                || !tiers
                    .iter()
                    .zip(&self.tier_ids)
                    .all(|(tier, id)| tier.id == *id)
            {
                return Err("invalid_tier_sample");
            }
        }
        if let Some(last) = self.samples.back() {
            if sample.at < last.at {
                return Err("tier_clock_nonincreasing");
            }
            if sample.at == last.at {
                return if &sample == last {
                    Ok(Append::Duplicate)
                } else {
                    Err("tier_sample_conflict")
                };
            }
        }
        if self.samples.len() == MAX_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
        Ok(Append::Added)
    }

    pub fn samples(&self) -> &std::collections::VecDeque<Sample> {
        &self.samples
    }

    /// No clock authority is established by this comparison.
    pub fn freshness(&self, now: u64) -> Freshness {
        let Some(sample) = self.samples.back() else {
            return Freshness::Empty;
        };
        if now < sample.at {
            return Freshness::Future;
        }
        if now - sample.at > MAX_AGE_SECONDS {
            return Freshness::Stale;
        }
        match &sample.state {
            State::Unknown => Freshness::Unknown,
            State::Observed { .. } => Freshness::Observed,
        }
    }

    /// Compares only consecutive admitted observations. No forecast, quota,
    /// immutable audit or permission to move or dispose of source data.
    pub fn trend(&self) -> Trend {
        match self.samples.len() {
            0 | 1 => Trend::Insufficient,
            len => self.span(len - 2),
        }
    }

    /// Compares the latest observation with one at least `seconds` older.
    /// Every sample between them must be comparable, so a gap, unknown sample
    /// or capacity change anywhere in the window withholds the result.
    pub fn window(&self, seconds: u64) -> Trend {
        let start = self.samples.back().and_then(|last| {
            let limit = last.at.checked_sub(seconds.max(1))?;
            self.samples.iter().rposition(|s| s.at <= limit)
        });
        start.map_or(Trend::Insufficient, |start| self.span(start))
    }

    fn span(&self, start: usize) -> Trend {
        let steps = self
            .samples
            .range(start..)
            .zip(self.samples.range(start + 1..));
        for (a, b) in steps {
            let (
                State::Observed {
                    total_bytes: before,
                    ..
                },
                State::Observed {
                    total_bytes: after, ..
                },
            ) = (&a.state, &b.state)
            else {
                return Trend::UnknownGap;
            };
            if before != after {
                return Trend::CapacityChanged;
            }
            if b.at - a.at > MAX_GAP_SECONDS {
                return Trend::ExcessiveGap;
            }
        }
        let (Some(a), Some(b)) = (self.samples.get(start), self.samples.back()) else {
            return Trend::Insufficient;
        };
        let (
            State::Observed {
                available_bytes: a_free,
                tiers: a_tiers,
                ..
            },
            State::Observed {
                available_bytes: b_free,
                tiers: b_tiers,
                ..
            },
        ) = (&a.state, &b.state)
        else {
            return Trend::UnknownGap;
        };
        let delta = |x: u64, y: u64| i128::from(y) - i128::from(x);
        Trend::Compared {
            from: a.at,
            to: b.at,
            available_bytes: delta(*a_free, *b_free),
            tiers: a_tiers
                .iter()
                .zip(b_tiers)
                .map(|(x, y)| TierDelta {
                    id: x.id,
                    files: delta(x.files, y.files),
                    directories: delta(x.directories, y.directories),
                    logical_bytes: delta(x.logical_bytes, y.logical_bytes),
                    allocated_bytes: delta(x.allocated_bytes, y.allocated_bytes),
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(at: u64, bytes: u64, free: u64) -> Sample {
        Sample {
            pool: [1; 32],
            at,
            state: State::Observed {
                total_bytes: 100,
                available_bytes: free,
                tiers: vec![Tier {
                    id: 1,
                    files: 1,
                    directories: 1,
                    logical_bytes: bytes,
                    allocated_bytes: bytes,
                }],
            },
        }
    }

    fn series() -> Series {
        Series::new([1; 32], vec![1]).unwrap()
    }

    #[test]
    fn enrollment_boundaries() {
        assert!(Series::new([0; 32], vec![1]).is_err());
        for ids in [vec![], vec![0], vec![1, 1], vec![2, 1], (1..=65).collect()] {
            assert!(Series::new([1; 32], ids).is_err());
        }
        assert!(Series::new([1; 32], (1..=64).collect()).is_ok());
    }

    #[test]
    fn exact_pool_and_tier_binding() {
        let mut h = series();
        let mut s = sample(1, 0, 100);
        s.pool = [2; 32];
        assert!(h.append(s).is_err());
        let mut s = sample(1, 0, 100);
        if let State::Observed { tiers, .. } = &mut s.state {
            tiers[0].id = 2;
        }
        assert!(h.append(s).is_err());
        let mut s = sample(1, 0, 100);
        if let State::Observed { tiers, .. } = &mut s.state {
            tiers.push(tiers[0].clone());
        }
        assert!(h.append(s).is_err());
        assert!(h.samples().is_empty());
    }

    #[test]
    fn invalid_capacity_and_time() {
        let mut h = series();
        assert!(h.append(sample(0, 0, 100)).is_err());
        assert!(h.append(sample(1, 0, 101)).is_err());
        let mut s = sample(1, 0, 0);
        if let State::Observed { total_bytes, .. } = &mut s.state {
            *total_bytes = 0;
        }
        assert!(h.append(s).is_err());
    }

    #[test]
    fn duplicates_conflicts_and_rollback() {
        let mut h = series();
        let s = sample(10, 0, 90);
        assert_eq!(h.append(s.clone()), Ok(Append::Added));
        assert_eq!(h.append(s), Ok(Append::Duplicate));
        assert!(h.append(sample(10, 1, 90)).is_err());
        assert!(h.append(sample(9, 0, 90)).is_err());
        assert_eq!(h.samples().len(), 1);
    }

    #[test]
    fn retention() {
        let mut h = series();
        for at in 1..=MAX_SAMPLES as u64 + 1 {
            h.append(sample(at, 0, 100)).unwrap();
        }
        assert_eq!(h.samples().len(), MAX_SAMPLES);
        assert_eq!(h.samples().front().unwrap().at, 2);
        assert_eq!(h.samples().back().unwrap().at, MAX_SAMPLES as u64 + 1);
    }

    #[test]
    fn freshness_boundaries() {
        let mut h = series();
        assert_eq!(h.freshness(100), Freshness::Empty);
        h.append(sample(100, 0, 90)).unwrap();
        assert_eq!(h.freshness(99), Freshness::Future);
        assert_eq!(h.freshness(1300), Freshness::Observed);
        assert_eq!(h.freshness(1301), Freshness::Stale);
        h.append(Sample {
            pool: [1; 32],
            at: 200,
            state: State::Unknown,
        })
        .unwrap();
        assert_eq!(h.freshness(200), Freshness::Unknown);
    }

    #[test]
    fn signed_delta_and_extreme_values() {
        let mut h = series();
        assert_eq!(h.trend(), Trend::Insufficient);
        h.append(sample(1, u64::MAX, 100)).unwrap();
        h.append(sample(1801, 0, 90)).unwrap();
        assert_eq!(
            h.trend(),
            Trend::Compared {
                from: 1,
                to: 1801,
                available_bytes: -10,
                tiers: vec![TierDelta {
                    id: 1,
                    files: 0,
                    directories: 0,
                    logical_bytes: -i128::from(u64::MAX),
                    allocated_bytes: -i128::from(u64::MAX),
                }],
            }
        );
    }

    #[test]
    fn incompatible_samples() {
        let mut h = series();
        h.append(sample(1, 0, 100)).unwrap();
        h.append(sample(1802, 0, 90)).unwrap();
        assert_eq!(h.trend(), Trend::ExcessiveGap);
        let mut s = sample(1803, 0, 90);
        if let State::Observed { total_bytes, .. } = &mut s.state {
            *total_bytes = 200;
        }
        h.append(s).unwrap();
        assert_eq!(h.trend(), Trend::CapacityChanged);
        h.append(Sample {
            pool: [1; 32],
            at: 1804,
            state: State::Unknown,
        })
        .unwrap();
        assert_eq!(h.trend(), Trend::UnknownGap);
        h.append(sample(1805, 0, 90)).unwrap();
        assert_eq!(h.trend(), Trend::UnknownGap);
    }

    #[test]
    fn window_needs_full_continuous_coverage() {
        let mut h = series();
        assert_eq!(h.window(60), Trend::Insufficient);
        for (at, bytes) in [(1000, 1), (2000, 5), (3000, 2), (4000, 9)] {
            h.append(sample(at, bytes, 90)).unwrap();
        }
        let from = |t| match t {
            Trend::Compared { from, tiers, .. } => Some((from, tiers[0].allocated_bytes)),
            _ => None,
        };
        assert_eq!(from(h.window(0)), Some((3000, 7)));
        assert_eq!(from(h.window(1000)), Some((3000, 7)));
        assert_eq!(from(h.window(1001)), Some((2000, 4)));
        assert_eq!(from(h.window(3000)), Some((1000, 8)));
        assert_eq!(h.window(3001), Trend::Insufficient);
        assert_eq!(h.window(u64::MAX), Trend::Insufficient);
        h.append(sample(5801, 9, 90)).unwrap();
        assert_eq!(h.window(3000), Trend::ExcessiveGap);
        h.append(sample(6000, 10, 90)).unwrap();
        assert_eq!(from(h.window(100)), Some((5801, 1)));
        assert_eq!(h.window(3000), Trend::ExcessiveGap);
    }
}
