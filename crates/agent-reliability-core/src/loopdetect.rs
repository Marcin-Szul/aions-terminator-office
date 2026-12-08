//! Compiler-error loop detection.
//!
//! The harness feeds every compiler/verification failure back as a
//! [`CompileFeedback`] carrying two stable fingerprints:
//!
//! * `error_fp` — fingerprint of the normalized compiler diagnostics,
//! * `source_fp` — fingerprint of the source content that produced them.
//!
//! Two loop shapes are recognized:
//!
//! * **Stalled** — the same error fingerprint keeps recurring with the *same*
//!   source fingerprint: the agent is repeating itself without progress.
//! * **Churning** — the error fingerprint persists while the source keeps
//!   *changing*: edits are not addressing the failure.
//!
//! Both verdicts drive the strategy governor toward escalation.

use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileFeedback {
    pub error_fp: u64,
    pub source_fp: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopVerdict {
    None,
    Stalled { repeats: u32 },
    Churning { error_repeats: u32, distinct_sources: u32 },
}

impl LoopVerdict {
    pub fn is_loop(&self) -> bool {
        !matches!(self, LoopVerdict::None)
    }
    pub fn describe(&self) -> &'static str {
        match self {
            LoopVerdict::None => "none",
            LoopVerdict::Stalled { .. } => "stalled",
            LoopVerdict::Churning { .. } => "churning",
        }
    }
}

/// Persisted (deterministic) form of one error-fingerprint history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopEntry {
    pub error_fp: u64,
    pub count: u32,
    pub same_src_streak: u32,
    pub last_src: u64,
    pub distinct_sources: u32,
}

const MAX_DISTINCT_SOURCES: usize = 16;
const MAX_TRACKED_DECODE: usize = 100_000;

#[derive(Debug)]
struct ErrHistory {
    count: u32,
    same_src_streak: u32,
    last_src: u64,
    distinct: HashSet<u64>,
}

#[derive(Debug)]
pub struct LoopTracker {
    same_src_limit: u32,
    churn_limit: u32,
    max_tracked: usize,
    map: BTreeMap<u64, ErrHistory>,
}

impl LoopTracker {
    pub fn new(same_src_limit: u32, churn_limit: u32, max_tracked: usize) -> Self {
        Self {
            same_src_limit: same_src_limit.max(2),
            churn_limit: churn_limit.max(2),
            max_tracked: max_tracked.max(1),
            map: BTreeMap::new(),
        }
    }

    pub fn observe(&mut self, fb: &CompileFeedback) -> LoopVerdict {
        if self.map.len() >= self.max_tracked && !self.map.contains_key(&fb.error_fp) {
            // Evict the smallest (oldest by BTreeMap order) entry.
            if let Some(first) = self.map.keys().next().copied() {
                self.map.remove(&first);
            }
        }
        let e = self.map.entry(fb.error_fp).or_insert(ErrHistory {
            count: 0,
            same_src_streak: 0,
            last_src: 0,
            distinct: HashSet::new(),
        });
        if e.count > 0 && e.last_src == fb.source_fp {
            e.same_src_streak += 1;
        } else {
            e.same_src_streak = 0;
            if e.distinct.len() < MAX_DISTINCT_SOURCES {
                e.distinct.insert(fb.source_fp);
            }
        }
        e.last_src = fb.source_fp;
        e.count += 1;

        if e.same_src_streak + 1 >= self.same_src_limit {
            return LoopVerdict::Stalled { repeats: e.same_src_streak + 1 };
        }
        if e.count >= self.churn_limit && e.distinct.len() >= 2 {
            return LoopVerdict::Churning {
                error_repeats: e.count,
                distinct_sources: e.distinct.len() as u32,
            };
        }
        LoopVerdict::None
    }

    pub fn entries(&self) -> Vec<LoopEntry> {
        self.map
            .iter()
            .map(|(fp, e)| LoopEntry {
                error_fp: *fp,
                count: e.count,
                same_src_streak: e.same_src_streak,
                last_src: e.last_src,
                distinct_sources: e.distinct.len() as u32,
            })
            .collect()
    }

    pub fn load_entries(&mut self, entries: Vec<LoopEntry>) {
        self.map.clear();
        for e in entries {
            if self.map.len() >= self.max_tracked {
                break;
            }
            let mut distinct = HashSet::new();
            distinct.insert(e.last_src);
            self.map.insert(
                e.error_fp,
                ErrHistory {
                    count: e.count,
                    same_src_streak: e.same_src_streak,
                    last_src: e.last_src,
                    distinct,
                },
            );
        }
    }

    pub fn decode_cap() -> usize {
        MAX_TRACKED_DECODE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const E: u64 = 0xEEEE;

    #[test]
    fn stalled_detected_after_same_source_repeats() {
        let mut t = LoopTracker::new(3, 10, 1000);
        assert_eq!(t.observe(&CompileFeedback { error_fp: E, source_fp: 1 }), LoopVerdict::None);
        assert_eq!(t.observe(&CompileFeedback { error_fp: E, source_fp: 1 }), LoopVerdict::None);
        assert_eq!(
            t.observe(&CompileFeedback { error_fp: E, source_fp: 1 }),
            LoopVerdict::Stalled { repeats: 3 }
        );
    }

    #[test]
    fn churning_detected_when_source_keeps_changing() {
        let mut t = LoopTracker::new(3, 6, 1000);
        for src in 0..5u64 {
            let v = t.observe(&CompileFeedback { error_fp: E, source_fp: src });
            assert!(!v.is_loop(), "early loop at {src}");
        }
        let v = t.observe(&CompileFeedback { error_fp: E, source_fp: 5 });
        assert!(matches!(v, LoopVerdict::Churning { .. }));
    }

    #[test]
    fn different_errors_do_not_interfere() {
        let mut t = LoopTracker::new(3, 10, 1000);
        for _ in 0..2 {
            t.observe(&CompileFeedback { error_fp: E, source_fp: 1 });
        }
        assert_eq!(t.observe(&CompileFeedback { error_fp: 0xAAAA, source_fp: 1 }), LoopVerdict::None);
    }

    #[test]
    fn bounded_tracking() {
        let mut t = LoopTracker::new(3, 10, 4);
        for i in 0..100u64 {
            t.observe(&CompileFeedback { error_fp: i, source_fp: i });
        }
        assert!(t.map.len() <= 4);
    }
}
