//! Repeated tool-call detection via canonical fingerprints and a bounded LRU
//! window.
//!
//! Fingerprints are computed from the tool name plus a *canonicalized* argument
//! vector (key/value pairs sorted lexicographically), so argument order never
//! changes identity. A duplicate whose predecessor is still **unresolved**
//! (intent recorded, outcome unknown) must not be re-executed: the engine
//! blocks it and routes through reconciliation instead of blind retrying.

use std::collections::{HashMap, VecDeque};

use crate::hash::fnv1a64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCall {
    pub tool: String,
    pub args: Vec<(String, String)>,
}

impl ToolCall {
    /// Stable canonical fingerprint (FNV-1a 64 over a canonical byte stream).
    pub fn fingerprint(&self) -> u64 {
        let mut buf: Vec<u8> = Vec::with_capacity(64 + 16 * self.args.len());
        buf.extend_from_slice(self.tool.as_bytes());
        buf.push(0x1f);
        let mut sorted: Vec<&(String, String)> = self.args.iter().collect();
        sorted.sort_by(|a, b| (a.0.as_str(), a.1.as_str()).cmp(&(b.0.as_str(), b.1.as_str())));
        for (k, v) in sorted {
            buf.extend_from_slice(k.as_bytes());
            buf.push(b'=');
            buf.extend_from_slice(v.as_bytes());
            buf.push(0x1f);
        }
        fnv1a64(&buf)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedupEntry {
    pub fingerprint: u64,
    /// Identity of the invocation (engine uses the obligation id).
    pub seq: u64,
    pub resolved: bool,
    pub tool: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DedupDecision {
    Allow,
    /// An identical call already exists in the window.
    Duplicate { seq: u64, resolved: bool },
}

/// Bounded LRU window of recent invocations.
#[derive(Debug)]
pub struct DedupWindow {
    cap: usize,
    map: HashMap<u64, DedupEntry>,
    order: VecDeque<u64>,
}

impl DedupWindow {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn check(&self, fingerprint: u64) -> DedupDecision {
        match self.map.get(&fingerprint) {
            Some(e) => DedupDecision::Duplicate { seq: e.seq, resolved: e.resolved },
            None => DedupDecision::Allow,
        }
    }

    pub fn record(&mut self, entry: DedupEntry) {
        if !self.order.contains(&entry.fingerprint) {
            self.order.push_back(entry.fingerprint);
        }
        self.map.insert(entry.fingerprint, entry);
        while self.map.len() > self.cap {
            match self.order.pop_front() {
                Some(old) => {
                    self.map.remove(&old);
                }
                None => break,
            }
        }
    }

    pub fn mark_resolved(&mut self, fingerprint: u64) -> bool {
        match self.map.get_mut(&fingerprint) {
            Some(e) => {
                e.resolved = true;
                true
            }
            None => false,
        }
    }

    /// Deterministic snapshot for persistence (sorted by seq).
    pub fn entries_sorted(&self) -> Vec<DedupEntry> {
        let mut v: Vec<DedupEntry> = self.map.values().cloned().collect();
        v.sort_by_key(|e| e.seq);
        v
    }

    /// Rehydrate from a persistence snapshot (must be in seq order).
    pub fn load_entries(&mut self, entries: Vec<DedupEntry>) {
        self.map.clear();
        self.order.clear();
        for e in entries {
            self.order.push_back(e.fingerprint);
            self.map.insert(e.fingerprint, e);
        }
        while self.map.len() > self.cap {
            match self.order.pop_front() {
                Some(old) => {
                    self.map.remove(&old);
                }
                None => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(tool: &str, args: &[(&str, &str)]) -> ToolCall {
        ToolCall {
            tool: tool.to_string(),
            args: args.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        }
    }

    #[test]
    fn canonicalization_ignores_arg_order() {
        let a = call("run", &[("a", "1"), ("b", "2")]);
        let b = call("run", &[("b", "2"), ("a", "1")]);
        assert_eq!(a.fingerprint(), b.fingerprint());
        let c = call("run", &[("a", "1"), ("b", "3")]);
        assert_ne!(a.fingerprint(), c.fingerprint());
        let d = call("run2", &[("a", "1"), ("b", "2")]);
        assert_ne!(a.fingerprint(), d.fingerprint());
    }

    #[test]
    fn window_bounded_lru() {
        let mut w = DedupWindow::new(3);
        for i in 0..5u64 {
            w.record(DedupEntry { fingerprint: i, seq: i, resolved: false, tool: "t".into() });
        }
        assert_eq!(w.len(), 3);
        // Oldest (0 and 1) evicted.
        assert_eq!(w.check(0), DedupDecision::Allow);
        assert_eq!(w.check(1), DedupDecision::Allow);
        assert!(matches!(w.check(2), DedupDecision::Duplicate { .. }));
        assert!(matches!(w.check(4), DedupDecision::Duplicate { .. }));
    }

    #[test]
    fn resolved_flag_flips() {
        let mut w = DedupWindow::new(4);
        w.record(DedupEntry { fingerprint: 7, seq: 1, resolved: false, tool: "t".into() });
        assert!(matches!(w.check(7), DedupDecision::Duplicate { resolved: false, .. }));
        assert!(w.mark_resolved(7));
        assert!(matches!(w.check(7), DedupDecision::Duplicate { resolved: true, .. }));
    }

    #[test]
    fn persistence_roundtrip() {
        let mut w = DedupWindow::new(8);
        w.record(DedupEntry { fingerprint: 1, seq: 1, resolved: true, tool: "a".into() });
        w.record(DedupEntry { fingerprint: 2, seq: 2, resolved: false, tool: "b".into() });
        let snap = w.entries_sorted();
        let mut w2 = DedupWindow::new(8);
        w2.load_entries(snap);
        assert!(matches!(w2.check(1), DedupDecision::Duplicate { resolved: true, .. }));
        assert!(matches!(w2.check(2), DedupDecision::Duplicate { resolved: false, .. }));
    }
}
