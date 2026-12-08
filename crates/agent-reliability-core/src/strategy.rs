//! Strategy ladder and typed reliability events.
//!
//! The governor turns signals (loops, budget exhaustion, unresolvable
//! reconciliations, duplicate storms) into a monotonic strategy escalation:
//!
//! `Normal → Cautious → Degraded → HumanEscalation`
//!
//! Transitions emit [`ReliabilityEvent::StrategyChanged`]; reaching
//! `HumanEscalation` additionally emits [`ReliabilityEvent::EscalationRaised`].
//! Successful progress resets the consecutive-signal counter (the strategy
//! itself never auto-downgrades — that is an operator decision).

use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strategy {
    Normal,
    Cautious,
    Degraded,
    HumanEscalation,
}

impl Strategy {
    pub fn name(&self) -> &'static str {
        match self {
            Strategy::Normal => "Normal",
            Strategy::Cautious => "Cautious",
            Strategy::Degraded => "Degraded",
            Strategy::HumanEscalation => "HumanEscalation",
        }
    }
    pub fn to_u8(self) -> u8 {
        self as u8
    }
    pub fn from_u8(v: u8) -> crate::error::CoreResult<Self> {
        Ok(match v {
            0 => Strategy::Normal,
            1 => Strategy::Cautious,
            2 => Strategy::Degraded,
            3 => Strategy::HumanEscalation,
            _ => {
                return Err(crate::error::CoreError::CheckpointCorrupted {
                    reason: format!("bad strategy tag {v}"),
                })
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscalationLevel {
    Advisory,
    Operator,
    Human,
}

#[derive(Debug, Clone)]
pub enum ReliabilityEvent {
    CheckpointWritten { seq: u64 },
    StrategyChanged { from: Strategy, to: Strategy, reason: String, seq: u64 },
    EscalationRaised { level: EscalationLevel, reason: String, seq: u64 },
    LoopDetected { verdict: &'static str, repeats: u32, seq: u64 },
    DuplicateBlocked { fingerprint: String, unresolved: bool, seq: u64 },
    BudgetExhausted { resource: &'static str, seq: u64 },
    ReconciliationRequired { obligation_id: u64, seq: u64 },
    ObligationAmbiguous { obligation_id: u64, seq: u64 },
    Restored { seq: u64, ambiguous_count: usize },
    CompletionRejected { failures: Vec<String>, seq: u64 },
    CompletionAccepted { seq: u64 },
    CancelledRun { seq: u64 },
}

impl ReliabilityEvent {
    pub fn describe(&self) -> String {
        match self {
            ReliabilityEvent::CheckpointWritten { seq } => format!("checkpoint(seq={seq})"),
            ReliabilityEvent::StrategyChanged { from, to, reason, seq } => {
                format!("strategy_changed(seq={seq}) {from:?} -> {to:?}: {reason}")
            }
            ReliabilityEvent::EscalationRaised { level, reason, seq } => {
                format!("escalation(seq={seq}) {level:?}: {reason}")
            }
            ReliabilityEvent::LoopDetected { verdict, repeats, seq } => {
                format!("loop_detected(seq={seq}) {verdict} repeats={repeats}")
            }
            ReliabilityEvent::DuplicateBlocked { fingerprint, unresolved, seq } => {
                format!("duplicate_blocked(seq={seq}) fp={fingerprint} unresolved={unresolved}")
            }
            ReliabilityEvent::BudgetExhausted { resource, seq } => {
                format!("budget_exhausted(seq={seq}) {resource}")
            }
            ReliabilityEvent::ReconciliationRequired { obligation_id, seq } => {
                format!("reconciliation_required(seq={seq}) obligation={obligation_id}")
            }
            ReliabilityEvent::ObligationAmbiguous { obligation_id, seq } => {
                format!("obligation_ambiguous(seq={seq}) obligation={obligation_id}")
            }
            ReliabilityEvent::Restored { seq, ambiguous_count } => {
                format!("restored(seq={seq}) ambiguous={ambiguous_count}")
            }
            ReliabilityEvent::CompletionRejected { failures, seq } => {
                format!("completion_rejected(seq={seq}) failures={failures:?}")
            }
            ReliabilityEvent::CompletionAccepted { seq } => format!("completion_accepted(seq={seq})"),
            ReliabilityEvent::CancelledRun { seq } => format!("cancelled(seq={seq})"),
        }
    }
}

/// Integration point: the harness supplies its own sink (log, bus, metrics).
pub trait EventSink: Send + Sync {
    fn emit(&self, event: &ReliabilityEvent);
}

/// Collecting sink (tests/demo).
#[derive(Default)]
pub struct VecSink {
    events: Mutex<Vec<ReliabilityEvent>>,
}

impl VecSink {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn snapshot(&self) -> Vec<ReliabilityEvent> {
        self.events.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
    pub fn count(&self) -> usize {
        self.events.lock().unwrap_or_else(|p| p.into_inner()).len()
    }
}

impl EventSink for VecSink {
    fn emit(&self, event: &ReliabilityEvent) {
        self.events.lock().unwrap_or_else(|p| p.into_inner()).push(event.clone());
    }
}

#[derive(Debug)]
pub struct Governor {
    current: Strategy,
    consecutive_signals: u32,
}

impl Governor {
    pub fn new(current: Strategy) -> Self {
        Self { current, consecutive_signals: 0 }
    }

    pub fn current(&self) -> Strategy {
        self.current
    }

    pub fn consecutive_signals(&self) -> u32 {
        self.consecutive_signals
    }

    /// Record one reliability signal; returns Some(new_strategy) when the
    /// ladder advanced.
    pub fn note_signal(&mut self, sink: &dyn EventSink, seq: u64) -> Option<Strategy> {
        self.consecutive_signals += 1;
        let next = match self.current {
            Strategy::Normal => Some(Strategy::Cautious),
            Strategy::Cautious => Some(Strategy::Degraded),
            Strategy::Degraded => Some(Strategy::HumanEscalation),
            Strategy::HumanEscalation => None,
        };
        if let Some(to) = next {
            let from = self.current;
            self.current = to;
            sink.emit(&ReliabilityEvent::StrategyChanged {
                from,
                to,
                reason: format!("{} consecutive reliability signal(s)", self.consecutive_signals),
                seq,
            });
            if to == Strategy::HumanEscalation {
                sink.emit(&ReliabilityEvent::EscalationRaised {
                    level: EscalationLevel::Human,
                    reason: "strategy ladder reached HumanEscalation".to_string(),
                    seq,
                });
            }
            return Some(to);
        }
        None
    }

    /// Immediate operator/human escalation, bypassing the ladder.
    pub fn force_escalate(&mut self, sink: &dyn EventSink, reason: &str, seq: u64) -> Strategy {
        self.consecutive_signals += 1;
        if self.current < Strategy::HumanEscalation {
            let from = self.current;
            self.current = Strategy::HumanEscalation;
            sink.emit(&ReliabilityEvent::StrategyChanged {
                from,
                to: Strategy::HumanEscalation,
                reason: reason.to_string(),
                seq,
            });
        }
        sink.emit(&ReliabilityEvent::EscalationRaised {
            level: EscalationLevel::Human,
            reason: reason.to_string(),
            seq,
        });
        self.current
    }

    /// Successful progress resets consecutive signals (strategy unchanged).
    pub fn reset_progress(&mut self) {
        self.consecutive_signals = 0;
    }

    pub fn set_current(&mut self, s: Strategy) {
        self.current = s;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ladder_monotonic_with_events() {
        let sink = VecSink::new();
        let mut g = Governor::new(Strategy::Normal);
        assert_eq!(g.note_signal(&sink, 1), Some(Strategy::Cautious));
        assert_eq!(g.note_signal(&sink, 2), Some(Strategy::Degraded));
        assert_eq!(g.note_signal(&sink, 3), Some(Strategy::HumanEscalation));
        assert_eq!(g.note_signal(&sink, 4), None);
        assert_eq!(g.current(), Strategy::HumanEscalation);
        let events = sink.snapshot();
        assert_eq!(events.len(), 4); // 3 strategy changes + 1 escalation; 4th signal adds none
        assert!(matches!(events[0], ReliabilityEvent::StrategyChanged { .. }));
        assert!(matches!(events[3], ReliabilityEvent::EscalationRaised { .. }));
    }

    #[test]
    fn progress_resets_counter_not_strategy() {
        let sink = VecSink::new();
        let mut g = Governor::new(Strategy::Normal);
        g.note_signal(&sink, 1);
        assert_eq!(g.current(), Strategy::Cautious);
        g.reset_progress();
        assert_eq!(g.consecutive_signals(), 0);
        g.note_signal(&sink, 2);
        assert_eq!(g.current(), Strategy::Degraded);
    }
}
