// SPDX-License-Identifier: MIT

use crate::ir::ThreadGraphSummary;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::Instant;

const MAX_STATE_FILE_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ThreadState {
    Idle,
    Ready,
    Running,
    Blocked { blocker_id: String, reason: String },
    Done,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ThreadEdgeKind {
    DependsOn,
    ProducesFor,
    Blocks,
    DelegatesTo,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreadNode {
    pub thread_id: String,
    pub role: Option<String>,
    pub state: ThreadState,
    #[serde(default)]
    pub active_symbols: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreadGraph {
    pub nodes: BTreeMap<String, ThreadNode>,
    pub edges: BTreeSet<(String, String, ThreadEdgeKind)>,
    pub seats_online: BTreeMap<String, bool>,
    pub facts: BTreeSet<String>,
}

impl ThreadGraph {
    pub fn upsert_node(&mut self, node: ThreadNode) {
        self.nodes.insert(node.thread_id.clone(), node);
    }

    pub fn add_edge(&mut self, from: impl Into<String>, to: impl Into<String>, kind: ThreadEdgeKind) {
        self.edges.insert((from.into(), to.into(), kind));
    }

    pub fn find_blocking_ancestor(&self, thread_id: &str) -> Option<(String, String)> {
        let mut stack = vec![thread_id.to_string()];
        let mut visited = BTreeSet::new();
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur.clone()) {
                continue;
            }
            if let Some(node) = self.nodes.get(&cur) {
                if let ThreadState::Blocked { blocker_id, reason } = &node.state {
                    return Some((blocker_id.clone(), reason.clone()));
                }
            }
            for (from, to, kind) in &self.edges {
                match kind {
                    ThreadEdgeKind::DependsOn if from == &cur => stack.push(to.clone()),
                    ThreadEdgeKind::Blocks if to == &cur => stack.push(from.clone()),
                    _ => {}
                }
            }
        }
        None
    }

    pub fn summary(&self) -> ThreadGraphSummary {
        let mut ready_threads = 0usize;
        let mut blocked_threads = 0usize;
        for n in self.nodes.values() {
            match n.state {
                ThreadState::Ready | ThreadState::Running => ready_threads += 1,
                ThreadState::Blocked { .. } => blocked_threads += 1,
                ThreadState::Idle | ThreadState::Done => {}
            }
        }
        ThreadGraphSummary {
            total_threads: self.nodes.len(),
            ready_threads,
            blocked_threads,
            seats_online: self.seats_online.clone(),
            active_facts: self.facts.iter().cloned().collect(),
        }
    }
}

fn read_bounded_no_symlink(path: &Path, deadline: Option<Instant>) -> Result<Option<String>, String> {
    if let Some(dl) = deadline {
        if Instant::now() >= dl {
            return Err("ERR_FIRESTARTER_DEADLINE_EXCEEDED".to_string());
        }
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("ERR_FIRESTARTER_STATE_STAT: {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!("ERR_FIRESTARTER_STATE_SYMLINK: {}", path.display()));
    }
    if meta.len() > MAX_STATE_FILE_BYTES {
        return Err(format!("ERR_FIRESTARTER_STATE_TOO_LARGE: {}", meta.len()));
    }
    let mut f = fs::File::open(path)
        .map_err(|e| format!("ERR_FIRESTARTER_STATE_OPEN: {}: {e}", path.display()))?;
    let mut out = String::new();
    f.by_ref()
        .take(MAX_STATE_FILE_BYTES + 1)
        .read_to_string(&mut out)
        .map_err(|e| format!("ERR_FIRESTARTER_STATE_READ: {e}"))?;
    if out.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err("ERR_FIRESTARTER_STATE_TOO_LARGE".to_string());
    }
    Ok(Some(out))
}

fn map_seat_name(raw: &str) -> Option<&'static str> {
    if raw.ends_with("ai-left-1") {
        Some("freelancer")
    } else if raw.ends_with("ai-left-3") {
        Some("inspector")
    } else if raw.ends_with("ai-left-4") {
        Some("secretary")
    } else if raw.ends_with("right-pty-1") {
        Some("foreman")
    } else {
        None
    }
}

pub fn ingest_state_git_until(dir: &Path, deadline: Option<Instant>) -> Result<ThreadGraph, String> {
    let mut g = ThreadGraph::default();
    let dmeta = fs::symlink_metadata(dir)
        .map_err(|e| format!("ERR_FIRESTARTER_STATE_DIR: {}: {e}", dir.display()))?;
    if dmeta.file_type().is_symlink() {
        return Err(format!("ERR_FIRESTARTER_STATE_SYMLINK: {}", dir.display()));
    }

    if let Some(tle_txt) = read_bounded_no_symlink(&dir.join("tle.txt"), deadline)? {
        if let Ok(j) = serde_json::from_str::<Value>(&tle_txt) {
            if let Some(sessions) = j.get("sessions").and_then(|v| v.as_array()) {
                for s in sessions {
                    if let Some(name) = s.get("name").and_then(|v| v.as_str()).and_then(map_seat_name) {
                        let alive = s.get("alive").and_then(|v| v.as_bool()).unwrap_or(false);
                        g.seats_online.insert(name.to_string(), alive);
                        g.upsert_node(ThreadNode {
                            thread_id: format!("seat:{name}"),
                            role: Some(name.to_string()),
                            state: if alive {
                                ThreadState::Ready
                            } else {
                                ThreadState::Blocked {
                                    blocker_id: format!("seat:{name}"),
                                    reason: "seat offline".to_string(),
                                }
                            },
                            active_symbols: BTreeSet::new(),
                        });
                    }
                }
            }
            if let Some(delegs) = j.get("delegations_newest").and_then(|v| v.as_array()) {
                for d in delegs {
                    let Some(id) = d.get("id").and_then(|v| v.as_str()) else { continue };
                    let st_raw = d.get("state").and_then(|v| v.as_str()).unwrap_or("UNKNOWN");
                    let role = d.get("target_role").and_then(|v| v.as_str()).map(|s| s.to_string());
                    let state = match st_raw.to_ascii_uppercase().as_str() {
                        "COMPLETED" | "DONE" => ThreadState::Done,
                        "BLOCKED" | "FAILED" => ThreadState::Blocked {
                            blocker_id: id.to_string(),
                            reason: format!("delegation {st_raw}"),
                        },
                        "ACKNOWLEDGED" | "DELIVERED" => ThreadState::Running,
                        _ => ThreadState::Ready,
                    };
                    g.upsert_node(ThreadNode {
                        thread_id: id.to_string(),
                        role,
                        state,
                        active_symbols: BTreeSet::new(),
                    });
                }
            }
        }
    }

    if let Some(cbms_txt) = read_bounded_no_symlink(&dir.join("cbms.json"), deadline)? {
        if let Ok(j) = serde_json::from_str::<Value>(&cbms_txt) {
            if j.pointer("/l2_ram_cache/records").and_then(|v| v.as_u64()).unwrap_or(0) > 0 {
                g.facts.insert("cbms:l2_hot".to_string());
            }
            if j.pointer("/l3_archive/records").and_then(|v| v.as_u64()).unwrap_or(0) > 0 {
                g.facts.insert("cbms:l3_online".to_string());
            }
        }
    }

    Ok(g)
}
