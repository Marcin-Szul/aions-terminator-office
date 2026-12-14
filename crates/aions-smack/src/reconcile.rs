
use crate::io_util::{atomic_write_private, ensure_private_dir, now_unix_ms};
use crate::outbox::Outbox;
use crate::typestate::OutboxState;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmackStateSnapshot {
    pub role: String,
    pub updated_at_ms: u64,
    pub counts_by_state: BTreeMap<String, usize>,
    pub last_5_published_slugs: Vec<String>,
    pub awaiting_owner: Vec<String>,
    pub dlq_alerts: Vec<String>,
}

pub fn reconcile_all(
    outbox: &mut Outbox,
    state_git_dir: Option<&Path>,
    cbms_ledger_path: Option<&Path>,
) -> Result<SmackStateSnapshot, String> {
    let mut to_sync = Vec::new();
    for (id, rec) in outbox.posts() {
        if rec.state == OutboxState::Published {
            to_sync.push((
                id.clone(),
                rec.slug.clone(),
                rec.content_sha256.clone(),
                rec.target_channels
                    .iter()
                    .map(|c| c.as_str())
                    .collect::<Vec<_>>()
                    .join(","),
            ));
        }
    }

    if let Some(ledger) = cbms_ledger_path {
        if let Some(parent) = ledger.parent() {
            ensure_private_dir(parent)?;
        }
        if let Ok(meta) = fs::symlink_metadata(ledger) {
            if meta.file_type().is_symlink() {
                return Err(format!("ERR_SMACK_LEDGER_SYMLINK: {}", ledger.display()));
            }
        }
        let existing = fs::read_to_string(ledger).unwrap_or_default();
        let mut seen_in_ledger: HashSet<String> = HashSet::new();
        for (_id, slug, hash, channels) in &to_sync {
            if existing.contains(hash) || !seen_in_ledger.insert(hash.clone()) {
                continue;
            }
            let line = format!(
                "[SMACK | {slug} | {} | {channels} | {hash}]\n",
                now_unix_ms()
            );
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(ledger)
                .map_err(|e| format!("ERR_SMACK_LEDGER_OPEN: {}: {e}", ledger.display()))?;
            f.write_all(line.as_bytes())
                .and_then(|_| f.sync_all())
                .map_err(|e| format!("ERR_SMACK_LEDGER_WRITE: {e}"))?;
        }
    }

    for (id, _, _, _) in to_sync {
        outbox.mark_cbms_synced(&id)?;
    }

    let mut counts = BTreeMap::new();
    let mut published_slugs = Vec::new();
    let mut awaiting_owner = Vec::new();
    let mut dlq_alerts = Vec::new();

    for rec in outbox.posts().values() {
        let key = format!("{:?}", rec.state);
        *counts.entry(key).or_insert(0) += 1;
        match rec.state {
            OutboxState::Published | OutboxState::CbmsSynced => {
                published_slugs.push(rec.slug.clone());
            }
            OutboxState::AwaitingOwner => awaiting_owner.push(rec.post_id.clone()),
            OutboxState::BlockedDlq => dlq_alerts.push(format!(
                "{}: {}",
                rec.post_id,
                rec.last_error.as_deref().unwrap_or("unknown")
            )),
            _ => {}
        }
    }
    if published_slugs.len() > 5 {
        published_slugs = published_slugs.split_off(published_slugs.len() - 5);
    }

    let snap = SmackStateSnapshot {
        role: "AIONS Editorial & Media Producer".to_string(),
        updated_at_ms: now_unix_ms(),
        counts_by_state: counts,
        last_5_published_slugs: published_slugs,
        awaiting_owner,
        dlq_alerts,
    };

    if let Some(sg) = state_git_dir {
        ensure_private_dir(sg)?;
        let bytes = serde_json::to_vec_pretty(&snap).map_err(|e| e.to_string())?;
        atomic_write_private(&sg.join("smack.json"), &bytes)?;
    }

    Ok(snap)
}
