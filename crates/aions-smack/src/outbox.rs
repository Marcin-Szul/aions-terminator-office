
use crate::channels::ChannelKind;
use crate::gate::{CardAspect, MediaAsset};
use crate::io_util::{
    atomic_write_private, contained_file_no_symlink, ensure_private_dir, now_unix_ms,
    read_os_random_32, sha256_hex, DirLock,
};
use crate::media_forge::forge_typst_cards;
use crate::typestate::{
    ApprovalSecretRecord, Drafted, Formatted, Ingested, MediaReady, OutboxState, OwnerApproved,
    PostRecord, TypedPost, Verified,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const LOCK_TIMEOUT_SECS: u64 = 5;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalFrame {
    pub seq: u64,
    pub ts_ms: u64,
    pub event: String,
    pub record: PostRecord,
    pub frame_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OutboxSnapshot {
    pub last_seq: u64,
    pub posts: BTreeMap<String, PostRecord>,
}

fn default_awaiting_owner() -> OutboxState {
    OutboxState::AwaitingOwner
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalPrompt {
    pub post_id: String,
    pub slug: String,
    pub title: String,
    #[serde(default = "default_awaiting_owner")]
    pub state: OutboxState,
    #[serde(default)]
    pub media_cards_rendered: usize,
    pub content_sha256: String,
    pub target_channels: Vec<ChannelKind>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveryReceipt {
    pub idempotency_key: String,
    pub post_id: String,
    pub channel: String,
    pub content_sha256: String,
    pub artifact_rel_path: String,
    pub artifact_sha256: String,
    pub delivered_at_ms: u64,
}

fn compute_frame_hash(seq: u64, ts_ms: u64, event: &str, record: &PostRecord) -> Result<String, String> {
    let rec_json = serde_json::to_string(record).map_err(|e| e.to_string())?;
    Ok(sha256_hex(format!("{seq}:{ts_ms}:{event}:{rec_json}").as_bytes()))
}

pub struct Outbox {
    dir: PathBuf,
    snapshot: OutboxSnapshot,
    _lock: DirLock,
}

impl Outbox {
    pub fn open(dir: &Path) -> Result<Self, String> {
        let canon = ensure_private_dir(dir)?;
        let lock = DirLock::acquire(&canon, Duration::from_secs(LOCK_TIMEOUT_SECS))?;
        let snap_path = canon.join("outbox.snapshot.json");
        let mut snapshot: OutboxSnapshot = if snap_path.exists() {
            let meta = fs::symlink_metadata(&snap_path)
                .map_err(|e| format!("ERR_SMACK_SNAP_STAT: {}: {e}", snap_path.display()))?;
            if meta.file_type().is_symlink() {
                return Err(format!("ERR_SMACK_SNAP_SYMLINK: {}", snap_path.display()));
            }
            let raw = fs::read(&snap_path)
                .map_err(|e| format!("ERR_SMACK_SNAP_READ: {}: {e}", snap_path.display()))?;
            serde_json::from_slice(&raw)
                .map_err(|e| format!("ERR_SMACK_SNAP_PARSE: {}: {e}", snap_path.display()))?
        } else {
            OutboxSnapshot::default()
        };

        let wal_path = canon.join("outbox.wal.jsonl");
        if wal_path.exists() {
            let meta = fs::symlink_metadata(&wal_path)
                .map_err(|e| format!("ERR_SMACK_WAL_STAT: {}: {e}", wal_path.display()))?;
            if meta.file_type().is_symlink() {
                return Err(format!("ERR_SMACK_WAL_SYMLINK: {}", wal_path.display()));
            }
            let raw_bytes = fs::read(&wal_path)
                .map_err(|e| format!("ERR_SMACK_WAL_READ: {}: {e}", wal_path.display()))?;
            let mut cursor: usize = 0;
            while let Some(rel_nl) = raw_bytes[cursor..].iter().position(|&b| b == b'\n') {
                let line_end = cursor + rel_nl;
                let line_bytes = &raw_bytes[cursor..line_end];
                cursor = line_end + 1;
                let line_str = std::str::from_utf8(line_bytes)
                    .map_err(|e| format!("ERR_SMACK_WAL_CORRUPT_UTF8: {e}"))?;
                let trimmed = line_str.trim_end_matches('\r').trim();
                if trimmed.is_empty() {
                    continue;
                }
                let frame: WalFrame = serde_json::from_str(trimmed)
                    .map_err(|e| format!("ERR_SMACK_WAL_CORRUPT_LINE: {e}"))?;
                let expected = compute_frame_hash(
                    frame.seq,
                    frame.ts_ms,
                    &frame.event,
                    &frame.record,
                )?;
                if expected != frame.frame_sha256 {
                    return Err(format!("ERR_SMACK_WAL_CORRUPT_HASH: seq {}", frame.seq));
                }
                if frame.seq > snapshot.last_seq {
                    snapshot.last_seq = frame.seq;
                    snapshot
                        .posts
                        .insert(frame.record.post_id.clone(), frame.record);
                }
            }
            if cursor < raw_bytes.len() {
                let f = OpenOptions::new()
                    .write(true)
                    .open(&wal_path)
                    .map_err(|e| format!("ERR_SMACK_WAL_TRUNC_OPEN: {e}"))?;
                f.set_len(cursor as u64)
                    .and_then(|_| f.sync_all())
                    .map_err(|e| format!("ERR_SMACK_WAL_TRUNC: {e}"))?;
            }
        }

        Ok(Self {
            dir: canon,
            snapshot,
            _lock: lock,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn posts(&self) -> &BTreeMap<String, PostRecord> {
        &self.snapshot.posts
    }

    pub fn get(&self, post_id: &str) -> Option<&PostRecord> {
        let norm = post_id.trim().to_ascii_lowercase().replace(' ', "_");
        self.snapshot.posts.get(&norm)
    }

    fn append_and_commit(&mut self, event: &str, record: PostRecord) -> Result<(), String> {
        let seq = self.snapshot.last_seq + 1;
        let ts_ms = now_unix_ms();
        let frame_sha256 = compute_frame_hash(seq, ts_ms, event, &record)?;
        let frame = WalFrame {
            seq,
            ts_ms,
            event: event.to_string(),
            record: record.clone(),
            frame_sha256,
        };
        let mut line = serde_json::to_string(&frame).map_err(|e| e.to_string())?;
        line.push('\n');

        let wal_path = self.dir.join("outbox.wal.jsonl");
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&wal_path)
            .map_err(|e| format!("ERR_SMACK_WAL_APPEND: {}: {e}", wal_path.display()))?;
        f.write_all(line.as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("ERR_SMACK_WAL_SYNC: {e}"))?;

        self.snapshot.last_seq = seq;
        self.snapshot.posts.insert(record.post_id.clone(), record);
        let snap_bytes =
            serde_json::to_vec_pretty(&self.snapshot).map_err(|e| e.to_string())?;
        atomic_write_private(&self.dir.join("outbox.snapshot.json"), &snap_bytes)?;
        Ok(())
    }

    pub fn ingest(
        &mut self,
        post_id: &str,
        slug: &str,
        title: &str,
        source_summary: &str,
        target_channels: Vec<ChannelKind>,
    ) -> Result<PostRecord, String> {
        let norm_id = crate::io_util::normalize_id(post_id)?;
        let post_id = norm_id.as_str();
        if self.snapshot.posts.contains_key(post_id) {
            return Err(format!("ERR_SMACK_DUPLICATE_POST_ID: {post_id}"));
        }
        let post = TypedPost::<Ingested>::ingest(
            post_id,
            slug,
            title,
            source_summary,
            target_channels,
            now_unix_ms(),
        )?;
        let rec = post.into_record();
        self.append_and_commit("INGESTED", rec.clone())?;
        Ok(rec)
    }

    pub fn attach_draft(
        &mut self,
        post_id: &str,
        core_markdown: &str,
        tags: Vec<String>,
        evidence_links: Vec<String>,
    ) -> Result<PostRecord, String> {
        let norm_id = crate::io_util::normalize_id(post_id)?;
        let post_id = norm_id.as_str();
        let cur = self
            .snapshot
            .posts
            .get(post_id)
            .cloned()
            .ok_or_else(|| format!("ERR_SMACK_NOT_FOUND: {post_id}"))?;
        let typed = TypedPost::<Ingested>::from_existing_ingested(cur)?;
        let drafted: TypedPost<Drafted> =
            typed.attach_draft(core_markdown, tags, evidence_links, now_unix_ms())?;
        let rec = drafted.into_record();
        self.append_and_commit("DRAFTED", rec.clone())?;
        Ok(rec)
    }

    pub fn forge_media(
        &mut self,
        post_id: &str,
        subtitle: &str,
        badge: &str,
        aspects: &[CardAspect],
    ) -> Result<PostRecord, String> {
        let norm_id = crate::io_util::normalize_id(post_id)?;
        let post_id = norm_id.as_str();
        let cur = self
            .snapshot
            .posts
            .get(post_id)
            .cloned()
            .ok_or_else(|| format!("ERR_SMACK_NOT_FOUND: {post_id}"))?;
        let typed = TypedPost::<Drafted>::from_existing_drafted(cur)?;
        let media_root = ensure_private_dir(&self.dir.join("media"))?;
        let assets: Vec<MediaAsset> =
            forge_typst_cards(&media_root, post_id, &typed.record().title, subtitle, badge, aspects)?;
        let ready: TypedPost<MediaReady> = typed.attach_media(assets, now_unix_ms())?;
        let rec = ready.into_record();
        self.append_and_commit("MEDIA_READY", rec.clone())?;
        Ok(rec)
    }

    pub fn compile_channels(&mut self, post_id: &str) -> Result<PostRecord, String> {
        let norm_id = crate::io_util::normalize_id(post_id)?;
        let post_id = norm_id.as_str();
        let cur = self
            .snapshot
            .posts
            .get(post_id)
            .cloned()
            .ok_or_else(|| format!("ERR_SMACK_NOT_FOUND: {post_id}"))?;
        let typed = TypedPost::<MediaReady>::from_existing_media_ready(cur)?;
        let formatted: TypedPost<Formatted> = typed.compile_channels(now_unix_ms())?;
        let rec = formatted.into_record();
        self.append_and_commit("FORMATTED", rec.clone())?;
        Ok(rec)
    }

    pub fn verify(&mut self, post_id: &str) -> Result<PostRecord, String> {
        let norm_id = crate::io_util::normalize_id(post_id)?;
        let post_id = norm_id.as_str();
        let cur = self
            .snapshot
            .posts
            .get(post_id)
            .cloned()
            .ok_or_else(|| format!("ERR_SMACK_NOT_FOUND: {post_id}"))?;
        let typed = TypedPost::<Formatted>::from_existing_formatted(cur)?;
        let media_root = ensure_private_dir(&self.dir.join("media"))?;
        let verified: TypedPost<Verified> = typed.verify_invariants(&media_root, now_unix_ms())?;
        let rec = verified.into_record();
        self.append_and_commit("VERIFIED", rec.clone())?;
        Ok(rec)
    }

    fn existing_approval_prompt(&self, post_id: &str, cur: &PostRecord) -> Result<ApprovalPrompt, String> {
        let approvals_dir = ensure_private_dir(&self.dir.join("approvals"))?;
        let app_path = approvals_dir.join(format!("{post_id}.json"));
        let safe_file = contained_file_no_symlink(&approvals_dir, &app_path)
            .map_err(|e| format!("ERR_SMACK_MISSING_APPROVAL_RECORD: {e}"))?;
        let raw = fs::read(&safe_file)
            .map_err(|e| format!("ERR_SMACK_MISSING_APPROVAL_RECORD: {}: {e}", safe_file.display()))?;
        let secret_rec: ApprovalSecretRecord = serde_json::from_slice(&raw)
            .map_err(|e| format!("ERR_SMACK_CORRUPT_APPROVAL_RECORD: {e}"))?;
        if secret_rec.post_id != post_id
            || secret_rec.content_sha256 != cur.content_sha256
            || secret_rec.approval_token.len() != 64
        {
            return Err("ERR_SMACK_CORRUPT_APPROVAL_RECORD".to_string());
        }
        let compiled = cur
            .compiled
            .as_ref()
            .ok_or_else(|| "ERR_SMACK_GATE_NOT_COMPILED".to_string())?;
        let media_root = ensure_private_dir(&self.dir.join("media"))?;
        crate::gate::verify_post_invariants(
            &cur.title,
            &cur.slug,
            &cur.source_summary,
            &cur.core_markdown,
            &cur.tags,
            &cur.evidence_links,
            &cur.target_channels,
            &cur.media_assets,
            compiled,
            &media_root,
            &cur.channel_status,
        )?;
        Ok(ApprovalPrompt {
            post_id: post_id.to_string(),
            slug: cur.slug.clone(),
            title: cur.title.clone(),
            state: OutboxState::AwaitingOwner,
            media_cards_rendered: cur.media_assets.len(),
            content_sha256: cur.content_sha256.clone(),
            target_channels: cur.target_channels.clone(),
            message: format!(
                "ALREADY AWAITING_OWNER: campaign '{}' is verified and waiting for owner approval (no further smackmy_bith_up calls needed).",
                cur.title
            ),
        })
    }

    pub fn request_approval(&mut self, post_id: &str) -> Result<ApprovalPrompt, String> {
        let norm_id = crate::io_util::normalize_id(post_id)?;
        let post_id = norm_id.as_str();
        let cur = self
            .snapshot
            .posts
            .get(post_id)
            .cloned()
            .ok_or_else(|| format!("ERR_SMACK_NOT_FOUND: {post_id}"))?;
        if cur.state == OutboxState::AwaitingOwner {
            return self.existing_approval_prompt(post_id, &cur);
        }
        if cur.state != OutboxState::Verified {
            return Err(format!(
                "ERR_SMACK_APPROVAL_REQUIRES_VERIFIED: post '{post_id}' is in state {:?}; {}",
                cur.state,
                crate::typestate::state_guidance(cur.state)
            ));
        }
        let rand = read_os_random_32()?;
        let mut material = Vec::with_capacity(32 + post_id.len() + cur.content_sha256.len());
        material.extend_from_slice(&rand);
        material.extend_from_slice(post_id.as_bytes());
        material.extend_from_slice(cur.content_sha256.as_bytes());
        let token = sha256_hex(&material);

        let now = now_unix_ms();
        let secret_rec = ApprovalSecretRecord {
            post_id: post_id.to_string(),
            content_sha256: cur.content_sha256.clone(),
            approval_token: token,
            created_at_ms: now,
        };
        let approvals_dir = ensure_private_dir(&self.dir.join("approvals"))?;
        let secret_bytes = serde_json::to_vec_pretty(&secret_rec).map_err(|e| e.to_string())?;
        atomic_write_private(&approvals_dir.join(format!("{post_id}.json")), &secret_bytes)?;

        let mut next = cur.clone();
        next.state = OutboxState::AwaitingOwner;
        next.updated_at_ms = now;
        self.append_and_commit("AWAITING_OWNER", next)?;

        Ok(ApprovalPrompt {
            post_id: post_id.to_string(),
            slug: cur.slug,
            title: cur.title.clone(),
            state: OutboxState::AwaitingOwner,
            media_cards_rendered: cur.media_assets.len(),
            content_sha256: cur.content_sha256,
            target_channels: cur.target_channels,
            message: format!(
                "OK — state=AWAITING_OWNER ({} PNG cards rendered, all channels compiled & verified). Campaign '{}' is complete and waiting for owner approval; do NOT call verify or request_approval again.",
                cur.media_assets.len(),
                cur.title
            ),
        })
    }

    pub fn approve_and_publish(
        &mut self,
        post_id: &str,
        provided_token: &str,
    ) -> Result<PostRecord, String> {
        let norm_id = crate::io_util::normalize_id(post_id)?;
        let post_id = norm_id.as_str();
        let cur = self
            .snapshot
            .posts
            .get(post_id)
            .cloned()
            .ok_or_else(|| format!("ERR_SMACK_NOT_FOUND: {post_id}"))?;
        if cur.state != OutboxState::AwaitingOwner {
            return Err(format!("ERR_SMACK_NOT_AWAITING_OWNER: {:?}", cur.state));
        }
        let approval_path = self.dir.join("approvals").join(format!("{post_id}.json"));
        let ameta = fs::symlink_metadata(&approval_path)
            .map_err(|e| format!("ERR_SMACK_APPROVAL_STAT: {}: {e}", approval_path.display()))?;
        if ameta.file_type().is_symlink() {
            return Err(format!("ERR_SMACK_APPROVAL_SYMLINK: {}", approval_path.display()));
        }
        let raw = fs::read(&approval_path)
            .map_err(|e| format!("ERR_SMACK_APPROVAL_READ: {}: {e}", approval_path.display()))?;
        let stored: ApprovalSecretRecord = serde_json::from_slice(&raw)
            .map_err(|e| format!("ERR_SMACK_APPROVAL_PARSE: {e}"))?;

        let verified = TypedPost::<Verified>::from_existing_awaiting(cur)?;
        let approved: TypedPost<OwnerApproved> =
            verified.authorize_owner(provided_token, &stored, now_unix_ms())?;

        self.deliver_approved_post(approved)
    }

    fn deliver_approved_post(
        &mut self,
        approved: TypedPost<OwnerApproved>,
    ) -> Result<PostRecord, String> {
        let mut rec = approved.into_record();
        let receipts_dir = ensure_private_dir(&self.dir.join("receipts"))?;
        let pub_dir = ensure_private_dir(&self.dir.join("published").join(&rec.post_id))?;
        let ready_dir = ensure_private_dir(&self.dir.join("ready_packs").join(&rec.post_id))?;
        let compiled = rec
            .compiled
            .as_ref()
            .ok_or_else(|| "ERR_SMACK_NO_COMPILED".to_string())?
            .clone();

        for ch in &rec.target_channels {
            let ch_name = ch.as_str();
            let idem_key = sha256_hex(
                format!("{}:{ch_name}:{}", rec.post_id, rec.content_sha256).as_bytes(),
            );
            let (rel_path, payload): (String, Vec<u8>) = match ch {
                ChannelKind::Blog => (
                    format!("published/{}/blog.md", rec.post_id),
                    compiled.blog_md.clone().unwrap_or_default().into_bytes(),
                ),
                ChannelKind::Telegram => (
                    format!("published/{}/telegram.txt", rec.post_id),
                    compiled.telegram_post.clone().unwrap_or_default().into_bytes(),
                ),
                ChannelKind::Discord => (
                    format!("published/{}/discord_webhook.json", rec.post_id),
                    compiled
                        .discord_webhook_json
                        .clone()
                        .unwrap_or_default()
                        .into_bytes(),
                ),
                ChannelKind::X => {
                    let pack = serde_json::to_vec_pretty(&compiled.x_thread)
                        .map_err(|e| e.to_string())?;
                    (format!("ready_packs/{}/x_thread.json", rec.post_id), pack)
                }
                ChannelKind::LinkedIn => {
                    let pack = serde_json::to_vec_pretty(&serde_json::json!({
                        "channel": "linkedin",
                        "text": compiled.linkedin_post
                    }))
                    .map_err(|e| e.to_string())?;
                    (format!("ready_packs/{}/linkedin.json", rec.post_id), pack)
                }
                ChannelKind::AiLounge => {
                    let pack = serde_json::to_vec_pretty(&serde_json::json!({
                        "channel": "ai_lounge",
                        "text": compiled.ai_lounge_post
                    }))
                    .map_err(|e| e.to_string())?;
                    (format!("ready_packs/{}/ai_lounge.json", rec.post_id), pack)
                }
            };
            let expected_artifact_sha256 = sha256_hex(&payload);

            let receipt_path = receipts_dir.join(format!("{idem_key}.json"));
            let mut reused = false;
            if let Ok(safe_receipt) = contained_file_no_symlink(&receipts_dir, &receipt_path) {
                if let Ok(raw) = fs::read(&safe_receipt) {
                    if let Ok(existing) = serde_json::from_slice::<DeliveryReceipt>(&raw) {
                        if existing.idempotency_key == idem_key
                            && existing.post_id == rec.post_id
                            && existing.channel == ch_name
                            && existing.content_sha256 == rec.content_sha256
                            && existing.artifact_rel_path == rel_path
                            && existing.artifact_sha256 == expected_artifact_sha256
                        {
                            let artifact_path = self.dir.join(&rel_path);
                            if let Ok(safe_artifact) = contained_file_no_symlink(&self.dir, &artifact_path) {
                                if let Ok(disk_bytes) = fs::read(&safe_artifact) {
                                    if sha256_hex(&disk_bytes) == expected_artifact_sha256 {
                                        reused = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if reused {
                rec.channel_status
                    .insert(ch_name.to_string(), "DELIVERED".to_string());
                continue;
            }

            let _ = (&pub_dir, &ready_dir);
            atomic_write_private(&self.dir.join(&rel_path), &payload)?;
            let receipt = DeliveryReceipt {
                idempotency_key: idem_key,
                post_id: rec.post_id.clone(),
                channel: ch_name.to_string(),
                content_sha256: rec.content_sha256.clone(),
                artifact_rel_path: rel_path,
                artifact_sha256: expected_artifact_sha256,
                delivered_at_ms: now_unix_ms(),
            };
            let r_bytes = serde_json::to_vec_pretty(&receipt).map_err(|e| e.to_string())?;
            atomic_write_private(&receipt_path, &r_bytes)?;
            rec.channel_status
                .insert(ch_name.to_string(), "DELIVERED".to_string());
        }

        let all_delivered = rec
            .target_channels
            .iter()
            .all(|ch| rec.channel_status.get(ch.as_str()).map(|s| s.as_str()) == Some("DELIVERED"));
        if !all_delivered {
            return Err("ERR_SMACK_INCOMPLETE_DELIVERY".to_string());
        }
        rec.state = OutboxState::Published;
        rec.updated_at_ms = now_unix_ms();
        self.append_and_commit("PUBLISHED", rec.clone())?;
        Ok(rec)
    }

    pub fn record_step_failure(&mut self, post_id: &str, reason: &str) -> Result<PostRecord, String> {
        let norm_id = crate::io_util::normalize_id(post_id)?;
        let post_id = norm_id.as_str();
        let mut cur = self
            .snapshot
            .posts
            .get(post_id)
            .cloned()
            .ok_or_else(|| format!("ERR_SMACK_NOT_FOUND: {post_id}"))?;
        cur.consecutive_failures = cur.consecutive_failures.saturating_add(1);
        cur.last_error = Some(reason.to_string());
        cur.updated_at_ms = now_unix_ms();
        if cur.consecutive_failures >= 3 {
            cur.state = OutboxState::BlockedDlq;
            self.append_and_commit("BLOCKED_DLQ", cur.clone())?;
        } else {
            self.append_and_commit("STEP_FAILURE", cur.clone())?;
        }
        Ok(cur)
    }

    pub fn mark_cbms_synced(&mut self, post_id: &str) -> Result<PostRecord, String> {
        let norm_id = crate::io_util::normalize_id(post_id)?;
        let post_id = norm_id.as_str();
        let mut cur = self
            .snapshot
            .posts
            .get(post_id)
            .cloned()
            .ok_or_else(|| format!("ERR_SMACK_NOT_FOUND: {post_id}"))?;
        if cur.state != OutboxState::Published {
            return Err(format!("ERR_SMACK_SYNC_REQUIRES_PUBLISHED: {:?}", cur.state));
        }
        cur.state = OutboxState::CbmsSynced;
        cur.updated_at_ms = now_unix_ms();
        self.append_and_commit("CBMS_SYNCED", cur.clone())?;
        Ok(cur)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_campaign_pipeline(
        &mut self,
        post_id: &str,
        slug: &str,
        title: &str,
        source_summary: &str,
        target_channels: Vec<ChannelKind>,
        core_markdown: &str,
        tags: Vec<String>,
        evidence_links: Vec<String>,
        subtitle: &str,
        badge: &str,
    ) -> Result<ApprovalPrompt, String> {
        let norm_id = crate::io_util::normalize_id(post_id)?;
        let norm_slug = crate::io_util::normalize_id(slug)?;
        if let Some(existing) = self.snapshot.posts.get(&norm_id) {
            if existing.slug != norm_slug
                || existing.title != title.trim()
                || existing.source_summary != source_summary.trim()
                || existing.target_channels != target_channels
            {
                return Err(format!(
                    "ERR_SMACK_PIPELINE_INPUT_MISMATCH: post '{norm_id}' already exists with different metadata; use a fresh post_id"
                ));
            }
            if existing.state != OutboxState::Ingested
                && (existing.core_markdown != core_markdown.trim()
                    || existing.tags != tags
                    || existing.evidence_links != evidence_links)
            {
                return Err(format!(
                    "ERR_SMACK_PIPELINE_INPUT_MISMATCH: post '{norm_id}' already exists in state {:?} with different draft content; use a fresh post_id",
                    existing.state
                ));
            }
            if !matches!(existing.state, OutboxState::Ingested | OutboxState::Drafted) {
                let expected_aspects = [
                    CardAspect::Wide16x9,
                    CardAspect::Square1x1,
                    CardAspect::Vertical9x16,
                ];
                let actual_aspects: Vec<CardAspect> =
                    existing.media_assets.iter().map(|a| a.aspect).collect();
                let expected_card_texts =
                    vec![title.trim().to_string(), subtitle.to_string(), badge.to_string()];
                if actual_aspects != expected_aspects
                    || existing
                        .media_assets
                        .iter()
                        .any(|a| a.rendered_texts != expected_card_texts)
                {
                    return Err(format!(
                        "ERR_SMACK_PIPELINE_INPUT_MISMATCH: post '{norm_id}' already exists in state {:?} with different card aspects/subtitle/badge; use a fresh post_id",
                        existing.state
                    ));
                }
            }
        } else {
            self.ingest(&norm_id, &norm_slug, title, source_summary, target_channels)?;
        }
        let state = self
            .snapshot
            .posts
            .get(&norm_id)
            .map(|r| r.state)
            .ok_or_else(|| format!("ERR_SMACK_NOT_FOUND: {norm_id}"))?;
        if state == OutboxState::AwaitingOwner {
            let cur = self
                .snapshot
                .posts
                .get(&norm_id)
                .ok_or_else(|| format!("ERR_SMACK_NOT_FOUND: {norm_id}"))?;
            return self.existing_approval_prompt(&norm_id, cur);
        }
        if matches!(
            state,
            OutboxState::Published
                | OutboxState::CbmsSynced
                | OutboxState::BlockedDlq
        ) {
            return Err(format!(
                "ERR_SMACK_PIPELINE_ALREADY_FINALIZED: post '{norm_id}' is already in state {state:?}; use a fresh post_id"
            ));
        }
        if state == OutboxState::Ingested {
            self.attach_draft(&norm_id, core_markdown, tags, evidence_links)?;
        }
        let state = self.snapshot.posts.get(&norm_id).map(|r| r.state);
        if state == Some(OutboxState::Drafted) {
            self.forge_media(
                &norm_id,
                subtitle,
                badge,
                &[
                    CardAspect::Wide16x9,
                    CardAspect::Square1x1,
                    CardAspect::Vertical9x16,
                ],
            )?;
        }
        let state = self.snapshot.posts.get(&norm_id).map(|r| r.state);
        if state == Some(OutboxState::MediaReady) {
            self.compile_channels(&norm_id)?;
        }
        let state = self.snapshot.posts.get(&norm_id).map(|r| r.state);
        if state == Some(OutboxState::Formatted) {
            self.verify(&norm_id)?;
        }
        self.request_approval(&norm_id)
    }
}
