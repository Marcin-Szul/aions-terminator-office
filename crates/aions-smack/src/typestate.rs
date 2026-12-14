
use crate::channels::{compile_all_channels, ChannelKind, CompiledChannels};
use crate::gate::{verify_post_invariants, MediaAsset};
use crate::io_util::{constant_time_eq, normalize_id, sha256_hex};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::path::Path;

pub struct Ingested;
pub struct Drafted;
pub struct MediaReady;
pub struct Formatted;
pub struct Verified;
pub struct OwnerApproved;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OutboxState {
    Ingested,
    Drafted,
    MediaReady,
    Formatted,
    Verified,
    AwaitingOwner,
    Published,
    CbmsSynced,
    BlockedDlq,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalSecretRecord {
    pub post_id: String,
    pub content_sha256: String,
    pub approval_token: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PostRecord {
    pub post_id: String,
    pub slug: String,
    pub title: String,
    pub source_summary: String,
    pub core_markdown: String,
    pub tags: Vec<String>,
    pub evidence_links: Vec<String>,
    pub target_channels: Vec<ChannelKind>,
    pub media_assets: Vec<MediaAsset>,
    pub compiled: Option<CompiledChannels>,
    pub channel_status: BTreeMap<String, String>,
    pub content_sha256: String,
    pub state: OutboxState,
    pub consecutive_failures: u32,
    pub last_error: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

pub(crate) fn state_guidance(state: OutboxState) -> &'static str {
    match state {
        OutboxState::Ingested => "call action='draft' with core_markdown next",
        OutboxState::Drafted => "call action='forge_media' next",
        OutboxState::MediaReady => "call action='compile_channels' next",
        OutboxState::Formatted => "call action='verify' next",
        OutboxState::Verified => "call action='request_approval' next",
        OutboxState::AwaitingOwner => "campaign is ALREADY COMPLETE in AWAITING_OWNER — do NOT call draft, forge_media, compile_channels, verify, or request_approval again",
        OutboxState::Published | OutboxState::CbmsSynced => "campaign is ALREADY PUBLISHED — no further edits allowed; use a fresh post_id",
        OutboxState::BlockedDlq => "campaign is BLOCKED_DLQ after 3 consecutive failures; use a fresh post_id",
    }
}

pub struct TypedPost<S> {
    pub(crate) record: PostRecord,
    _state: PhantomData<S>,
}

impl<S> TypedPost<S> {
    pub fn post_id(&self) -> &str {
        &self.record.post_id
    }

    pub fn slug(&self) -> &str {
        &self.record.slug
    }

    pub fn content_sha256(&self) -> &str {
        &self.record.content_sha256
    }

    pub fn into_record(self) -> PostRecord {
        self.record
    }

    pub fn record(&self) -> &PostRecord {
        &self.record
    }
}

impl TypedPost<Ingested> {
    pub fn ingest(
        post_id: &str,
        slug: &str,
        title: &str,
        source_summary: &str,
        target_channels: Vec<ChannelKind>,
        now_ms: u64,
    ) -> Result<Self, String> {
        let post_id = normalize_id(post_id)?;
        let slug = normalize_id(slug)?;
        if title.trim().is_empty() {
            return Err("ERR_SMACK_EMPTY_TITLE".to_string());
        }
        if target_channels.is_empty() {
            return Err("ERR_SMACK_NO_TARGET_CHANNELS".to_string());
        }
        let mut channel_status = BTreeMap::new();
        for ch in &target_channels {
            channel_status.insert(ch.as_str().to_string(), "PENDING".to_string());
        }
        let content_sha256 = sha256_hex(format!("{post_id}:{slug}:{title}:{source_summary}").as_bytes());
        Ok(Self {
            record: PostRecord {
                post_id,
                slug,
                title: title.trim().to_string(),
                source_summary: source_summary.trim().to_string(),
                core_markdown: String::new(),
                tags: Vec::new(),
                evidence_links: Vec::new(),
                target_channels,
                media_assets: Vec::new(),
                compiled: None,
                channel_status,
                content_sha256,
                state: OutboxState::Ingested,
                consecutive_failures: 0,
                last_error: None,
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
            },
            _state: PhantomData,
        })
    }

    pub(crate) fn from_existing_ingested(record: PostRecord) -> Result<Self, String> {
        if record.state != OutboxState::Ingested {
            return Err(format!(
                "ERR_SMACK_BAD_TYPESTATE_INGESTED: post '{}' is in state {:?}; {}",
                record.post_id,
                record.state,
                state_guidance(record.state)
            ));
        }
        Ok(Self {
            record,
            _state: PhantomData,
        })
    }

    pub fn attach_draft(
        mut self,
        core_markdown: &str,
        tags: Vec<String>,
        evidence_links: Vec<String>,
        now_ms: u64,
    ) -> Result<TypedPost<Drafted>, String> {
        if core_markdown.trim().is_empty() {
            return Err("ERR_SMACK_EMPTY_DRAFT".to_string());
        }
        if tags.is_empty() {
            return Err("ERR_SMACK_EMPTY_TAGS".to_string());
        }
        self.record.core_markdown = core_markdown.trim().to_string();
        self.record.tags = tags;
        self.record.evidence_links = evidence_links;
        self.record.content_sha256 = sha256_hex(
            format!(
                "{}:{}:{}:{}",
                self.record.post_id,
                self.record.slug,
                self.record.title,
                self.record.core_markdown
            )
            .as_bytes(),
        );
        self.record.state = OutboxState::Drafted;
        self.record.updated_at_ms = now_ms;
        Ok(TypedPost {
            record: self.record,
            _state: PhantomData,
        })
    }
}

impl TypedPost<Drafted> {
    pub(crate) fn from_existing_drafted(record: PostRecord) -> Result<Self, String> {
        if record.state != OutboxState::Drafted {
            return Err(format!(
                "ERR_SMACK_BAD_TYPESTATE_DRAFTED: post '{}' is in state {:?}; {}",
                record.post_id,
                record.state,
                state_guidance(record.state)
            ));
        }
        Ok(Self {
            record,
            _state: PhantomData,
        })
    }

    pub fn attach_media(
        mut self,
        assets: Vec<MediaAsset>,
        now_ms: u64,
    ) -> Result<TypedPost<MediaReady>, String> {
        if assets.is_empty() {
            return Err("ERR_SMACK_NO_MEDIA_ASSETS".to_string());
        }
        self.record.media_assets = assets;
        self.record.state = OutboxState::MediaReady;
        self.record.updated_at_ms = now_ms;
        Ok(TypedPost {
            record: self.record,
            _state: PhantomData,
        })
    }
}

impl TypedPost<MediaReady> {
    pub(crate) fn from_existing_media_ready(record: PostRecord) -> Result<Self, String> {
        if record.state != OutboxState::MediaReady {
            return Err(format!(
                "ERR_SMACK_BAD_TYPESTATE_MEDIA_READY: post '{}' is in state {:?}; {}",
                record.post_id,
                record.state,
                state_guidance(record.state)
            ));
        }
        Ok(Self {
            record,
            _state: PhantomData,
        })
    }

    pub fn compile_channels(mut self, now_ms: u64) -> Result<TypedPost<Formatted>, String> {
        let compiled = compile_all_channels(
            &self.record.slug,
            &self.record.title,
            &self.record.core_markdown,
            &self.record.tags,
            &self.record.evidence_links,
            &self.record.content_sha256,
            &self.record.target_channels,
        );
        self.record.compiled = Some(compiled);
        self.record.state = OutboxState::Formatted;
        self.record.updated_at_ms = now_ms;
        Ok(TypedPost {
            record: self.record,
            _state: PhantomData,
        })
    }
}

impl TypedPost<Formatted> {
    pub(crate) fn from_existing_formatted(record: PostRecord) -> Result<Self, String> {
        if record.state != OutboxState::Formatted {
            return Err(format!(
                "ERR_SMACK_BAD_TYPESTATE_FORMATTED: post '{}' is in state {:?}; {}",
                record.post_id,
                record.state,
                state_guidance(record.state)
            ));
        }
        Ok(Self {
            record,
            _state: PhantomData,
        })
    }

    pub fn verify_invariants(
        mut self,
        media_root: &Path,
        now_ms: u64,
    ) -> Result<TypedPost<Verified>, String> {
        let compiled = self
            .record
            .compiled
            .as_ref()
            .ok_or_else(|| "ERR_SMACK_NOT_COMPILED".to_string())?;
        verify_post_invariants(
            &self.record.title,
            &self.record.slug,
            &self.record.source_summary,
            &self.record.core_markdown,
            &self.record.tags,
            &self.record.evidence_links,
            &self.record.target_channels,
            &self.record.media_assets,
            compiled,
            media_root,
            &self.record.channel_status,
        )?;
        self.record.state = OutboxState::Verified;
        self.record.updated_at_ms = now_ms;
        Ok(TypedPost {
            record: self.record,
            _state: PhantomData,
        })
    }
}

impl TypedPost<Verified> {
    pub(crate) fn from_existing_awaiting(record: PostRecord) -> Result<Self, String> {
        if record.state != OutboxState::AwaitingOwner && record.state != OutboxState::Verified {
            return Err(format!(
                "ERR_SMACK_BAD_TYPESTATE_VERIFIED: post '{}' is in state {:?}; {}",
                record.post_id,
                record.state,
                state_guidance(record.state)
            ));
        }
        Ok(Self {
            record,
            _state: PhantomData,
        })
    }

    pub fn authorize_owner(
        mut self,
        provided_token: &str,
        stored: &ApprovalSecretRecord,
        now_ms: u64,
    ) -> Result<TypedPost<OwnerApproved>, String> {
        if stored.post_id != self.record.post_id {
            return Err("ERR_SMACK_APPROVAL_POST_MISMATCH".to_string());
        }
        if stored.content_sha256 != self.record.content_sha256 {
            return Err("ERR_SMACK_APPROVAL_HASH_MISMATCH".to_string());
        }
        if provided_token.trim().is_empty()
            || !constant_time_eq(
                provided_token.trim().as_bytes(),
                stored.approval_token.as_bytes(),
            )
        {
            return Err("ERR_SMACK_APPROVAL_INVALID_TOKEN".to_string());
        }
        self.record.updated_at_ms = now_ms;
        Ok(TypedPost {
            record: self.record,
            _state: PhantomData,
        })
    }
}
