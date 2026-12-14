
use crate::channels::{ChannelKind, CompiledChannels};
use crate::io_util::{contained_file_no_symlink, sha256_hex};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardAspect {
    Wide16x9,
    Square1x1,
    Vertical9x16,
    Overlay1080p,
}

impl CardAspect {
    pub fn expected_dimensions(&self) -> (u32, u32) {
        match self {
            CardAspect::Wide16x9 => (1200, 675),
            CardAspect::Square1x1 => (1080, 1080),
            CardAspect::Vertical9x16 => (1080, 1920),
            CardAspect::Overlay1080p => (1920, 1080),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaAsset {
    pub kind: String,
    pub aspect: CardAspect,
    pub rel_path: String,
    pub sha256: String,
    pub width: u32,
    pub height: u32,
    pub bytes: u64,
    #[serde(default)]
    pub rendered_texts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PngInfo {
    pub width: u32,
    pub height: u32,
    pub bit_depth: u8,
    pub color_type: u8,
    pub bytes: u64,
}

pub fn inspect_png_header(path: &Path) -> Result<PngInfo, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("ERR_SMACK_PNG_STAT: {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("ERR_SMACK_PNG_SYMLINK: {}", path.display()));
    }
    let len = meta.len();
    if len < 33 {
        return Err(format!("ERR_SMACK_PNG_TRUNCATED: {} ({len} bytes)", path.display()));
    }
    let bytes = std::fs::read(path)
        .map_err(|e| format!("ERR_SMACK_PNG_READ: {}: {e}", path.display()))?;
    const SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if &bytes[0..8] != SIG {
        return Err(format!("ERR_SMACK_PNG_BAD_SIG: {}", path.display()));
    }
    let ihdr_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if ihdr_len != 13 || &bytes[12..16] != b"IHDR" {
        return Err(format!("ERR_SMACK_PNG_BAD_IHDR: {}", path.display()));
    }
    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    let bit_depth = bytes[24];
    let color_type = bytes[25];
    if width == 0 || height == 0 {
        return Err(format!("ERR_SMACK_PNG_ZERO_DIM: {}", path.display()));
    }
    Ok(PngInfo {
        width,
        height,
        bit_depth,
        color_type,
        bytes: len,
    })
}

pub fn scan_public_hygiene(text: &str) -> Result<(), String> {
    let lower = text.to_ascii_lowercase();
    for forbidden in [
        "/srv/workspace",
        "/hdd-pool",
        "/home/marcin",
        "/home/user",
        "192.168.",
        "127.0.0.",
        "100.64.",
        "10.0.",
        "172.16.",
        "build-host",
        "gpu-host",
        "workstation",
        "szul@",
        "operator",
    ] {
        if lower.contains(forbidden) {
            return Err(format!("ERR_SMACK_LEAK_DETECTED: '{forbidden}'"));
        }
    }
    for secret_prefix in ["sk-", "ghp_", "github_pat_", "hf_", "xoxb-", "akia", "bearer "] {
        if lower.contains(secret_prefix) {
            return Err(format!("ERR_SMACK_SECRET_PREFIX_DETECTED: '{secret_prefix}'"));
        }
    }
    for placeholder in ["todo", "fixme", "tbd", "[link]", "<insert", "{{"] {
        if lower.contains(placeholder) {
            return Err(format!("ERR_SMACK_PLACEHOLDER_DETECTED: '{placeholder}'"));
        }
    }
    Ok(())
}

pub fn verify_post_invariants(
    title: &str,
    slug: &str,
    source_summary: &str,
    core_md: &str,
    tags: &[String],
    evidence_links: &[String],
    target_channels: &[ChannelKind],
    assets: &[MediaAsset],
    compiled: &CompiledChannels,
    media_root: &Path,
    channel_status: &BTreeMap<String, String>,
) -> Result<(), String> {
    if title.trim().is_empty() || slug.trim().is_empty() || core_md.trim().is_empty() {
        return Err("ERR_SMACK_GATE_EMPTY_CORE".to_string());
    }
    if tags.is_empty() {
        return Err("ERR_SMACK_GATE_NO_TAGS".to_string());
    }
    if target_channels.is_empty() {
        return Err("ERR_SMACK_GATE_NO_CHANNELS".to_string());
    }
    if assets.is_empty() {
        return Err("ERR_SMACK_GATE_NO_MEDIA".to_string());
    }

    scan_public_hygiene(slug)?;
    scan_public_hygiene(title)?;
    scan_public_hygiene(source_summary)?;
    scan_public_hygiene(core_md)?;
    for tag in tags {
        scan_public_hygiene(tag)?;
    }
    for link in evidence_links {
        scan_public_hygiene(link)?;
    }

    for asset in assets {
        if asset.kind == "typst_card" && asset.rendered_texts.is_empty() {
            return Err(format!("ERR_SMACK_GATE_MISSING_RENDERED_TEXTS: {}", asset.rel_path));
        }
        for txt in &asset.rendered_texts {
            scan_public_hygiene(txt)?;
        }
        let full = media_root.join(&asset.rel_path);
        let safe = contained_file_no_symlink(media_root, &full)?;
        let info = inspect_png_header(&safe)?;
        let (exp_w, exp_h) = asset.aspect.expected_dimensions();
        if info.width != exp_w || info.height != exp_h {
            return Err(format!(
                "ERR_SMACK_GATE_PNG_DIM: {} expected {}x{}, got {}x{}",
                asset.rel_path, exp_w, exp_h, info.width, info.height
            ));
        }
        let png_bytes = std::fs::read(&safe)
            .map_err(|e| format!("ERR_SMACK_PNG_READ: {}: {e}", safe.display()))?;
        if info.bytes != asset.bytes || sha256_hex(&png_bytes) != asset.sha256 {
            return Err(format!(
                "ERR_SMACK_GATE_PNG_HASH_MISMATCH: {}",
                asset.rel_path
            ));
        }
    }

    for ch in target_channels {
        if !channel_status.contains_key(ch.as_str()) {
            return Err(format!("ERR_SMACK_GATE_MISSING_CHANNEL_STATUS: {}", ch.as_str()));
        }
        match ch {
            ChannelKind::Blog => {
                let b = compiled
                    .blog_md
                    .as_deref()
                    .ok_or_else(|| "ERR_SMACK_GATE_MISSING_BLOG".to_string())?;
                scan_public_hygiene(b)?;
            }
            ChannelKind::X => {
                let thread = compiled
                    .x_thread
                    .as_ref()
                    .ok_or_else(|| "ERR_SMACK_GATE_MISSING_X".to_string())?;
                if thread.is_empty() {
                    return Err("ERR_SMACK_GATE_EMPTY_X".to_string());
                }
                for (i, chunk) in thread.iter().enumerate() {
                    if chunk.chars().count() > 280 {
                        return Err(format!("ERR_SMACK_GATE_X_OVER_280: chunk {i}"));
                    }
                    scan_public_hygiene(chunk)?;
                }
            }
            ChannelKind::LinkedIn => {
                let p = compiled
                    .linkedin_post
                    .as_deref()
                    .ok_or_else(|| "ERR_SMACK_GATE_MISSING_LINKEDIN".to_string())?;
                if p.chars().count() > 3000 {
                    return Err("ERR_SMACK_GATE_LINKEDIN_OVER_3000".to_string());
                }
                scan_public_hygiene(p)?;
            }
            ChannelKind::AiLounge => {
                let p = compiled
                    .ai_lounge_post
                    .as_deref()
                    .ok_or_else(|| "ERR_SMACK_GATE_MISSING_AILOUNGE".to_string())?;
                if p.chars().count() > 3000 {
                    return Err("ERR_SMACK_GATE_AILOUNGE_OVER_3000".to_string());
                }
                scan_public_hygiene(p)?;
            }
            ChannelKind::Discord => {
                let p = compiled
                    .discord_webhook_json
                    .as_deref()
                    .ok_or_else(|| "ERR_SMACK_GATE_MISSING_DISCORD".to_string())?;
                scan_public_hygiene(p)?;
                let v: serde_json::Value = serde_json::from_str(p)
                    .map_err(|e| format!("ERR_SMACK_GATE_BAD_DISCORD_JSON: {e}"))?;
                if v.get("content").and_then(|c| c.as_str()).is_some_and(|s| s.chars().count() > 2000) {
                    return Err("ERR_SMACK_GATE_DISCORD_CONTENT_OVER_2000".to_string());
                }
                if v.pointer("/embeds/0/description").and_then(|d| d.as_str()).is_some_and(|s| s.chars().count() > 4096) {
                    return Err("ERR_SMACK_GATE_DISCORD_EMBED_OVER_4096".to_string());
                }
            }
            ChannelKind::Telegram => {
                let p = compiled
                    .telegram_post
                    .as_deref()
                    .ok_or_else(|| "ERR_SMACK_GATE_MISSING_TELEGRAM".to_string())?;
                if p.chars().count() > 4096 {
                    return Err("ERR_SMACK_GATE_TELEGRAM_OVER_4096".to_string());
                }
                scan_public_hygiene(p)?;
            }
        }
    }

    Ok(())
}
