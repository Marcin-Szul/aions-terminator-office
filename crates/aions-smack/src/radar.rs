
use crate::io_util::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

const MAX_RADAR_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RadarCandidate {
    pub title: String,
    pub summary: String,
    pub link: String,
    pub score: u32,
    pub content_sha256: String,
}

fn strip_tags_and_entities(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_tag = false;
    for ch in raw.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("<![CDATA[", "")
        .replace("]]>", "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn extract_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let start = block.find(&open)?;
    let after_open = &block[start..];
    let gt = after_open.find('>')?;
    let body_start = &after_open[gt + 1..];
    let end = body_start.find(&close)?;
    Some(strip_tags_and_entities(&body_start[..end]))
}

pub fn score_cbms_relevance(text: &str) -> u32 {
    let lower = text.to_ascii_lowercase();
    let keywords = [
        ("rust", 20),
        ("spitfire", 30),
        ("firestarter", 30),
        ("revolver", 25),
        ("smack", 25),
        ("cbms", 25),
        ("deterministic", 20),
        ("codegen", 20),
        ("agent", 15),
        ("benchmark", 20),
        ("triplo", 25),
        ("local-first", 15),
    ];
    let mut score = 0u32;
    for (kw, pts) in keywords {
        if lower.contains(kw) {
            score = score.saturating_add(pts);
        }
    }
    score
}

pub fn parse_rss_or_atom(xml: &str, seen_hashes: &HashSet<String>) -> Vec<RadarCandidate> {
    let mut items = Vec::new();
    let mut pos = 0;
    while let Some(idx) = xml[pos..].find("<item").or_else(|| xml[pos..].find("<entry")) {
        let abs_start = pos + idx;
        let is_atom = xml[abs_start..].starts_with("<entry");
        let close_tag = if is_atom { "</entry>" } else { "</item>" };
        let Some(rel_end) = xml[abs_start..].find(close_tag) else {
            break;
        };
        let block = &xml[abs_start..abs_start + rel_end + close_tag.len()];
        pos = abs_start + rel_end + close_tag.len();

        let title = extract_tag(block, "title").unwrap_or_default();
        if title.is_empty() {
            continue;
        }
        let summary = extract_tag(block, "description")
            .or_else(|| extract_tag(block, "summary"))
            .or_else(|| extract_tag(block, "content"))
            .unwrap_or_default();
        let link = extract_tag(block, "link").unwrap_or_default();
        let hash = sha256_hex(format!("{title}\n{summary}").as_bytes());
        if seen_hashes.contains(&hash) {
            continue;
        }
        let score = score_cbms_relevance(&format!("{title} {summary}"));
        items.push(RadarCandidate {
            title,
            summary,
            link,
            score,
            content_sha256: hash,
        });
    }
    items.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.title.cmp(&b.title)));
    items
}

pub fn ingest_note_file(path: &Path, seen_hashes: &HashSet<String>) -> Result<Option<RadarCandidate>, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("ERR_SMACK_RADAR_STAT: {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("ERR_SMACK_RADAR_SYMLINK: {}", path.display()));
    }
    if meta.len() > MAX_RADAR_BYTES {
        return Err(format!("ERR_SMACK_RADAR_TOO_LARGE: {}", meta.len()));
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("ERR_SMACK_RADAR_READ: {}: {e}", path.display()))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let first_line = trimmed
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("Untitled")
        .trim_start_matches('#')
        .trim()
        .to_string();
    let hash = sha256_hex(trimmed.as_bytes());
    if seen_hashes.contains(&hash) {
        return Ok(None);
    }
    let score = score_cbms_relevance(trimmed);
    Ok(Some(RadarCandidate {
        title: first_line,
        summary: trimmed.chars().take(600).collect(),
        link: String::new(),
        score,
        content_sha256: hash,
    }))
}
