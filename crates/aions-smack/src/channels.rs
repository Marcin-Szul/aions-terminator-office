
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Blog,
    X,
    LinkedIn,
    AiLounge,
    Discord,
    Telegram,
}

impl ChannelKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ChannelKind::Blog => "blog",
            ChannelKind::X => "x",
            ChannelKind::LinkedIn => "linkedin",
            ChannelKind::AiLounge => "ai_lounge",
            ChannelKind::Discord => "discord",
            ChannelKind::Telegram => "telegram",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "blog" => Ok(ChannelKind::Blog),
            "x" | "twitter" => Ok(ChannelKind::X),
            "linkedin" => Ok(ChannelKind::LinkedIn),
            "ai_lounge" | "ailounge" | "lounge" => Ok(ChannelKind::AiLounge),
            "discord" => Ok(ChannelKind::Discord),
            "telegram" | "tg" => Ok(ChannelKind::Telegram),
            other => Err(format!("ERR_SMACK_UNKNOWN_CHANNEL: {other}")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompiledChannels {
    pub blog_md: Option<String>,
    pub x_thread: Option<Vec<String>>,
    pub linkedin_post: Option<String>,
    pub ai_lounge_post: Option<String>,
    pub discord_webhook_json: Option<String>,
    pub telegram_post: Option<String>,
}

fn split_blocks(md: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut cur = Vec::new();
    let mut in_fence = false;

    for line in md.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            cur.push(line);
            if !in_fence {
                blocks.push(cur.join("\n"));
                cur.clear();
            }
            continue;
        }
        if !in_fence && trimmed.is_empty() {
            if !cur.is_empty() {
                blocks.push(cur.join("\n"));
                cur.clear();
            }
        } else {
            cur.push(line);
        }
    }
    if !cur.is_empty() {
        blocks.push(cur.join("\n"));
    }
    blocks
        .into_iter()
        .map(|b| b.trim().to_string())
        .filter(|b| !b.is_empty())
        .collect()
}

fn split_block_preserving_tokens(block: &str, max_chars: usize) -> Vec<String> {
    if block.chars().count() <= max_chars {
        return vec![block.to_string()];
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    for token in block.split_whitespace() {
        let token_len = token.chars().count();
        if token_len > max_chars {
            if !cur.is_empty() {
                out.push(cur.clone());
                cur.clear();
            }
            // Never split URLs mid-token; emit intact so gate can flag if truly oversized.
            out.push(token.to_string());
            continue;
        }
        let needed = if cur.is_empty() {
            token_len
        } else {
            cur.chars().count() + 1 + token_len
        };
        if needed > max_chars {
            if !cur.is_empty() {
                out.push(cur.clone());
                cur.clear();
            }
            cur.push_str(token);
        } else {
            if !cur.is_empty() {
                cur.push(' ');
            }
            cur.push_str(token);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub fn build_x_thread(
    title: &str,
    core_md: &str,
    evidence_links: &[String],
    tags: &[String],
) -> Vec<String> {
    let mut raw_pieces = Vec::new();
    raw_pieces.push(title.trim().to_string());
    for block in split_blocks(core_md) {
        if block.starts_with("```") {
            raw_pieces.push(block);
        } else {
            raw_pieces.extend(split_block_preserving_tokens(&block, 250));
        }
    }
    if !evidence_links.is_empty() {
        raw_pieces.push(format!("Links:\n{}", evidence_links.join("\n")));
    }
    if !tags.is_empty() {
        let hashtags: Vec<String> = tags
            .iter()
            .map(|t| format!("#{}", t.trim().trim_start_matches('#')))
            .collect();
        raw_pieces.push(hashtags.join(" "));
    }

    // Reserve up to 8 chars for " (12/12)"
    let mut chunks = Vec::new();
    let mut cur = String::new();
    for piece in raw_pieces {
        let piece_len = piece.chars().count();
        let cur_len = cur.chars().count();
        if cur.is_empty() {
            if piece_len <= 270 {
                cur = piece;
            } else {
                for sub in split_block_preserving_tokens(&piece, 268) {
                    chunks.push(sub);
                }
            }
        } else if cur_len + 2 + piece_len <= 270 {
            cur.push_str("\n\n");
            cur.push_str(&piece);
        } else {
            chunks.push(cur);
            cur = if piece_len <= 270 {
                piece
            } else {
                let subs = split_block_preserving_tokens(&piece, 268);
                for s in subs.iter().take(subs.len().saturating_sub(1)) {
                    chunks.push(s.clone());
                }
                subs.last().cloned().unwrap_or_default()
            };
        }
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    let total = chunks.len().max(1);
    chunks
        .into_iter()
        .enumerate()
        .map(|(idx, c)| format!("{c} ({}/{total})", idx + 1))
        .collect()
}

fn truncate_at_block_boundary(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out = String::new();
    for block in split_blocks(text) {
        let add_len = if out.is_empty() {
            block.chars().count()
        } else {
            out.chars().count() + 2 + block.chars().count()
        };
        if add_len > max_chars {
            break;
        }
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str(&block);
    }
    if out.is_empty() {
        text.chars().take(max_chars).collect()
    } else {
        out
    }
}

pub fn compile_all_channels(
    slug: &str,
    title: &str,
    core_md: &str,
    tags: &[String],
    evidence_links: &[String],
    content_sha256: &str,
    targets: &[ChannelKind],
) -> CompiledChannels {
    let mut blog_md = None;
    let mut x_thread = None;
    let mut linkedin_post = None;
    let mut ai_lounge_post = None;
    let mut discord_webhook_json = None;
    let mut telegram_post = None;

    let links_block = if evidence_links.is_empty() {
        String::new()
    } else {
        format!("\n\nLinks:\n{}", evidence_links.join("\n"))
    };
    let hashtags = tags
        .iter()
        .map(|t| format!("#{}", t.trim().trim_start_matches('#')))
        .collect::<Vec<_>>()
        .join(" ");

    for ch in targets {
        match ch {
            ChannelKind::Blog => {
                let tags_yaml = tags
                    .iter()
                    .map(|t| format!("  - \"{t}\""))
                    .collect::<Vec<_>>()
                    .join("\n");
                let md = format!(
                    "---\ntitle: \"{}\"\nslug: \"{}\"\ncontent_sha256: \"{}\"\ntags:\n{}\n---\n\n# {}\n\n{}{}\n",
                    title.replace('"', "\\\""),
                    slug,
                    content_sha256,
                    tags_yaml,
                    title,
                    core_md.trim(),
                    links_block
                );
                blog_md = Some(md);
            }
            ChannelKind::X => {
                x_thread = Some(build_x_thread(title, core_md, evidence_links, tags));
            }
            ChannelKind::LinkedIn => {
                let full = format!("{title}\n\n{}{links_block}\n\n{hashtags}", core_md.trim());
                linkedin_post = Some(truncate_at_block_boundary(&full, 3000));
            }
            ChannelKind::AiLounge => {
                let full = format!("{title}\n\n{}{links_block}\n\n{hashtags}", core_md.trim());
                ai_lounge_post = Some(truncate_at_block_boundary(&full, 3000));
            }
            ChannelKind::Discord => {
                let desc = truncate_at_block_boundary(&format!("{}{links_block}", core_md.trim()), 3800);
                let mut payload = BTreeMap::new();
                payload.insert("content", serde_json::Value::String(format!("**{title}**")));
                payload.insert(
                    "embeds",
                    serde_json::json!([{
                        "title": title,
                        "description": desc,
                        "footer": { "text": format!("AIONS SMACKMY BITH UP • {slug}") }
                    }]),
                );
                discord_webhook_json =
                    Some(serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string()));
            }
            ChannelKind::Telegram => {
                let full = format!("{title}\n\n{}{links_block}", core_md.trim());
                telegram_post = Some(truncate_at_block_boundary(&full, 4096));
            }
        }
    }

    CompiledChannels {
        blog_md,
        x_thread,
        linkedin_post,
        ai_lounge_post,
        discord_webhook_json,
        telegram_post,
    }
}
