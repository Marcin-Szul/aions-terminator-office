
use crate::gate::{inspect_png_header, scan_public_hygiene, CardAspect, MediaAsset};
use crate::io_util::{atomic_write_private, ensure_private_dir, normalize_id, run_cmd_bounded, sha256_hex};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const TYPST_BIN: &str = "/usr/local/bin/typst";
const TYPST_TIMEOUT_SECS: u64 = 15;
const MAX_CMD_BYTES: usize = 256 * 1024;

pub fn typst_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for ch in s.chars() {
        match ch {
            '\\' | '#' | '$' | '*' | '_' | '`' | '<' | '>' | '@' | '[' | ']' | '~' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

fn compile_typst_png(
    typst_path: &Path,
    out_png: &Path,
    root_dir: &Path,
) -> Result<(), String> {
    let args = vec![
        "compile".to_string(),
        "--root".to_string(),
        root_dir.display().to_string(),
        "--format".to_string(),
        "png".to_string(),
        "--ppi".to_string(),
        "72".to_string(),
        typst_path.display().to_string(),
        out_png.display().to_string(),
    ];
    let out = run_cmd_bounded(
        Path::new(TYPST_BIN),
        &args,
        Instant::now() + Duration::from_secs(TYPST_TIMEOUT_SECS),
        MAX_CMD_BYTES,
    )?;
    if out.status_code != 0 {
        return Err(format!(
            "ERR_SMACK_TYPST_COMPILE ({}): {}",
            out.status_code,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

pub fn forge_typst_cards(
    media_root: &Path,
    post_id: &str,
    title: &str,
    subtitle: &str,
    badge: &str,
    aspects: &[CardAspect],
) -> Result<Vec<MediaAsset>, String> {
    let post_id = normalize_id(post_id)?;
    scan_public_hygiene(title)?;
    scan_public_hygiene(subtitle)?;
    scan_public_hygiene(badge)?;
    let post_dir = ensure_private_dir(&media_root.join(&post_id))?;
    let mut assets = Vec::new();
    let esc_title = typst_escape(title);
    let esc_sub = typst_escape(subtitle);
    let esc_badge = typst_escape(badge);

    for aspect in aspects {
        let (w, h) = aspect.expected_dimensions();
        let tag = match aspect {
            CardAspect::Wide16x9 => "wide_16x9",
            CardAspect::Square1x1 => "square_1x1",
            CardAspect::Vertical9x16 => "vertical_9x16",
            CardAspect::Overlay1080p => "overlay_1080p",
        };
        let typ_path = post_dir.join(format!("card_{tag}.typ"));
        let png_path = post_dir.join(format!("card_{tag}.png"));
        let typ_src = format!(
            r##"#set page(width: {w}pt, height: {h}pt, margin: 48pt, fill: rgb("#0b0f17"))
#set text(fill: rgb("#e6edf3"), size: 22pt)

#box(
  width: 100%,
  height: 100%,
  stroke: 2pt + rgb("#38bdf8"),
  radius: 14pt,
  inset: 36pt,
  fill: rgb("#111827"),
)[
  #text(fill: rgb("#38bdf8"), size: 18pt, weight: "bold")[AIONS | {esc_badge}]
  #v(20pt)
  #text(fill: rgb("#ffffff"), size: 38pt, weight: "bold")[{esc_title}]
  #v(18pt)
  #text(fill: rgb("#94a3b8"), size: 22pt)[{esc_sub}]
  #v(1fr)
  #text(fill: rgb("#22c55e"), size: 16pt, weight: "bold")[100% DETERMINISTIC CPU+RAM • ZERO HALLUCINATION]
]
"##
        );
        atomic_write_private(&typ_path, typ_src.as_bytes())?;
        compile_typst_png(&typ_path, &png_path, &post_dir)?;
        let info = inspect_png_header(&png_path)?;
        if info.width != w || info.height != h {
            return Err(format!(
                "ERR_SMACK_FORGE_DIM_MISMATCH: expected {w}x{h}, got {}x{}",
                info.width, info.height
            ));
        }
        let png_bytes = std::fs::read(&png_path)
            .map_err(|e| format!("ERR_SMACK_PNG_READ: {}: {e}", png_path.display()))?;
        assets.push(MediaAsset {
            kind: "typst_card".to_string(),
            aspect: *aspect,
            rel_path: format!("{post_id}/card_{tag}.png"),
            sha256: sha256_hex(&png_bytes),
            width: info.width,
            height: info.height,
            bytes: info.bytes,
            rendered_texts: vec![title.to_string(), subtitle.to_string(), badge.to_string()],
        });
    }
    Ok(assets)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HoneyEvent {
    #[serde(alias = "start", alias = "from_sec")]
    pub start_sec: f64,
    #[serde(alias = "end", alias = "to_sec")]
    pub end_sec: f64,
    #[serde(default = "default_honey_speed", alias = "speed")]
    pub honey_speed: f64,
    #[serde(default)]
    pub voice_active: bool,
    #[serde(default = "default_badge")]
    pub badge: String,
    pub title: String,
    #[serde(alias = "detail", alias = "description")]
    pub explanation: String,
}

fn default_badge() -> String {
    "AIONS".to_string()
}

fn default_honey_speed() -> f64 {
    1.5
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HoneySpec {
    pub session_id: String,
    #[serde(default)]
    pub input_video_hint: Option<String>,
    #[serde(alias = "raw_seconds", alias = "duration_secs")]
    pub raw_duration_secs: f64,
    #[serde(default = "default_target_secs", alias = "target_seconds", alias = "target_secs")]
    pub target_duration_secs: f64,
    #[serde(default)]
    pub music_track_hint: Option<String>,
    #[serde(default, alias = "highlights", alias = "moments")]
    pub events: Vec<HoneyEvent>,
}

fn default_target_secs() -> f64 {
    1200.0
}

pub fn parse_honey_event_line(raw: &str) -> Result<HoneyEvent, String> {
    let parts: Vec<&str> = raw.trim().split('|').map(str::trim).collect();
    if !(3..=5).contains(&parts.len()) {
        return Err(
            "ERR_SMACK_BAD_HONEY_EVENT_FORMAT: expected 'START..END|TITLE|EXPLANATION[|BADGE[|SPEED]]'"
                .to_string(),
        );
    }
    let range_raw = parts[0];
    if range_raw.is_empty() || range_raw.starts_with('-') {
        return Err(format!("ERR_SMACK_BAD_HONEY_EVENT_RANGE: '{range_raw}'"));
    }
    let (s_raw, e_raw) = range_raw
        .split_once("..=")
        .or_else(|| range_raw.split_once(".."))
        .or_else(|| range_raw.split_once('-'))
        .or_else(|| range_raw.split_once(':'))
        .ok_or_else(|| format!("ERR_SMACK_BAD_HONEY_EVENT_RANGE: '{range_raw}'"))?;
    let parse_sec = |tok: &str| -> Result<f64, String> {
        let t = tok
            .trim()
            .trim_end_matches("secs")
            .trim_end_matches("sec")
            .trim_end_matches('s')
            .trim();
        let v: f64 = t
            .parse()
            .map_err(|_| format!("ERR_SMACK_BAD_HONEY_EVENT_RANGE: '{range_raw}'"))?;
        if !v.is_finite() || v < 0.0 {
            return Err(format!("ERR_SMACK_BAD_HONEY_EVENT_RANGE: '{range_raw}'"));
        }
        Ok(v)
    };
    let start_sec = parse_sec(s_raw)?;
    let end_sec = parse_sec(e_raw)?;
    if end_sec <= start_sec {
        return Err(format!("ERR_SMACK_BAD_HONEY_EVENT_RANGE: '{range_raw}'"));
    }
    let title = parts[1];
    let explanation = parts[2];
    if title.is_empty() || explanation.is_empty() {
        return Err("ERR_SMACK_EMPTY_HONEY_EVENT_TEXT".to_string());
    }
    let badge = parts
        .get(3)
        .copied()
        .filter(|s| !s.is_empty())
        .unwrap_or("AIONS")
        .to_string();
    let honey_speed = if let Some(sp_raw) = parts.get(4).copied().filter(|s| !s.is_empty()) {
        let sp: f64 = sp_raw
            .trim_end_matches('x')
            .trim()
            .parse()
            .map_err(|_| format!("ERR_SMACK_BAD_HONEY_SPEED: '{sp_raw}'"))?;
        if !sp.is_finite() || !(0.2..=16.0).contains(&sp) {
            return Err(format!("ERR_SMACK_BAD_HONEY_SPEED: '{sp_raw}'"));
        }
        sp
    } else {
        1.5
    };
    Ok(HoneyEvent {
        start_sec,
        end_sec,
        honey_speed,
        voice_active: false,
        badge,
        title: title.to_string(),
        explanation: explanation.to_string(),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HoneySegment {
    pub kind: String,
    pub raw_start_sec: f64,
    pub raw_end_sec: f64,
    pub speed: f64,
    pub warped_start_sec: f64,
    pub warped_end_sec: f64,
    pub voice_active: bool,
    pub mute_raw_audio: bool,
    pub title: Option<String>,
    pub badge: Option<String>,
    pub popup_png_rel: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HoneyChapter {
    pub timestamp: String,
    pub warped_start_sec: f64,
    pub title: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HoneyPlan {
    pub session_id: String,
    pub raw_duration_secs: f64,
    pub target_duration_secs: f64,
    pub actual_warped_secs: f64,
    pub grind_speed: f64,
    pub scaled_honey: bool,
    pub segments: Vec<HoneySegment>,
    pub youtube_chapters: Vec<HoneyChapter>,
    pub ffmpeg_argv: Vec<String>,
}

fn fmt_mm_ss(secs: f64) -> String {
    let total = secs.max(0.0).round() as u64;
    let m = total / 60;
    let s = total % 60;
    format!("{m:02}:{s:02}")
}

pub fn distill_honey(smack_dir: &Path, spec: &HoneySpec) -> Result<HoneyPlan, String> {
    let norm_sid = normalize_id(&spec.session_id)?;
    if !spec.raw_duration_secs.is_finite() || spec.raw_duration_secs <= 0.0 {
        return Err("ERR_SMACK_HONEY_BAD_RAW_DURATION".to_string());
    }
    if !spec.target_duration_secs.is_finite() || spec.target_duration_secs < 10.0 {
        return Err("ERR_SMACK_HONEY_BAD_TARGET_DURATION".to_string());
    }
    if spec.raw_duration_secs < spec.target_duration_secs {
        return Err("ERR_SMACK_HONEY_RAW_SHORTER_THAN_TARGET".to_string());
    }
    if spec.events.len() > 64 {
        return Err("ERR_SMACK_HONEY_TOO_MANY_EVENTS".to_string());
    }
    for hint in [&spec.input_video_hint, &spec.music_track_hint] {
        if let Some(h) = hint {
            if h.starts_with('-') || h.contains('\0') {
                return Err("ERR_SMACK_HONEY_BAD_MEDIA_HINT".to_string());
            }
            scan_public_hygiene(h)?;
        }
    }
    for ev in &spec.events {
        if !ev.start_sec.is_finite()
            || !ev.end_sec.is_finite()
            || ev.start_sec < 0.0
            || ev.end_sec <= ev.start_sec
            || ev.start_sec >= spec.raw_duration_secs
        {
            return Err(format!(
                "ERR_SMACK_HONEY_BAD_EVENT_WINDOW: {}..{} outside 0..{}",
                ev.start_sec, ev.end_sec, spec.raw_duration_secs
            ));
        }
        scan_public_hygiene(&ev.badge)?;
        scan_public_hygiene(&ev.title)?;
        scan_public_hygiene(&ev.explanation)?;
    }

    let honey_dir = ensure_private_dir(&smack_dir.join("honey").join(&norm_sid))?;

    // Normalize, clamp and merge overlapping honey windows
    let mut events = spec.events.clone();
    for ev in &mut events {
        ev.start_sec = ev.start_sec.clamp(0.0, spec.raw_duration_secs);
        ev.end_sec = ev.end_sec.clamp(ev.start_sec, spec.raw_duration_secs);
        if !ev.honey_speed.is_finite() || ev.honey_speed <= 0.1 {
            ev.honey_speed = 1.5;
        }
    }
    events.retain(|e| e.end_sec - e.start_sec > 0.05);
    events.sort_by(|a, b| a.start_sec.total_cmp(&b.start_sec));

    let mut merged: Vec<HoneyEvent> = Vec::new();
    for ev in events {
        if let Some(last) = merged.last_mut() {
            if ev.start_sec <= last.end_sec {
                last.end_sec = last.end_sec.max(ev.end_sec);
                last.voice_active |= ev.voice_active;
                continue;
            }
        }
        merged.push(ev);
    }

    let total_honey_raw: f64 = merged.iter().map(|e| e.end_sec - e.start_sec).sum();
    let total_grind_raw = (spec.raw_duration_secs - total_honey_raw).max(0.0);
    let mut honey_warped_sum: f64 = merged
        .iter()
        .map(|e| (e.end_sec - e.start_sec) / e.honey_speed)
        .sum();

    let mut scaled_honey = false;
    let mut scale_factor = 1.0;
    let grind_speed;
    if honey_warped_sum >= spec.target_duration_secs * 0.95 && total_grind_raw > 0.0 {
        scaled_honey = true;
        let desired_honey_warped = spec.target_duration_secs * 0.85;
        scale_factor = honey_warped_sum / desired_honey_warped;
        honey_warped_sum = desired_honey_warped;
        let rem = (spec.target_duration_secs - honey_warped_sum).max(1.0);
        grind_speed = (total_grind_raw / rem).max(1.0);
    } else if total_grind_raw > 0.0 {
        let rem = (spec.target_duration_secs - honey_warped_sum).max(0.1);
        if rem > total_grind_raw && honey_warped_sum > 0.0 {
            scaled_honey = true;
            let desired_honey_warped = (spec.target_duration_secs - total_grind_raw).max(0.1);
            scale_factor = honey_warped_sum / desired_honey_warped;
            grind_speed = 1.0;
        } else {
            grind_speed = (total_grind_raw / rem).max(1.0);
        }
    } else {
        // Entire video is honey
        if (honey_warped_sum - spec.target_duration_secs).abs() > 0.05 {
            scaled_honey = true;
            scale_factor = honey_warped_sum / spec.target_duration_secs;
        }
        grind_speed = 1.0;
    }

    let mut segments = Vec::new();
    let mut chapters = Vec::new();
    let mut cursor_raw = 0.0;
    let mut cursor_warped = 0.0;

    for (idx, ev) in merged.iter().enumerate() {
        if ev.start_sec > cursor_raw + 0.01 {
            let dur = (ev.start_sec - cursor_raw) / grind_speed;
            segments.push(HoneySegment {
                kind: "grind".to_string(),
                raw_start_sec: cursor_raw,
                raw_end_sec: ev.start_sec,
                speed: grind_speed,
                warped_start_sec: cursor_warped,
                warped_end_sec: cursor_warped + dur,
                voice_active: false,
                mute_raw_audio: grind_speed > 4.0,
                title: None,
                badge: None,
                popup_png_rel: None,
            });
            cursor_warped += dur;
        }
        let spd = ev.honey_speed * scale_factor;
        let dur = (ev.end_sec - ev.start_sec) / spd;
        let popup_name = format!("popup_{:02}.png", idx + 1);
        let typ_name = format!("popup_{:02}.typ", idx + 1);
        let typ_path = honey_dir.join(&typ_name);
        let png_path = honey_dir.join(&popup_name);

        let esc_badge = typst_escape(&ev.badge);
        let esc_title = typst_escape(&ev.title);
        let esc_expl = typst_escape(&ev.explanation);
        let popup_typ = format!(
            r##"#set page(width: 1920pt, height: 1080pt, margin: 48pt, fill: none)
#set text(fill: rgb("#f8fafc"), size: 20pt)

#align(bottom + left)[
  #box(
    width: 920pt,
    fill: rgb(15, 23, 42, 220),
    stroke: 2pt + rgb("#38bdf8"),
    radius: 12pt,
    inset: 24pt,
  )[
    #text(fill: rgb("#38bdf8"), size: 16pt, weight: "bold")[ORCHESTRATOR HUD | {esc_badge}]
    #v(8pt)
    #text(fill: rgb("#ffffff"), size: 26pt, weight: "bold")[{esc_title}]
    #v(6pt)
    #text(fill: rgb("#cbd5e1"), size: 18pt)[{esc_expl}]
  ]
]
"##
        );
        atomic_write_private(&typ_path, popup_typ.as_bytes())?;
        compile_typst_png(&typ_path, &png_path, &honey_dir)?;
        let info = inspect_png_header(&png_path)?;
        if info.width != 1920 || info.height != 1080 {
            return Err(format!(
                "ERR_SMACK_POPUP_DIM: expected 1920x1080, got {}x{}",
                info.width, info.height
            ));
        }

        chapters.push(HoneyChapter {
            timestamp: fmt_mm_ss(cursor_warped),
            warped_start_sec: cursor_warped,
            title: ev.title.clone(),
        });
        segments.push(HoneySegment {
            kind: "honey".to_string(),
            raw_start_sec: ev.start_sec,
            raw_end_sec: ev.end_sec,
            speed: spd,
            warped_start_sec: cursor_warped,
            warped_end_sec: cursor_warped + dur,
            voice_active: ev.voice_active,
            mute_raw_audio: spd > 4.0,
            title: Some(ev.title.clone()),
            badge: Some(ev.badge.clone()),
            popup_png_rel: Some(popup_name),
        });
        cursor_raw = ev.end_sec;
        cursor_warped += dur;
    }

    if spec.raw_duration_secs > cursor_raw + 0.01 {
        let dur = (spec.raw_duration_secs - cursor_raw) / grind_speed;
        segments.push(HoneySegment {
            kind: "grind".to_string(),
            raw_start_sec: cursor_raw,
            raw_end_sec: spec.raw_duration_secs,
            speed: grind_speed,
            warped_start_sec: cursor_warped,
            warped_end_sec: cursor_warped + dur,
            voice_active: false,
            mute_raw_audio: grind_speed > 4.0,
            title: None,
            badge: None,
            popup_png_rel: None,
        });
        cursor_warped += dur;
    }

    let input_hint = spec
        .input_video_hint
        .as_deref()
        .unwrap_or("session_raw.mkv")
        .to_string();
    let music_hint = spec
        .music_track_hint
        .as_deref()
        .unwrap_or("chill_bed.mp3")
        .to_string();

    let ffmpeg_argv = vec![
        "/usr/bin/ffmpeg".to_string(),
        "-nostdin".to_string(),
        "-y".to_string(),
        "-i".to_string(),
        input_hint,
        "-stream_loop".to_string(),
        "-1".to_string(),
        "-i".to_string(),
        music_hint,
        "-filter_complex".to_string(),
        format!(
            "[0:v]setpts=PTS/{:.4}[vbase];[1:a]loudnorm=I=-14:TP=-1.5[abed]",
            spec.raw_duration_secs / cursor_warped.max(1.0)
        ),
        "-map".to_string(),
        "[vbase]".to_string(),
        "-map".to_string(),
        "[abed]".to_string(),
        "-t".to_string(),
        format!("{:.2}", spec.target_duration_secs),
        format!("honey_{norm_sid}.mp4"),
    ];

    let plan = HoneyPlan {
        session_id: norm_sid,
        raw_duration_secs: spec.raw_duration_secs,
        target_duration_secs: spec.target_duration_secs,
        actual_warped_secs: cursor_warped,
        grind_speed,
        scaled_honey,
        segments,
        youtube_chapters: chapters,
        ffmpeg_argv,
    };
    let read_dir = std::fs::read_dir(&honey_dir)
        .map_err(|e| format!("ERR_SMACK_HONEY_READ_DIR: {}: {e}", honey_dir.display()))?;
    for entry_res in read_dir {
        let entry = entry_res
            .map_err(|e| format!("ERR_SMACK_HONEY_DIR_ENTRY: {}: {e}", honey_dir.display()))?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(rest) = name_str.strip_prefix("popup_") else {
            continue;
        };
        let idx_str = rest
            .strip_suffix(".png")
            .or_else(|| rest.strip_suffix(".typ"));
        let Some(idx_s) = idx_str else {
            continue;
        };
        let is_active = idx_s
            .parse::<usize>()
            .ok()
            .is_some_and(|idx_num| idx_num >= 1 && idx_num <= merged.len() && idx_s.len() == 2);
        if !is_active {
            let p = entry.path();
            let meta = std::fs::symlink_metadata(&p)
                .map_err(|e| format!("ERR_SMACK_STALE_POPUP_STAT: {}: {e}", p.display()))?;
            if !meta.file_type().is_file() {
                return Err(format!("ERR_SMACK_STALE_POPUP_NOT_FILE: {}", p.display()));
            }
            std::fs::remove_file(&p)
                .map_err(|e| format!("ERR_SMACK_STALE_POPUP_REMOVE: {}: {e}", p.display()))?;
        }
    }
    let plan_bytes = serde_json::to_vec_pretty(&plan).map_err(|e| e.to_string())?;
    atomic_write_private(&honey_dir.join("honey-plan.json"), &plan_bytes)?;
    Ok(plan)
}

pub fn generate_triplo_hud(smack_dir: &Path) -> Result<PathBuf, String> {
    let triplo_dir = ensure_private_dir(&smack_dir.join("triplo"))?;
    let html = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>AIONS TRIPLO CHILL STREAM HUD</title>
<style>
  body { margin: 0; background: transparent; color: #e2e8f0; font-family: monospace; }
  .hud { position: fixed; bottom: 24px; left: 24px; display: flex; align-items: center; gap: 14px;
         background: rgba(11, 15, 23, 0.86); border: 2px solid #38bdf8; border-radius: 12px; padding: 12px 18px; }
  .eye { width: 44px; height: 22px; color: #f8fafc; }
  .title { font-weight: bold; color: #38bdf8; font-size: 14px; }
  .sub { color: #cbd5e1; font-size: 12px; }
</style>
</head>
<body>
<div class="hud">
  <svg class="eye" viewBox="0 0 77 38" aria-hidden="true">
    <ellipse cx="38.5" cy="19" rx="35.5" ry="15.5" fill="none" stroke="currentColor" stroke-width="4.2"/>
    <circle cx="38.5" cy="19" r="6.8" fill="currentColor"/>
  </svg>
  <div>
    <div class="title">AIONS WORK CHILL STREAM // ENJOY COGNITION MOFOS</div>
    <div class="sub" id="status">TRIPLO LIVE: Revolver + Spitfire + Firestarter + SMACKMY BITH UP</div>
  </div>
</div>
</body>
</html>
"##;
    atomic_write_private(&triplo_dir.join("triplo-hud.html"), html.as_bytes())?;

    let state = serde_json::json!({
        "stream_title": "AIONS WORK CHILL STREAM // ENJOY COGNITION MOFOS",
        "mode": "TRIPLO_LIVE",
        "engines": ["revolver", "spitfire", "firestarter", "smackmy_bith_up"],
        "eye_active": true
    });
    atomic_write_private(
        &triplo_dir.join("triplo-state.json"),
        serde_json::to_string_pretty(&state)
            .map_err(|e| e.to_string())?
            .as_bytes(),
    )?;

    let obs_scene = serde_json::json!({
        "name": "AIONS_TRIPLO_CHILL_STREAM",
        "recording_format": "mkv",
        "sources": [
            { "name": "Screens_Wayland", "kind": "pipewire-screen-capture-source" },
            { "name": "Facecam_PiP", "kind": "v4l2_input", "device": "/dev/video0" },
            { "name": "Triplo_HUD", "kind": "browser_source", "width": 1920, "height": 1080 }
        ]
    });
    atomic_write_private(
        &triplo_dir.join("AIONS_TRIPLO_CHILL_STREAM.obs.json"),
        serde_json::to_string_pretty(&obs_scene)
            .map_err(|e| e.to_string())?
            .as_bytes(),
    )?;
    Ok(triplo_dir)
}
