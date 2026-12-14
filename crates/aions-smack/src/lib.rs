
#![forbid(unsafe_code)]

pub mod channels;
pub mod gate;
pub mod io_util;
pub mod media_forge;
pub mod outbox;
pub mod radar;
pub mod reconcile;
pub mod typestate;

pub use channels::{compile_all_channels, ChannelKind, CompiledChannels};
pub use gate::{inspect_png_header, scan_public_hygiene, CardAspect, MediaAsset, PngInfo};
pub use media_forge::{
    distill_honey, forge_typst_cards, generate_triplo_hud, parse_honey_event_line, HoneyEvent,
    HoneyPlan, HoneySpec,
};
pub use outbox::{ApprovalPrompt, DeliveryReceipt, Outbox};
pub use radar::{ingest_note_file, parse_rss_or_atom, RadarCandidate};
pub use reconcile::{reconcile_all, SmackStateSnapshot};
pub use typestate::{OutboxState, PostRecord, TypedPost};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io_util::{atomic_write_private, run_cmd_bounded};
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(name: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("aions_smack_test_{name}_{}_{}", std::process::id(), seq));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn full_typestate_happy_path_publish_and_reconcile() {
        let root = temp_dir("happy");
        let sg = root.join("state-git");
        let ledger = root.join("cbms_ledger.txt");
        let mut ob = Outbox::open(&root).unwrap();

        let channels = vec![
            ChannelKind::Blog,
            ChannelKind::X,
            ChannelKind::LinkedIn,
            ChannelKind::AiLounge,
            ChannelKind::Discord,
            ChannelKind::Telegram,
        ];
        let rec = ob
            .ingest(
                "post_01",
                "spitfire-v030-release",
                "AIONS Spitfire v0.3.0 Deterministic Codegen",
                "Pure-Rust CPU+RAM codegen passing 22/22 Polyglot Rust tests in 610 ms.",
                channels,
            )
            .unwrap();
        assert_eq!(rec.state, OutboxState::Ingested);

        let rec = ob
            .attach_draft(
                "post_01",
                "We built a deterministic Rust codegen engine running on CPU+RAM in 610 ms.\n\n```rust\nfn main() { println!(\"AIONS\"); }\n```",
                vec!["rust".into(), "aions".into(), "spitfire".into()],
                vec!["https://github.com/Marcin-Szul/aions-terminator-office".into()],
            )
            .unwrap();
        assert_eq!(rec.state, OutboxState::Drafted);

        let rec = ob
            .forge_media(
                "post_01",
                "22/22 Rust Polyglot PASS in 610 ms",
                "SPITFIRE v0.3.0",
                &[CardAspect::Wide16x9, CardAspect::Square1x1, CardAspect::Vertical9x16],
            )
            .unwrap();
        assert_eq!(rec.state, OutboxState::MediaReady);
        assert_eq!(rec.media_assets.len(), 3);

        let rec = ob.compile_channels("post_01").unwrap();
        assert_eq!(rec.state, OutboxState::Formatted);

        let rec = ob.verify("post_01").unwrap();
        assert_eq!(rec.state, OutboxState::Verified);

        let prompt = ob.request_approval("post_01").unwrap();
        assert_eq!(prompt.post_id, "post_01");

        // Read token from private approvals file (never exposed in ApprovalPrompt)
        let app_raw = fs::read(root.join("approvals/post_01.json")).unwrap();
        let app_json: serde_json::Value = serde_json::from_slice(&app_raw).unwrap();
        let token = app_json["approval_token"].as_str().unwrap();

        let pub_rec = ob.approve_and_publish("post_01", token).unwrap();
        assert_eq!(pub_rec.state, OutboxState::Published);
        assert!(root.join("published/post_01/blog.md").exists());
        assert!(root.join("published/post_01/discord_webhook.json").exists());
        assert!(root.join("ready_packs/post_01/x_thread.json").exists());

        let snap = reconcile_all(&mut ob, Some(&sg), Some(&ledger)).unwrap();
        assert_eq!(ob.get("post_01").unwrap().state, OutboxState::CbmsSynced);
        assert!(sg.join("smack.json").exists());
        assert_eq!(snap.last_5_published_slugs, vec!["spitfire-v030-release".to_string()]);

        // Idempotent re-reconcile must not duplicate ledger lines
        let _ = reconcile_all(&mut ob, Some(&sg), Some(&ledger)).unwrap();
        let ledger_text = fs::read_to_string(&ledger).unwrap();
        assert_eq!(ledger_text.lines().count(), 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn wrong_owner_token_rejected() {
        let root = temp_dir("bad_token");
        let mut ob = Outbox::open(&root).unwrap();
        ob.ingest("p1", "slug-1", "Title", "Summary", vec![ChannelKind::Blog]).unwrap();
        ob.attach_draft("p1", "Clean deterministic body.", vec!["rust".into()], vec![]).unwrap();
        ob.forge_media("p1", "Sub", "BADGE", &[CardAspect::Wide16x9]).unwrap();
        ob.compile_channels("p1").unwrap();
        ob.verify("p1").unwrap();
        ob.request_approval("p1").unwrap();

        let err = ob.approve_and_publish("p1", "wrong_token_123").unwrap_err();
        assert!(err.contains("ERR_SMACK_APPROVAL_INVALID_TOKEN"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn leak_and_placeholder_gate_rejects_secrets_and_internal_paths() {
        assert!(scan_public_hygiene("Check /srv/workspace/runtime").is_err());
        assert!(scan_public_hygiene("Connect to 10.0.0.42").is_err());
        assert!(scan_public_hygiene("Token ghp_1234567890abcdef").is_err());
        assert!(scan_public_hygiene("TODO: finish this later").is_err());
        assert!(scan_public_hygiene("See [LINK] for details").is_err());
        assert!(scan_public_hygiene("Pure Rust deterministic engine.").is_ok());
    }

    #[test]
    fn x_thread_splitter_preserves_urls_and_respects_280_chars() {
        let long_url = "https://github.com/Marcin-Szul/aions-terminator-office/blob/master/crates/aions-spitfire/src/lib.rs";
        let md = format!("First paragraph with a long URL {long_url} that must not be cut in half.\n\nSecond paragraph.");
        let thread = channels::build_x_thread("AIONS Spitfire", &md, &[long_url.to_string()], &["rust".into()]);
        assert!(!thread.is_empty());
        for chunk in &thread {
            assert!(chunk.chars().count() <= 280, "chunk too long: {}", chunk.len());
        }
        assert!(thread.iter().any(|c| c.contains(long_url)));
    }

    #[test]
    fn honey_distiller_solves_20_min_and_renders_1080p_rgba_popups() {
        let root = temp_dir("honey");
        let spec = HoneySpec {
            session_id: "ses_01".to_string(),
            input_video_hint: Some("HOUR_LONG.mp4".to_string()),
            raw_duration_secs: 3600.0,
            target_duration_secs: 1200.0,
            music_track_hint: Some("chill.mp3".to_string()),
            events: vec![
                HoneyEvent {
                    start_sec: 120.0,
                    end_sec: 240.0,
                    honey_speed: 1.5,
                    voice_active: true,
                    badge: "SPITFIRE".to_string(),
                    title: "22/22 Polyglot PASS".to_string(),
                    explanation: "MiMi forged Rust module in 610 ms on Xeon CPU.".to_string(),
                },
                HoneyEvent {
                    start_sec: 1800.0,
                    end_sec: 1950.0,
                    honey_speed: 1.5,
                    voice_active: false,
                    badge: "INDEPENDENT QC".to_string(),
                    title: "Firestarter PASS".to_string(),
                    explanation: "64 us deterministic DAG compile verified.".to_string(),
                },
            ],
        };
        let plan = distill_honey(&root, &spec).unwrap();
        assert!((plan.actual_warped_secs - 1200.0).abs() < 0.5);
        assert_eq!(plan.youtube_chapters.len(), 2);
        let popup_png = root.join("honey/ses_01/popup_01.png");
        let info = inspect_png_header(&popup_png).unwrap();
        assert_eq!((info.width, info.height, info.color_type), (1920, 1080, 6));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn triplo_hud_generates_paczalka_html_and_obs_scene() {
        let root = temp_dir("triplo");
        let triplo_dir = generate_triplo_hud(&root).unwrap();
        let html = fs::read_to_string(triplo_dir.join("triplo-hud.html")).unwrap();
        assert!(html.contains("AIONS WORK CHILL STREAM // ENJOY COGNITION MOFOS"));
        assert!(html.contains("viewBox=\"0 0 77 38\""));
        assert!(triplo_dir.join("AIONS_TRIPLO_CHILL_STREAM.obs.json").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn wal_recovery_and_three_strike_dlq() {
        let root = temp_dir("dlq");
        let sg = root.join("state-git");
        {
            let mut ob = Outbox::open(&root).unwrap();
            ob.ingest("p_fail", "fail-slug", "Fail Test", "Sum", vec![ChannelKind::Blog]).unwrap();
            ob.record_step_failure("p_fail", "err 1").unwrap();
            ob.record_step_failure("p_fail", "err 2").unwrap();
            let r3 = ob.record_step_failure("p_fail", "err 3").unwrap();
            assert_eq!(r3.state, OutboxState::BlockedDlq);
        }
        // Re-open from WAL + snapshot
        let mut ob2 = Outbox::open(&root).unwrap();
        assert_eq!(ob2.get("p_fail").unwrap().state, OutboxState::BlockedDlq);
        let snap = reconcile_all(&mut ob2, Some(&sg), None).unwrap();
        assert_eq!(snap.dlq_alerts.len(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn symlink_rejected_and_bounded_cmd_kills_grandchild_pipe_timeout() {
        let root = temp_dir("sec");
        let target = root.join("real.txt");
        atomic_write_private(&target, b"ok").unwrap();
        let link = root.join("link.txt");
        symlink(&target, &link).unwrap();
        assert!(io_util::contained_file_no_symlink(&root, &link).is_err());

        // Subprocess timeout test
        let t0 = Instant::now();
        let res = run_cmd_bounded(
            Path::new("/bin/sleep"),
            &["5".to_string()],
            Instant::now() + Duration::from_millis(120),
            4096,
        );
        assert!(res.is_err());
        assert!(t0.elapsed() < Duration::from_secs(2));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn tampered_artifact_or_mismatched_receipt_is_rewritten_on_resume() {
        let root = temp_dir("resume_tamper");
        let mut ob = Outbox::open(&root).unwrap();
        ob.ingest(
            "p_res",
            "resume-slug",
            "Resume Safety",
            "Sum",
            vec![ChannelKind::Blog, ChannelKind::Telegram],
        )
        .unwrap();
        ob.attach_draft("p_res", "Authentic deterministic body.", vec!["rust".into()], vec![])
            .unwrap();
        ob.forge_media("p_res", "Sub", "BADGE", &[CardAspect::Wide16x9])
            .unwrap();
        ob.compile_channels("p_res").unwrap();
        let rec = ob.verify("p_res").unwrap();
        ob.request_approval("p_res").unwrap();

        let blog_idem = io_util::sha256_hex(
            format!("p_res:blog:{}", rec.content_sha256).as_bytes(),
        );
        let receipts_dir = root.join("receipts");
        fs::create_dir_all(&receipts_dir).unwrap();
        fs::create_dir_all(root.join("published/p_res")).unwrap();
        // Plant tampered artifact + receipt pointing to it
        let tampered_bytes = b"TAMPERED_CONTENT";
        atomic_write_private(&root.join("published/p_res/blog.md"), tampered_bytes).unwrap();
        let fake_receipt = DeliveryReceipt {
            idempotency_key: blog_idem.clone(),
            post_id: "p_res".to_string(),
            channel: "blog".to_string(),
            content_sha256: rec.content_sha256.clone(),
            artifact_rel_path: "published/p_res/blog.md".to_string(),
            artifact_sha256: io_util::sha256_hex(tampered_bytes),
            delivered_at_ms: 1,
        };
        atomic_write_private(
            &receipts_dir.join(format!("{blog_idem}.json")),
            &serde_json::to_vec(&fake_receipt).unwrap(),
        )
        .unwrap();

        // Plant mismatched-post_id receipt for telegram
        let tg_idem = io_util::sha256_hex(
            format!("p_res:telegram:{}", rec.content_sha256).as_bytes(),
        );
        atomic_write_private(&root.join("published/p_res/telegram.txt"), b"WRONG").unwrap();
        let bad_tg_receipt = DeliveryReceipt {
            idempotency_key: tg_idem.clone(),
            post_id: "other_post".to_string(),
            channel: "telegram".to_string(),
            content_sha256: rec.content_sha256.clone(),
            artifact_rel_path: "published/p_res/telegram.txt".to_string(),
            artifact_sha256: io_util::sha256_hex(b"WRONG"),
            delivered_at_ms: 1,
        };
        atomic_write_private(
            &receipts_dir.join(format!("{tg_idem}.json")),
            &serde_json::to_vec(&bad_tg_receipt).unwrap(),
        )
        .unwrap();

        let app_raw = fs::read(root.join("approvals/p_res.json")).unwrap();
        let app_json: serde_json::Value = serde_json::from_slice(&app_raw).unwrap();
        let token = app_json["approval_token"].as_str().unwrap();

        let pub_rec = ob.approve_and_publish("p_res", token).unwrap();
        assert_eq!(pub_rec.state, OutboxState::Published);
        let disk_blog = fs::read_to_string(root.join("published/p_res/blog.md")).unwrap();
        assert!(disk_blog.contains("Authentic deterministic body."));
        let disk_tg = fs::read_to_string(root.join("published/p_res/telegram.txt")).unwrap();
        assert!(disk_tg.contains("Authentic deterministic body."));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn trailing_partial_wal_line_is_truncated_and_subsequent_append_succeeds() {
        let root = temp_dir("wal_trunc");
        {
            let mut ob = Outbox::open(&root).unwrap();
            ob.ingest("p_wal", "wal-slug", "WAL Test", "Sum", vec![ChannelKind::Blog])
                .unwrap();
        }
        // Append incomplete trailing crash fragment without newline
        {
            use std::io::Write;
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(root.join("outbox.wal.jsonl"))
                .unwrap();
            f.write_all(b"{\"seq\":999,\"partial\":").unwrap();
        }
        {
            let mut ob2 = Outbox::open(&root).unwrap();
            ob2.attach_draft("p_wal", "Clean body after crash.", vec!["rust".into()], vec![])
                .unwrap();
        }
        let ob3 = Outbox::open(&root).unwrap();
        assert_eq!(ob3.get("p_wal").unwrap().state, OutboxState::Drafted);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn gate_rejects_tampered_media_png_bytes() {
        let root = temp_dir("png_tamper");
        let mut ob = Outbox::open(&root).unwrap();
        ob.ingest("p_png", "png-slug", "PNG Test", "Sum", vec![ChannelKind::Blog])
            .unwrap();
        ob.attach_draft("p_png", "Clean body.", vec!["rust".into()], vec![])
            .unwrap();
        ob.forge_media("p_png", "Sub", "BADGE", &[CardAspect::Wide16x9])
            .unwrap();
        ob.compile_channels("p_png").unwrap();

        let png_path = root.join("media/p_png/card_wide_16x9.png");
        let mut bytes = fs::read(&png_path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        atomic_write_private(&png_path, &bytes).unwrap();

        let err = ob.verify("p_png").unwrap_err();
        assert!(err.contains("ERR_SMACK_GATE_PNG_HASH_MISMATCH"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn honey_distiller_rejects_dash_hint_and_hits_exact_target_on_low_grind() {
        let root = temp_dir("honey_bounds");
        let bad_spec = HoneySpec {
            session_id: "bad_hint".to_string(),
            input_video_hint: Some("-evil.mp4".to_string()),
            raw_duration_secs: 2000.0,
            target_duration_secs: 1200.0,
            music_track_hint: None,
            events: vec![],
        };
        assert!(distill_honey(&root, &bad_spec)
            .unwrap_err()
            .contains("ERR_SMACK_HONEY_BAD_MEDIA_HINT"));

        let low_grind = HoneySpec {
            session_id: "low_grind".to_string(),
            input_video_hint: Some("ok.mp4".to_string()),
            raw_duration_secs: 1500.0,
            target_duration_secs: 1200.0,
            music_track_hint: None,
            events: vec![HoneyEvent {
                start_sec: 100.0,
                end_sec: 1400.0,
                honey_speed: 2.0,
                voice_active: false,
                badge: "B".to_string(),
                title: "T".to_string(),
                explanation: "E".to_string(),
            }],
        };
        let plan = distill_honey(&root, &low_grind).unwrap();
        assert!(plan.scaled_honey);
        assert!((plan.actual_warped_secs - 1200.0).abs() < 0.05);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn trailing_partial_utf8_wal_tail_is_truncated_and_valid_entries_survive() {
        let root = temp_dir("wal_utf8_tail");
        {
            let mut ob = Outbox::open(&root).unwrap();
            ob.ingest("p_utf8", "utf8-slug", "UTF8 Test", "Sum", vec![ChannelKind::Blog])
                .unwrap();
        }
        {
            use std::io::Write;
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(root.join("outbox.wal.jsonl"))
                .unwrap();
            f.write_all(b"{\"seq\":999,\"title\":\"za\xc5").unwrap();
        }
        {
            let mut ob2 = Outbox::open(&root).unwrap();
            assert_eq!(ob2.get("p_utf8").unwrap().state, OutboxState::Ingested);
            ob2.attach_draft("p_utf8", "Clean body after UTF-8 crash.", vec!["rust".into()], vec![])
                .unwrap();
        }
        let ob3 = Outbox::open(&root).unwrap();
        assert_eq!(ob3.get("p_utf8").unwrap().state, OutboxState::Drafted);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn corrupted_newline_terminated_last_wal_record_fails_closed() {
        let root = temp_dir("wal_corrupt_nl");
        {
            let mut ob = Outbox::open(&root).unwrap();
            ob.ingest("p_corrupt", "corrupt-slug", "Corrupt Test", "Sum", vec![ChannelKind::Blog])
                .unwrap();
        }
        {
            use std::io::Write;
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(root.join("outbox.wal.jsonl"))
                .unwrap();
            f.write_all(b"{\"seq\":999,\"corrupt\":true}\n").unwrap();
        }
        let err = match Outbox::open(&root) {
            Ok(_) => panic!("expected WAL corrupt error"),
            Err(e) => e,
        };
        assert!(err.contains("ERR_SMACK_WAL_CORRUPT_LINE"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn forge_media_and_honey_popups_reject_leaks_before_rendering() {
        let root = temp_dir("card_leak");
        let mut ob = Outbox::open(&root).unwrap();
        ob.ingest("p_leak", "leak-slug", "Clean Title", "Sum", vec![ChannelKind::Blog])
            .unwrap();
        ob.attach_draft("p_leak", "Clean body.", vec!["rust".into()], vec![])
            .unwrap();
        let err = ob
            .forge_media("p_leak", "Check /srv/workspace/secret", "BADGE", &[CardAspect::Wide16x9])
            .unwrap_err();
        assert!(err.contains("ERR_SMACK_LEAK_DETECTED"));
        assert!(!root.join("media/p_leak/card_wide_16x9.png").exists());

        let err2 = ob
            .forge_media("p_leak", "Clean subtitle", "ghp_1234567890", &[CardAspect::Wide16x9])
            .unwrap_err();
        assert!(err2.contains("ERR_SMACK_SECRET_PREFIX_DETECTED"));
        assert!(!root.join("media/p_leak/card_wide_16x9.png").exists());

        let honey_leak = HoneySpec {
            session_id: "h_leak".to_string(),
            input_video_hint: Some("ok.mp4".to_string()),
            raw_duration_secs: 2000.0,
            target_duration_secs: 1200.0,
            music_track_hint: None,
            events: vec![HoneyEvent {
                start_sec: 100.0,
                end_sec: 200.0,
                honey_speed: 1.5,
                voice_active: false,
                badge: "B".to_string(),
                title: "T".to_string(),
                explanation: "Connect to 10.0.0.42".to_string(),
            }],
        };
        let err3 = distill_honey(&root, &honey_leak).unwrap_err();
        assert!(err3.contains("ERR_SMACK_LEAK_DETECTED"));
        assert!(!root.join("honey/h_leak/popup_01.png").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dir_lock_flock_mutual_exclusion_and_process_crash_recovery() {
        let root = temp_dir("flock_recover");
        // Spawn a child process that acquires flock via python3/flock and exits (simulating crash/exit)
        let lock_file = root.join(".smack.lock");
        let _ = io_util::ensure_private_dir(&root).unwrap();
        let status = std::process::Command::new("/usr/bin/flock")
            .args([lock_file.to_str().unwrap(), "true"])
            .status()
            .unwrap();
        assert!(status.success());

        // Hold lock in parent, verify second DirLock::acquire times out cleanly
        let guard = io_util::DirLock::acquire(&root, Duration::from_secs(1)).unwrap();
        let err = match io_util::DirLock::acquire(&root, Duration::from_millis(40)) {
            Ok(_) => panic!("expected lock timeout"),
            Err(e) => e,
        };
        assert!(err.contains("ERR_SMACK_LOCK_TIMEOUT"));
        drop(guard);

        // After drop, acquire succeeds immediately
        let _guard2 = io_util::DirLock::acquire(&root, Duration::from_secs(1)).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn uppercase_session_id_and_honey_aliases_succeed() {
        let root = temp_dir("honey_alias");
        let raw_json = serde_json::json!({
            "session_id": "ses_dd1e87556ffeprqPOuzhA8QZkk",
            "raw_seconds": 3600,
            "target_seconds": 1200,
            "highlights": [
                {
                    "start": 100,
                    "end": 220,
                    "title": "Alias Honey",
                    "description": "Normalized session ID and serde aliases work."
                }
            ]
        });
        let spec: HoneySpec = serde_json::from_value(raw_json).unwrap();
        let plan = distill_honey(&root, &spec).unwrap();
        assert_eq!(plan.session_id, "ses_dd1e87556ffeprqpouzha8qzkk");
        assert!((plan.actual_warped_secs - 1200.0).abs() < 0.5);
        assert!(root.join("honey/ses_dd1e87556ffeprqpouzha8qzkk/popup_01.png").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn one_shot_campaign_pipeline_enforces_all_gates_and_stops_at_awaiting_owner() {
        let root = temp_dir("pipeline_one_shot");
        let mut ob = Outbox::open(&root).unwrap();

        let err = ob
            .run_campaign_pipeline(
                "pipe_leak",
                "pipe-leak",
                "Leak Test",
                "Summary",
                vec![ChannelKind::Blog],
                "Clean body.",
                vec!["rust".into()],
                vec![],
                "Bad 10.0.0.42 subtitle",
                "BADGE",
            )
            .unwrap_err();
        assert!(err.contains("ERR_SMACK_LEAK_DETECTED"));

        let prompt = ob
            .run_campaign_pipeline(
                "pipe_ok",
                "pipe-ok",
                "AIONS Four Engines",
                "CPU+RAM deterministic stack",
                vec![
                    ChannelKind::Blog,
                    ChannelKind::X,
                    ChannelKind::LinkedIn,
                    ChannelKind::AiLounge,
                    ChannelKind::Discord,
                    ChannelKind::Telegram,
                ],
                "Pure Rust deterministic stack.",
                vec!["rust".into(), "aions".into()],
                vec!["https://github.com/Marcin-Szul/aions-terminator-office".into()],
                "0 MiB VRAM",
                "AIONS",
            )
            .unwrap();
        assert_eq!(prompt.post_id, "pipe_ok");
        assert_eq!(ob.get("pipe_ok").unwrap().state, OutboxState::AwaitingOwner);
        assert!(root.join("media/pipe_ok/card_wide_16x9.png").exists());
        assert!(!root.join("published/pipe_ok/blog.md").exists());

        // Idempotent request_approval on AwaitingOwner must succeed without rotating token
        let app_before = fs::read_to_string(root.join("approvals/pipe_ok.json")).unwrap();
        let idem_prompt = ob.request_approval("pipe_ok").unwrap();
        assert!(idem_prompt.message.contains("ALREADY AWAITING_OWNER"));
        let app_after = fs::read_to_string(root.join("approvals/pipe_ok.json")).unwrap();
        assert_eq!(app_before, app_after);

        // verify() on AwaitingOwner must give forward/complete guidance, never backwards
        let verify_err = ob.verify("pipe_ok").unwrap_err();
        assert!(verify_err.contains("ALREADY COMPLETE in AWAITING_OWNER"));
        assert!(verify_err.contains("do NOT call"));

        // Removing approval file must cause idempotent request_approval to fail closed
        fs::remove_file(root.join("approvals/pipe_ok.json")).unwrap();
        assert!(ob.request_approval("pipe_ok").unwrap_err().contains("ERR_SMACK_MISSING_APPROVAL_RECORD"));

        ob.ingest("Mixed_ID", "mixed-id", "Mixed", "Sum", vec![ChannelKind::Blog])
            .unwrap();
        assert!(ob
            .ingest("mixed_id", "mixed-id", "Mixed", "Sum", vec![ChannelKind::Blog])
            .unwrap_err()
            .contains("ERR_SMACK_DUPLICATE_POST_ID"));
        ob.attach_draft("MIXED_ID", "Clean body.", vec!["rust".into()], vec![])
            .unwrap();

        // Resuming campaign_pipeline with changed core_markdown must be rejected
        ob.ingest("res_chk", "res-chk", "Title", "Sum", vec![ChannelKind::Blog])
            .unwrap();
        ob.attach_draft("res_chk", "Original body.", vec!["rust".into()], vec![])
            .unwrap();
        let mismatch_err = ob
            .run_campaign_pipeline(
                "res_chk",
                "res-chk",
                "Title",
                "Sum",
                vec![ChannelKind::Blog],
                "Edited different body.",
                vec!["rust".into()],
                vec![],
                "Sub",
                "BADGE",
            )
            .unwrap_err();
        assert!(mismatch_err.contains("ERR_SMACK_PIPELINE_INPUT_MISMATCH"));

        let summary_err = ob
            .run_campaign_pipeline(
                "res_chk",
                "res-chk",
                "Title",
                "Changed summary",
                vec![ChannelKind::Blog],
                "Original body.",
                vec!["rust".into()],
                vec![],
                "Sub",
                "BADGE",
            )
            .unwrap_err();
        assert!(summary_err.contains("ERR_SMACK_PIPELINE_INPUT_MISMATCH"));

        ob.forge_media(
            "res_chk",
            "OrigSub",
            "ORIG",
            &[
                CardAspect::Wide16x9,
                CardAspect::Square1x1,
                CardAspect::Vertical9x16,
            ],
        )
        .unwrap();
        let card_err = ob
            .run_campaign_pipeline(
                "res_chk",
                "res-chk",
                "Title",
                "Sum",
                vec![ChannelKind::Blog],
                "Original body.",
                vec!["rust".into()],
                vec![],
                "EditedSub",
                "ORIG",
            )
            .unwrap_err();
        assert!(card_err.contains("ERR_SMACK_PIPELINE_INPUT_MISMATCH"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_honey_event_line_and_stale_popup_cleanup() {
        let ev1 = parse_honey_event_line("300..420|Spitfire|Deterministic CPU forge").unwrap();
        assert_eq!(ev1.start_sec, 300.0);
        assert_eq!(ev1.end_sec, 420.0);
        assert_eq!(ev1.badge, "AIONS");
        assert_eq!(ev1.honey_speed, 1.5);

        let ev2 = parse_honey_event_line("10s-25s|Title|Desc|HUD|1.25x").unwrap();
        assert_eq!(ev2.start_sec, 10.0);
        assert_eq!(ev2.end_sec, 25.0);
        assert_eq!(ev2.badge, "HUD");
        assert_eq!(ev2.honey_speed, 1.25);

        let ev3 = parse_honey_event_line("60:90|Colon|Range").unwrap();
        assert_eq!(ev3.start_sec, 60.0);
        assert_eq!(ev3.end_sec, 90.0);

        assert!(parse_honey_event_line("420..300|Bad|Range").unwrap_err().contains("ERR_SMACK_BAD_HONEY_EVENT_RANGE"));
        assert!(parse_honey_event_line("-5..10|Neg|Start").unwrap_err().contains("ERR_SMACK_BAD_HONEY_EVENT_RANGE"));
        assert!(parse_honey_event_line("10..20|OnlyTwo").unwrap_err().contains("ERR_SMACK_BAD_HONEY_EVENT_FORMAT"));

        let root = temp_dir("honey_cleanup");
        let bad_win = HoneySpec {
            session_id: "s_clean".to_string(),
            input_video_hint: None,
            raw_duration_secs: 100.0,
            target_duration_secs: 50.0,
            music_track_hint: None,
            events: vec![parse_honey_event_line("120..140|Out|OfBounds").unwrap()],
        };
        assert!(distill_honey(&root, &bad_win).unwrap_err().contains("ERR_SMACK_HONEY_BAD_EVENT_WINDOW"));

        let two = HoneySpec {
            session_id: "s_clean".to_string(),
            input_video_hint: None,
            raw_duration_secs: 3600.0,
            target_duration_secs: 1200.0,
            music_track_hint: None,
            events: vec![ev1.clone(), parse_honey_event_line("1800..1900|Second|Moment").unwrap()],
        };
        distill_honey(&root, &two).unwrap();
        assert!(root.join("honey/s_clean/popup_01.png").exists());
        assert!(root.join("honey/s_clean/popup_02.png").exists());

        let one = HoneySpec {
            session_id: "s_clean".to_string(),
            input_video_hint: None,
            raw_duration_secs: 3600.0,
            target_duration_secs: 1200.0,
            music_track_hint: None,
            events: vec![ev1],
        };
        distill_honey(&root, &one).unwrap();
        assert!(root.join("honey/s_clean/popup_01.png").exists());
        assert!(!root.join("honey/s_clean/popup_02.png").exists());
        assert!(!root.join("honey/s_clean/popup_02.typ").exists());

        fs::create_dir_all(root.join("honey/s_clean/popup_02.png")).unwrap();
        let dir_err = distill_honey(&root, &one).unwrap_err();
        assert!(dir_err.contains("ERR_SMACK_STALE_POPUP_NOT_FILE"));
        let _ = fs::remove_dir_all(&root);
    }
}
