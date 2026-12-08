// darkstar-header-v1 | AUTHOR: Klaudia (claude-freelance, ai-left-1) | 2026-12-08 | AIONS-Engram offline test suite
use aions_engram::*;
use sha2::{Digest, Sha256};
use std::time::Instant;

const SEED: &str = include_str!("../seed/aions_seed.jsonl");

fn seed_builder() -> EngramBuilder {
    let mut b = EngramBuilder::new();
    for f in load_seed_jsonl(SEED).expect("seed parses") {
        b.add_fact(f).expect("seed fact ok");
    }
    b
}

fn seed_bytes() -> Vec<u8> {
    seed_builder().to_bytes().unwrap()
}

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("aions-engram-test-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d.join(name)
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn get64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// Recompute body + header SHA-256 so a test can reach the checks *behind* the checksums.
fn resign(b: &mut [u8]) {
    let body: [u8; 32] = Sha256::digest(&b[HEADER_LEN..]).into();
    b[104..136].copy_from_slice(&body);
    let head: [u8; 32] = Sha256::digest(&b[0..136]).into();
    b[136..168].copy_from_slice(&head);
}

fn top(store: &EngramStore, prompt: &str) -> Option<String> {
    store.lookup_prompt(prompt, 3).first().map(|h| h.key.to_string())
}

// ------------------------------------------------------------------------------------------------ format

#[test]
fn seed_builds_and_opens_via_safe_loader() {
    let p = tmp("seed.aeng");
    seed_builder().write(&p).unwrap();
    let s = EngramStore::open(&p).unwrap();
    let i = s.info();
    assert_eq!(i.n_facts, 122);
    assert!(i.n_entries > 300, "{i:?}");
    assert!(i.index_slots >= 2 * i.n_entries && i.index_slots.is_power_of_two());
    assert_eq!(i.hidden, 0);
    assert_eq!(i.header_sha256.len(), 64);
    let _ = std::fs::remove_file(&p);
}

#[test]
fn build_is_deterministic() {
    let a = seed_bytes();
    let b = seed_bytes();
    assert_eq!(a, b, "same seed -> byte-identical file");
}

#[test]
fn sections_are_64_byte_aligned() {
    let b = seed_bytes();
    for at in [40usize, 56, 72, 88] {
        assert_eq!(get64(&b, at) % 64, 0, "offset field at {at}");
    }
}

#[test]
fn rejects_bad_magic_short_and_header_tamper() {
    let good = seed_bytes();
    assert!(matches!(EngramStore::from_bytes(good[..100].to_vec()), Err(EngramError::TooShort(100))));
    let mut m = good.clone();
    m[0] = b'X';
    assert!(matches!(EngramStore::from_bytes(m), Err(EngramError::BadMagic)));
    // Any header field change without re-signing -> header checksum.
    let mut h = good.clone();
    put32(&mut h, 24, 999);
    assert!(matches!(EngramStore::from_bytes(h), Err(EngramError::HeaderChecksum)));
    let mut s = good.clone();
    s[140] ^= 0x01; // inside the stored header hash
    assert!(matches!(EngramStore::from_bytes(s), Err(EngramError::HeaderChecksum)));
}

#[test]
fn rejects_body_tamper() {
    let mut b = seed_bytes();
    let off_arena = get64(&b, 72) as usize;
    b[off_arena + 3] ^= 0x20; // one bit of fact text
    assert!(matches!(EngramStore::from_bytes(b), Err(EngramError::BodyChecksum)));
}

#[test]
fn rejects_version_padding_flags_even_when_resigned() {
    let good = seed_bytes();
    let mut v = good.clone();
    put32(&mut v, 4, 2);
    resign(&mut v);
    assert!(matches!(EngramStore::from_bytes(v), Err(EngramError::BadVersion(2))));
    let mut p = good.clone();
    p[180] = 1;
    resign(&mut p); // padding is outside the header hash range, but must be zero
    assert!(matches!(EngramStore::from_bytes(p), Err(EngramError::Corrupt(_))));
    let mut f = good.clone();
    put32(&mut f, 8, 0x80);
    resign(&mut f);
    assert!(matches!(EngramStore::from_bytes(f), Err(EngramError::Corrupt(_))));
}

#[test]
fn rejects_misaligned_and_out_of_bounds_sections() {
    let good = seed_bytes();
    let mut m = good.clone();
    put64(&mut m, 56, get64(&good, 56) + 8); // facts offset +8: not 64-aligned
    resign(&mut m);
    assert!(matches!(EngramStore::from_bytes(m), Err(EngramError::Misaligned("facts"))));
    let mut o = good.clone();
    put64(&mut o, 80, good.len() as u64); // arena length past EOF
    resign(&mut o);
    assert!(matches!(EngramStore::from_bytes(o), Err(EngramError::OutOfBounds("arena"))));
    let mut w = good.clone();
    put64(&mut w, 72, u64::MAX - 63); // offset overflow
    resign(&mut w);
    assert!(EngramStore::from_bytes(w).is_err());
    let mut t = good.clone();
    t.truncate(good.len() - 1); // truncated file: last section out of bounds
    assert!(EngramStore::from_bytes(t).is_err());
}

#[test]
fn rejects_corrupt_fact_and_index_records_even_when_resigned() {
    let good = seed_bytes();
    let off_facts = get64(&good, 56) as usize;
    let mut a = good.clone();
    put32(&mut a, off_facts + 4, u32::MAX / 2); // text_len beyond arena
    resign(&mut a);
    assert!(matches!(EngramStore::from_bytes(a), Err(EngramError::Corrupt(_))));
    let mut d = good.clone();
    a_domain(&mut d, off_facts);
    resign(&mut d);
    assert!(matches!(EngramStore::from_bytes(d), Err(EngramError::Corrupt(_))));
    // Index slot pointing at a missing fact.
    let off_index = get64(&good, 40) as usize;
    let mut x = good.clone();
    let slot = (0..).map(|s| off_index + s * 16).find(|&o| get64(&x, o) != 0).unwrap();
    put32(&mut x, slot + 8, 10_000);
    resign(&mut x);
    assert!(matches!(EngramStore::from_bytes(x), Err(EngramError::Corrupt(_))));
}

fn a_domain(b: &mut [u8], off_facts: usize) {
    b[off_facts + 16..off_facts + 18].copy_from_slice(&77u16.to_le_bytes());
}

// ------------------------------------------------------------------------------------------------ lookup

#[test]
fn phrase_bigram_trigram_hit_accuracy() {
    let s = EngramStore::from_bytes(seed_bytes()).unwrap();
    let cases = [
        // exact phrases (EN + PL, diacritics folded, punctuation/case ignored)
        ("When is the Self Assessment deadline this year?", "uk.tax.sa_deadlines"),
        ("What's my personal allowance for 2025/26", "uk.tax.personal_allowance"),
        ("Ile wynosi kwota wolna w UK?", "uk.tax.personal_allowance"),
        ("Do I need to register for VAT yet", "uk.tax.vat_threshold"),
        ("explain making tax digital for me", "uk.tax.mtd_itsa"),
        ("class 4 NI on £60,000 profit", "uk.tax.class4_ni"),
        ("Obudź MiMi proszę", "cli.mimi-wake"),
        ("how do I wake mimi up", "cli.mimi-wake"),
        ("mimi-sleep --force", "cli.mimi-sleep"),
        ("free the P40 for training tonight", "cli.mimi-sleep"),
        ("mimi-telegram send-file report.pdf", "cli.mimi-telegram"),
        ("run tri-doctor-gravi after deploy", "aions.doctor"),
        ("what does the darkstar header look like", "aions.rule.header"),
        ("is python on darkstar allowed", "aions.rule.languages"),
        ("who is Codex in the crew", "aions.crew.roles"),
        ("how does the neural socket b2 work", "aions.bielik.cortex"),
        // text-derived bi/tri-grams (no seeded phrase in the prompt)
        ("taxable turnover over £90,000 in a rolling 12 months", "uk.tax.vat_threshold"),
        ("£10 per day for up to 90 days", "uk.tax.late_penalty"),
        ("i128 integer pence arithmetic", "uk.tax.uk_tax_sim"),
        ("canonical isolated workspace with no workspace_exec", "aions.bielik.terminator"),
        ("annual exempt amount for gains", "uk.tax.cgt"),
    ];
    let mut fails = Vec::new();
    for (prompt, want) in cases {
        let got = top(&s, prompt);
        if got.as_deref() != Some(want) {
            fails.push(format!("{prompt:?}: want {want}, got {got:?}"));
        }
    }
    assert!(fails.is_empty(), "{} miss(es):\n{}", fails.len(), fails.join("\n"));
}

#[test]
fn unrelated_prompt_has_no_hits_and_max_hits_is_respected() {
    let s = EngramStore::from_bytes(seed_bytes()).unwrap();
    assert!(s.lookup_prompt("pizza recipe with mushrooms and basil", 5).is_empty());
    assert!(s.lookup_prompt("", 5).is_empty());
    assert!(s.lookup_prompt("self assessment deadline", 0).is_empty());
    let many = s.lookup_prompt("mimi wake mimi sleep mimi doctor mimi telegram mimi office", 2);
    assert_eq!(many.len(), 2);
}

#[test]
fn hits_are_deduplicated_ranked_and_deterministic() {
    let s = EngramStore::from_bytes(seed_bytes()).unwrap();
    let once = s.lookup_prompt("vat threshold", 10);
    let twice = s.lookup_prompt("vat threshold ... vat threshold, VAT THRESHOLD!", 10);
    assert_eq!(once[0].key, "uk.tax.vat_threshold");
    assert_eq!(once[0].score, twice[0].score, "a repeated key counts once");
    let mixed = s.lookup_prompt("self assessment deadline and payments on account and late filing penalty", 10);
    let mut keys: Vec<&str> = mixed.iter().map(|h| h.key).collect();
    let n = keys.len();
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), n, "one hit per fact");
    assert!(mixed.windows(2).all(|w| w[0].score > w[1].score || (w[0].score == w[1].score && w[0].fact_index < w[1].fact_index)));
    for _ in 0..50 {
        let again = s.lookup_prompt("self assessment deadline and payments on account and late filing penalty", 10);
        assert_eq!(again.iter().map(|h| (h.key, h.score)).collect::<Vec<_>>(), mixed.iter().map(|h| (h.key, h.score)).collect::<Vec<_>>());
    }
}

// ------------------------------------------------------------------------------------------------ residuals

#[test]
fn residual_slot_qwen36_hidden_roundtrip() {
    let hidden = QWEN36_HIDDEN as usize;
    let mut b = EngramBuilder::with_residuals(QWEN36_HIDDEN);
    let v: Vec<f32> = (0..hidden).map(|i| ((i as f32) * 0.122).sin() * 0.8).collect();
    b.add_fact(FactSpec {
        key: "vec.one".into(),
        domain: Domain::AionsArchitecture,
        text: "fact with a residual direction".into(),
        phrases: vec!["residual probe".into()],
        residual: Some(v.clone()),
    })
    .unwrap();
    b.add_fact(FactSpec { key: "vec.none".into(), domain: Domain::Other, text: "no vector here".into(), phrases: vec!["plain probe".into()], residual: None }).unwrap();
    // Wrong width / NaN / no slot are rejected.
    assert!(b.add_fact(FactSpec { key: "bad".into(), domain: Domain::Other, text: "x".into(), phrases: vec![], residual: Some(vec![0.0; 7]) }).is_err());
    assert!(b.add_fact(FactSpec { key: "nan".into(), domain: Domain::Other, text: "x".into(), phrases: vec![], residual: Some(vec![f32::NAN; hidden]) }).is_err());
    assert!(EngramBuilder::new().add_fact(FactSpec { key: "k".into(), domain: Domain::Other, text: "x".into(), phrases: vec![], residual: Some(vec![0.0; hidden]) }).is_err());

    let p = tmp("vec.aeng");
    b.write(&p).unwrap();
    let s = EngramStore::open(&p).unwrap();
    assert_eq!((s.info().hidden, s.info().rank, s.info().n_vectors), (hidden, 1, 1));
    let hit = &s.lookup_prompt("residual probe", 1)[0];
    let r = hit.residual.expect("residual present");
    assert_eq!(r.q.len(), hidden);
    let mut deq = vec![0f32; hidden];
    r.dequantize_into(&mut deq);
    let max_err = v.iter().zip(&deq).map(|(a, b)| (a - b).abs()).fold(0f32, f32::max);
    assert!(max_err <= r.scale * 0.5 + 1e-6, "max_err {max_err} scale {}", r.scale);
    let exact: f32 = v.iter().map(|x| x * x).sum();
    assert!((r.dot(&v) - exact).abs() / exact < 0.01);
    assert!(s.lookup_prompt("plain probe", 1)[0].residual.is_none());
    // vec section offset aligned too
    let bytes = std::fs::read(&p).unwrap();
    assert_eq!(get64(&bytes, 88) % 64, 0);
    let _ = std::fs::remove_file(&p);
}

#[test]
fn builder_rejects_bad_input() {
    let mut b = EngramBuilder::new();
    let f = |k: &str, p: &str| FactSpec { key: k.into(), domain: Domain::Other, text: "t".into(), phrases: vec![p.into()], residual: None };
    b.add_fact(f("a", "ok phrase")).unwrap();
    assert!(b.add_fact(f("a", "other")).is_err(), "duplicate key");
    assert!(b.add_fact(f("b", "one two three four five six seven eight nine")).is_err(), "phrase too long");
    assert!(b.add_fact(f("c", " ,.; ")).is_err(), "empty phrase");
    assert!(EngramBuilder::new().to_bytes().is_err(), "no facts");
    assert!(load_seed_jsonl("{\"key\":\"x\",\"domain\":\"mars\",\"text\":\"t\"}").is_err());
}

// ------------------------------------------------------------------------------------------------ latency

const BENCH_PROMPTS: &[&str] = &[
    "When is the Self Assessment deadline this year and what are the payments on account?",
    "MiMi, sprawdź proszę ile wynosi kwota wolna od podatku i jaki jest próg VAT w UK w tym roku podatkowym.",
    "Run mimi-sleep --force then free the P40 so Gravi can train the neural socket pack tonight.",
    "class 4 NI on £60,000 profit plus dividend tax on £8,000 and capital gains tax on shares",
    "who is codex in the crew and how does the asana handoff report work after a deploy with tri-doctor-gravi",
    "a completely unrelated prompt about cooking pasta with tomatoes, garlic and fresh basil leaves for dinner",
];

fn p99_us(s: &EngramStore, rounds: usize) -> (f64, f64) {
    let mut samples = Vec::with_capacity(rounds * BENCH_PROMPTS.len());
    for _ in 0..rounds {
        for p in BENCH_PROMPTS {
            let t = Instant::now();
            let h = s.lookup_prompt(p, 5);
            let dt = t.elapsed();
            std::hint::black_box(h);
            samples.push(dt.as_secs_f64() * 1e6);
        }
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    (samples[samples.len() / 2], samples[samples.len() * 99 / 100])
}

fn assert_latency(s: &EngramStore, label: &str) {
    for p in BENCH_PROMPTS {
        std::hint::black_box(s.lookup_prompt(p, 5)); // warm page cache
    }
    // Best of 3 rounds so one scheduler hiccup on a shared VM does not fail the suite.
    let (p50, p99) = (0..3).map(|_| p99_us(s, 400)).min_by(|a, b| a.1.partial_cmp(&b.1).unwrap()).unwrap();
    eprintln!("[engram latency] {label}: p50 {p50:.2} us, p99 {p99:.2} us");
    assert!(p99 < 50.0, "{label}: p99 {p99:.2} us >= 50 us (p50 {p50:.2})");
}

#[test]
fn lookup_latency_under_50us_seed_mmap() {
    let p = tmp("bench.aeng");
    seed_builder().write(&p).unwrap();
    let s = EngramStore::open(&p).unwrap();
    assert_latency(&s, "seed 122 facts (mmap)");
    let _ = std::fs::remove_file(&p);
}

#[test]
fn lookup_latency_under_50us_with_20k_facts() {
    let mut b = EngramBuilder::new();
    for f in load_seed_jsonl(SEED).unwrap() {
        b.add_fact(f).unwrap();
    }
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut word = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        format!("w{:05}", x % 50_000)
    };
    for i in 0..20_000 {
        let text = (0..12).map(|_| word()).collect::<Vec<_>>().join(" ");
        let phrase = (0..3).map(|_| word()).collect::<Vec<_>>().join(" ");
        b.add_fact(FactSpec { key: format!("syn.{i}"), domain: Domain::Other, text, phrases: vec![phrase], residual: None }).unwrap();
    }
    let p = tmp("bench20k.aeng");
    b.write(&p).unwrap();
    let s = EngramStore::open(&p).unwrap();
    assert_eq!(s.len(), 20_122);
    assert_eq!(top(&s, "When is the Self Assessment deadline this year?").as_deref(), Some("uk.tax.sa_deadlines"));
    assert_latency(&s, "20k facts (mmap)");
    let _ = std::fs::remove_file(&p);
}

// ------------------------------------------------------------------------------------------------ v1.1 hardening (Codex QC 1221272982545443)

fn vec_bytes() -> Vec<u8> {
    let hidden = QWEN36_HIDDEN as usize;
    let mut b = EngramBuilder::with_residuals(QWEN36_HIDDEN);
    let v: Vec<f32> = (0..hidden).map(|i| ((i as f32) * 0.11).cos()).collect();
    b.add_fact(FactSpec { key: "v.a".into(), domain: Domain::Other, text: "vector fact".into(), phrases: vec!["vector probe".into()], residual: Some(v) })
        .unwrap();
    b.to_bytes().unwrap()
}

fn expect_overflow_or_corrupt(r: Result<EngramStore, EngramError>, what: &str) {
    match r {
        Err(EngramError::Overflow(_)) | Err(EngramError::Corrupt(_)) | Err(EngramError::OutOfBounds(_)) | Err(EngramError::Misaligned(_)) => {}
        Err(e) => panic!("{what}: unexpected error {e}"),
        Ok(_) => panic!("{what}: hostile header accepted"),
    }
}

#[test]
fn hostile_header_dimensions_never_panic_or_overflow() {
    let base = vec_bytes();
    // (offset, value) patches on u32 header fields: hidden, rank, n_facts, n_entries, slots, n_vectors.
    let u32_cases: &[(usize, u32, &str)] = &[
        (12, u32::MAX, "hidden u32::MAX"),
        (12, 0x8000_0000, "hidden 2^31 (aligned, huge)"),
        (20, u32::MAX, "rank u32::MAX"),
        (24, u32::MAX, "n_facts u32::MAX"),
        (28, u32::MAX, "n_entries u32::MAX"),
        (32, 0x8000_0000, "slots 2^31"),
        (36, u32::MAX, "n_vectors u32::MAX"),
    ];
    for &(at, v, what) in u32_cases {
        let mut b = base.clone();
        put32(&mut b, at, v);
        resign(&mut b);
        expect_overflow_or_corrupt(EngramStore::from_bytes(b), what);
    }
    // Section offsets/lengths at u64::MAX and wrap-around pairs.
    for sec in [40usize, 56, 72, 88] {
        for (off, len, what) in [(u64::MAX, 8u64, "off MAX"), (192, u64::MAX, "len MAX"), (u64::MAX - 63, 128, "off+len wraps")] {
            let mut b = base.clone();
            put64(&mut b, sec, off);
            put64(&mut b, sec + 8, len);
            resign(&mut b);
            expect_overflow_or_corrupt(EngramStore::from_bytes(b), &format!("section@{sec} {what}"));
        }
    }
}

#[test]
fn aeng_v1_rejects_rank_two_and_rank_without_vectors() {
    let mut b = vec_bytes();
    put32(&mut b, 20, 2);
    resign(&mut b);
    match EngramStore::from_bytes(b) {
        Err(EngramError::Corrupt(m)) => assert!(m.contains("rank"), "{m}"),
        other => panic!("rank 2 accepted or wrong error: {:?}", other.err()),
    }
    let mut b = seed_bytes();
    put32(&mut b, 20, 1); // rank 1 but no vector flag
    resign(&mut b);
    assert!(matches!(EngramStore::from_bytes(b), Err(EngramError::Corrupt(_))));
    let mut b = vec_bytes();
    put32(&mut b, 20, 0); // vectors but rank 0
    resign(&mut b);
    assert!(matches!(EngramStore::from_bytes(b), Err(EngramError::Corrupt(_))));
}

#[test]
fn non_finite_or_negative_scales_are_rejected_at_load() {
    let base = vec_bytes();
    let off_vec = get64(&base, 88) as usize;
    assert!(EngramStore::from_bytes(base.clone()).is_ok());
    for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -1.0f32] {
        let mut b = base.clone();
        b[off_vec..off_vec + 4].copy_from_slice(&bad.to_le_bytes());
        resign(&mut b);
        match EngramStore::from_bytes(b) {
            Err(EngramError::Corrupt(m)) => assert!(m.contains("scale"), "{m}"),
            other => panic!("scale {bad} accepted or wrong error: {:?}", other.err()),
        }
    }
}

#[test]
fn expected_sha256_pins_the_whole_file_before_headers_are_trusted() {
    let p = tmp("pinned.aeng");
    let digest = seed_builder().write(&p).unwrap();
    let want: [u8; 32] = Sha256::digest(std::fs::read(&p).unwrap()).into();
    assert_eq!(digest, want, "write() returns the file digest");
    assert!(EngramStore::open_with_expected_sha256(&p, Some(digest)).is_ok());
    let mut wrong = digest;
    wrong[0] ^= 1;
    assert!(matches!(EngramStore::open_with_expected_sha256(&p, Some(wrong)), Err(EngramError::ExpectedDigest)));
    // A validly re-signed tampered file passes the in-file hashes but not the external pin.
    let mut b = std::fs::read(&p).unwrap();
    let off_arena = get64(&b, 72) as usize;
    b[off_arena] ^= 0x01;
    resign(&mut b);
    // (it may or may not still parse internally; the pin must reject it first)
    assert!(matches!(EngramStore::from_bytes_with_expected_sha256(b, Some(digest)), Err(EngramError::ExpectedDigest)));
    // Garbage that would fail header checks reports the pin failure, proving the pin is checked first.
    assert!(matches!(EngramStore::from_bytes_with_expected_sha256(vec![0u8; 8], Some(digest)), Err(EngramError::ExpectedDigest)));
}

#[test]
fn safe_loader_is_immune_to_later_truncation_and_rewrite() {
    let p = tmp("immune.aeng");
    seed_builder().write(&p).unwrap();
    let s = EngramStore::open(&p).unwrap();
    let before = top(&s, "personal allowance").expect("hit");
    std::fs::File::create(&p).unwrap(); // truncate to 0 bytes
    std::fs::write(&p, b"garbage").unwrap();
    assert_eq!(top(&s, "personal allowance").as_deref(), Some(before.as_str()));
    assert_eq!(s.info().n_facts, 122);
}

#[test]
fn unsafe_mmap_constructor_validates_identically() {
    let p = tmp("mmap.aeng");
    let digest = seed_builder().write(&p).unwrap();
    let f = std::fs::File::open(&p).unwrap();
    // SAFETY: test-private file in a per-process temp dir; nothing writes it while mapped.
    let s = unsafe { EngramStore::open_mmap_unchecked(&f, Some(digest)) }.unwrap();
    assert_eq!(s.info().n_facts, 122);
    let mut wrong = digest;
    wrong[31] ^= 0x80;
    // SAFETY: as above.
    assert!(matches!(unsafe { EngramStore::open_mmap_unchecked(&f, Some(wrong)) }, Err(EngramError::ExpectedDigest)));
}

#[test]
fn aligned_owned_buffer_keeps_residual_rows_aligned() {
    let s = EngramStore::from_bytes(vec_bytes()).unwrap();
    let hit = &s.lookup_prompt("vector probe", 1)[0];
    let r = hit.residual.expect("residual");
    assert_eq!(r.q.as_ptr() as usize % ALIGN, 0, "residual row must be 64-byte aligned in the owned buffer");
    assert!(r.scale.is_finite());
}

#[test]
fn concurrent_builders_to_one_directory_never_share_a_temp_file() {
    let dir = tmp("concurrent");
    std::fs::create_dir_all(&dir).unwrap();
    let threads: Vec<_> = (0..16)
        .map(|t| {
            let dir = dir.clone();
            std::thread::spawn(move || {
                let mut digests = Vec::new();
                for i in 0..8 {
                    let mut b = EngramBuilder::new();
                    b.add_fact(FactSpec {
                        key: format!("t{t}.f{i}"),
                        domain: Domain::Other,
                        text: format!("thread {t} build {i}"),
                        phrases: vec![format!("probe {t} {i}")],
                        residual: None,
                    })
                    .unwrap();
                    // Half the writers race on the SAME target, half on their own.
                    let target = if i % 2 == 0 { dir.join("shared.aeng") } else { dir.join(format!("own-{t}-{i}.aeng")) };
                    digests.push((target.clone(), b.write(&target).unwrap()));
                }
                digests
            })
        })
        .collect();
    let mut own = 0;
    for h in threads {
        for (target, digest) in h.join().unwrap() {
            if !target.ends_with("shared.aeng") {
                EngramStore::open_with_expected_sha256(&target, Some(digest)).unwrap();
                own += 1;
            }
        }
    }
    assert_eq!(own, 16 * 4);
    // The shared target is one complete, valid image (last rename wins, never torn).
    let s = EngramStore::open(dir.join("shared.aeng")).unwrap();
    assert_eq!(s.info().n_facts, 1);
    // No temp files are left behind.
    let leftovers: Vec<_> = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.contains(".tmp-")).collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn every_uk_tax_seed_fact_names_its_tax_year() {
    for f in load_seed_jsonl(SEED).unwrap() {
        if f.domain == Domain::UkTax {
            assert!(f.text.contains("2025/26"), "{} lacks the tax year", f.key);
        }
    }
}
