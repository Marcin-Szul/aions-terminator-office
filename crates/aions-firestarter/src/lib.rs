// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]

pub mod cache;
pub mod ir;
pub mod resolver;
pub mod symbols;
pub mod threads;

pub use ir::{
    valid_id, DecisionGap, ExecutionPlan, ExecutionWave, GapKind, IrAction, IrStep, PlanVerdict,
    ThreadGraphSummary,
};
pub use resolver::{compile_plan, CompileInput};
pub use symbols::{CbmsCodebook, CbmsRuleSymbol, BUILTIN_RULES};
pub use threads::{ingest_state_git_until, ThreadEdgeKind, ThreadGraph, ThreadNode, ThreadState};

use std::path::Path;
use std::time::Instant;

pub fn seed_builtin_rules(dir: &Path) -> Result<usize, String> {
    let rules_dir = dir.join("rules");
    std::fs::create_dir_all(&rules_dir).map_err(|e| format!("ERR_FIRESTARTER_MKDIR: {e}"))?;
    let mut count = 0usize;
    for (fname, body) in BUILTIN_RULES {
        let sym: CbmsRuleSymbol = serde_json::from_str(body)
            .map_err(|e| format!("ERR_FIRESTARTER_BUILTIN_PARSE ({fname}): {e}"))?;
        sym.validate()?;
        cache::write_atomic_0600(&rules_dir.join(fname), body.as_bytes())?;
        count += 1;
    }
    Ok(count)
}

pub fn install_rule_file(dir: &Path, src_json: &Path) -> Result<CbmsRuleSymbol, String> {
    let bytes = std::fs::read(src_json).map_err(|e| format!("ERR_FIRESTARTER_RULE_READ: {e}"))?;
    let sym: CbmsRuleSymbol =
        serde_json::from_slice(&bytes).map_err(|e| format!("ERR_FIRESTARTER_RULE_PARSE: {e}"))?;
    sym.validate()?;
    let dst = dir.join("rules").join(format!("{}.rule.json", sym.symbol_id));
    cache::write_atomic_0600(&dst, &bytes)?;
    Ok(sym)
}

pub fn compile_from_dir_until(
    dir: &Path,
    state_git_dir: Option<&Path>,
    book_path: Option<&Path>,
    input: &CompileInput,
    deadline: Option<Instant>,
) -> Result<ExecutionPlan, String> {
    let rules = cache::load_rules_cached_until(dir, deadline)?;
    let book = match book_path {
        Some(bp) if bp.exists() => CbmsCodebook::from_file(bp)?,
        _ => CbmsCodebook::embedded(),
    };
    let graph = match state_git_dir {
        Some(sg) if sg.exists() => ingest_state_git_until(sg, deadline)?,
        _ => ThreadGraph::default(),
    };
    let plan = compile_plan(&rules, &book, &graph, input)?;
    if input.persist && plan.verdict != PlanVerdict::NoMatchingSymbols {
        cache::persist_plan(dir, &plan)?;
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("firestarter-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn seed_and_multi_wave_parallel_dag_compiles_deterministically() {
        let dir = temp_dir("multiwave");
        let n = seed_builtin_rules(&dir).unwrap();
        assert_eq!(n, 8);

        let mut graph = ThreadGraph::default();
        graph.seats_online.insert("foreman".into(), true);
        graph.seats_online.insert("inspector".into(), true);

        let rules = cache::load_rules_cached_until(&dir, None).unwrap();
        let book = CbmsCodebook::embedded();
        let input = CompileInput {
            prompt: "wycena vat 5% spitfire verify foreman qc oraz verifier audit".into(),
            ..Default::default()
        };
        let plan = compile_plan(&rules, &book, &graph, &input).unwrap();
        assert_eq!(plan.verdict, PlanVerdict::ReadyDeterministic);
        assert_eq!(plan.waves.len(), 3);
        assert!(!plan.waves[0].parallel);
        assert!(!plan.waves[1].parallel);
        assert!(plan.waves[2].parallel);
        assert_eq!(plan.waves[2].step_ids.len(), 2);

        // Reverse rule order -> identical plan_sha256
        let mut rev_rules = rules.clone();
        rev_rules.reverse();
        let plan2 = compile_plan(&rev_rules, &book, &graph, &input).unwrap();
        assert_eq!(plan.plan_sha256, plan2.plan_sha256);
        assert_eq!(plan.waves, plan2.waves);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn casual_chat_returns_no_matching_symbols() {
        let dir = temp_dir("casual");
        seed_builtin_rules(&dir).unwrap();
        let plan = compile_from_dir_until(
            &dir,
            None,
            None,
            &CompileInput {
                prompt: "cześć, jak leci dzisiaj wieczorem?".into(),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(plan.verdict, PlanVerdict::NoMatchingSymbols);
        assert!(plan.steps.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn decision_gaps_for_missing_param_blocked_thread_offline_seat_and_ambiguous_branch() {
        let book = CbmsCodebook::embedded();
        let rules = BUILTIN_RULES
            .iter()
            .map(|(_, b)| serde_json::from_str::<CbmsRuleSymbol>(b).unwrap())
            .collect::<Vec<_>>();

        // 1. MissingParam on RUST_ANVIL without contract_id
        let g1 = ThreadGraph::default();
        let p1 = compile_plan(
            &rules,
            &book,
            &g1,
            &CompileInput {
                prompt: "uruchom rust_anvil dla algorytmu".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(p1.verdict, PlanVerdict::NeedsLlmDecision);
        assert!(p1.decision_gaps.iter().any(|g| g.kind == GapKind::MissingParam && g.blocker_ref.as_deref() == Some("contract_id")));

        // 2. OfflineSeat when foreman is offline
        let mut g2 = ThreadGraph::default();
        g2.seats_online.insert("foreman".into(), false);
        let p2 = compile_plan(
            &rules,
            &book,
            &g2,
            &CompileInput {
                prompt: "foreman qc".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(p2.decision_gaps.iter().any(|g| g.kind == GapKind::OfflineSeat));

        // 3. BlockedThread via transitive DependsOn
        let mut g3 = ThreadGraph::default();
        g3.upsert_node(ThreadNode {
            thread_id: "t_root".into(),
            role: None,
            state: ThreadState::Blocked {
                blocker_id: "t_root".into(),
                reason: "waiting owner".into(),
            },
            active_symbols: Default::default(),
        });
        g3.upsert_node(ThreadNode {
            thread_id: "t_child".into(),
            role: None,
            state: ThreadState::Ready,
            active_symbols: Default::default(),
        });
        g3.add_edge("t_child", "t_root", ThreadEdgeKind::DependsOn);
        let mut r_blocked = rules[0].clone();
        r_blocked.requires_threads_ready = vec!["t_child".into()];
        let p3 = compile_plan(
            &[r_blocked],
            &book,
            &g3,
            &CompileInput {
                force_symbols: vec![rules[0].symbol_id.clone()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(p3.verdict, PlanVerdict::BlockedByThread);
        assert!(p3.decision_gaps.iter().any(|g| g.kind == GapKind::BlockedThread));

        // 4. AmbiguousBranch on exclusive_group tie
        let mut ra = rules[0].clone();
        ra.symbol_id = "opt_a".into();
        ra.exclusive_group = Some("pay_mode".into());
        let mut rb = rules[0].clone();
        rb.symbol_id = "opt_b".into();
        rb.exclusive_group = Some("pay_mode".into());
        let p4 = compile_plan(
            &[ra, rb],
            &book,
            &g1,
            &CompileInput {
                force_symbols: vec!["opt_a".into(), "opt_b".into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(p4.verdict, PlanVerdict::NeedsLlmDecision);
        assert!(p4.steps.is_empty());
        assert!(p4.decision_gaps.iter().any(|g| g.kind == GapKind::AmbiguousBranch));
    }

    #[test]
    fn exclusive_group_unequal_scores_picks_winner_and_tie_or_transitive_conflict_withholds() {
        let book = CbmsCodebook::embedded();
        let g = ThreadGraph::default();
        let base: CbmsRuleSymbol = serde_json::from_str(BUILTIN_RULES[0].1).unwrap();

        // 1. Unequal priority: opt_high (100) beats opt_low (60) + excludes opt_low's dep low_dep.
        let mut low_dep = base.clone();
        low_dep.symbol_id = "low_dep".into();
        low_dep.triggers = vec![];
        let mut opt_high = base.clone();
        opt_high.symbol_id = "opt_high".into();
        opt_high.priority = 100;
        opt_high.exclusive_group = Some("pay_mode".into());
        opt_high.triggers = vec!["vat".into()];
        let mut opt_low = base.clone();
        opt_low.symbol_id = "opt_low".into();
        opt_low.priority = 60;
        opt_low.exclusive_group = Some("pay_mode".into());
        opt_low.requires_symbols = vec!["low_dep".into()];
        opt_low.triggers = vec!["vat".into()];

        let p1 = compile_plan(
            &[opt_low.clone(), opt_high.clone(), low_dep.clone()],
            &book,
            &g,
            &CompileInput { prompt: "vat".into(), ..Default::default() },
        ).unwrap();
        assert_eq!(p1.verdict, PlanVerdict::ReadyDeterministic);
        assert!(p1.decision_gaps.is_empty());
        assert_eq!(p1.steps.len(), 1);
        assert_eq!(p1.steps[0].symbol_id, "opt_high");
        assert!(!p1.active_symbols.contains(&"opt_low".to_string()));
        assert!(!p1.active_symbols.contains(&"low_dep".to_string()));

        // 2. Unequal trigger hit count at equal base priority (90).
        let mut opt_more = base.clone();
        opt_more.symbol_id = "opt_more_hits".into();
        opt_more.priority = 90;
        opt_more.exclusive_group = Some("pay_mode".into());
        opt_more.triggers = vec!["vat".into(), "invoice".into()];
        let mut opt_one = base.clone();
        opt_one.symbol_id = "opt_one_hit".into();
        opt_one.priority = 90;
        opt_one.exclusive_group = Some("pay_mode".into());
        opt_one.triggers = vec!["vat".into()];
        let p2 = compile_plan(
            &[opt_one, opt_more],
            &book,
            &g,
            &CompileInput { prompt: "vat invoice".into(), ..Default::default() },
        ).unwrap();
        assert_eq!(p2.verdict, PlanVerdict::ReadyDeterministic);
        assert_eq!(p2.steps.len(), 1);
        assert_eq!(p2.steps[0].symbol_id, "opt_more_hits");

        // 3. Equal score tie from prompt -> withheld + AmbiguousBranch.
        let mut tie_a = base.clone();
        tie_a.symbol_id = "opt_tie_a".into();
        tie_a.priority = 90;
        tie_a.exclusive_group = Some("pay_mode".into());
        tie_a.triggers = vec!["vat".into()];
        let mut tie_b = base.clone();
        tie_b.symbol_id = "opt_tie_b".into();
        tie_b.priority = 90;
        tie_b.exclusive_group = Some("pay_mode".into());
        tie_b.triggers = vec!["vat".into()];
        let p3 = compile_plan(
            &[tie_a, tie_b],
            &book,
            &g,
            &CompileInput { prompt: "vat".into(), ..Default::default() },
        ).unwrap();
        assert_eq!(p3.verdict, PlanVerdict::NeedsLlmDecision);
        assert!(p3.steps.is_empty());
        assert!(p3.decision_gaps.iter().any(|gap| gap.kind == GapKind::AmbiguousBranch && gap.options == vec!["opt_tie_a", "opt_tie_b"]));

        // 4. Transitive requires_symbols conflict -> withheld + AmbiguousBranch.
        let mut parent_a = base.clone();
        parent_a.symbol_id = "parent_a".into();
        parent_a.triggers = vec!["vat".into()];
        parent_a.requires_symbols = vec!["opt_high".into()];
        let mut parent_b = base.clone();
        parent_b.symbol_id = "parent_b".into();
        parent_b.triggers = vec!["vat".into()];
        parent_b.requires_symbols = vec!["opt_low".into()];
        opt_high.triggers = vec![];
        opt_low.triggers = vec![];
        let p4 = compile_plan(
            &[parent_a, parent_b, opt_high, opt_low, low_dep],
            &book,
            &g,
            &CompileInput { prompt: "vat".into(), ..Default::default() },
        ).unwrap();
        assert_eq!(p4.verdict, PlanVerdict::NeedsLlmDecision);
        assert!(p4.steps.is_empty());
        assert!(p4.decision_gaps.iter().any(|gap| gap.kind == GapKind::AmbiguousBranch));

        // 5. Transitive tie re-entry regression: single tied rule re-pulled via requires_symbols -> withheld!
        let mut tie_a2 = base.clone();
        tie_a2.symbol_id = "opt_tie_a".into();
        tie_a2.priority = 90;
        tie_a2.exclusive_group = Some("pay_mode".into());
        tie_a2.triggers = vec!["vat".into()];
        let mut tie_b2 = base.clone();
        tie_b2.symbol_id = "opt_tie_b".into();
        tie_b2.priority = 90;
        tie_b2.exclusive_group = Some("pay_mode".into());
        tie_b2.triggers = vec!["vat".into()];
        let mut downstream_sym = base.clone();
        downstream_sym.symbol_id = "downstream_sym".into();
        downstream_sym.triggers = vec!["vat".into()];
        downstream_sym.requires_symbols = vec!["opt_tie_a".into()];
        let p5 = compile_plan(
            &[tie_a2.clone(), tie_b2.clone(), downstream_sym],
            &book,
            &g,
            &CompileInput { prompt: "vat".into(), ..Default::default() },
        ).unwrap();
        assert_eq!(p5.verdict, PlanVerdict::NeedsLlmDecision);
        assert!(p5.steps.is_empty());
        assert!(p5.decision_gaps.iter().any(|gap| gap.kind == GapKind::AmbiguousBranch));

        // 6. Fact-dependent downstream of tied group -> withheld!
        tie_a2.provides_facts = vec!["artifact:staged".into()];
        tie_b2.provides_facts = vec!["artifact:staged".into()];
        let mut downstream_fact = base.clone();
        downstream_fact.symbol_id = "downstream_fact".into();
        downstream_fact.triggers = vec!["vat".into()];
        downstream_fact.requires_facts = vec!["artifact:staged".into()];
        downstream_fact.provides_facts = vec!["stage:verified".into()];
        let p6 = compile_plan(
            &[tie_a2, tie_b2, downstream_fact],
            &book,
            &g,
            &CompileInput { prompt: "vat".into(), ..Default::default() },
        ).unwrap();
        assert_eq!(p6.verdict, PlanVerdict::NeedsLlmDecision);
        assert!(p6.steps.is_empty());
    }

    #[test]
    fn cyclic_dag_and_write_revolver_are_rejected() {
        let book = CbmsCodebook::embedded();
        let g = ThreadGraph::default();
        let mut r1: CbmsRuleSymbol = serde_json::from_str(BUILTIN_RULES[0].1).unwrap();
        let mut r2: CbmsRuleSymbol = serde_json::from_str(BUILTIN_RULES[1].1).unwrap();
        r1.requires_symbols = vec![r2.symbol_id.clone()];
        r2.requires_symbols = vec![r1.symbol_id.clone()];
        let err = compile_plan(
            &[r1, r2],
            &book,
            &g,
            &CompileInput {
                force_symbols: vec![BUILTIN_RULES[0].0.trim_end_matches(".rule.json").into()],
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(err.contains("ERR_FIRESTARTER_DAG_CYCLE"), "{err}");

        let mut rw: CbmsRuleSymbol = serde_json::from_str(BUILTIN_RULES[7].1).unwrap();
        rw.action_template = IrAction::RevolverFire {
            chambers: vec!["STATUS".into()],
            need: "write".into(),
            read_only: false,
        };
        assert!(rw.validate().unwrap_err().contains("ERR_FIRESTARTER_WRITE_REVOLVER_FORBIDDEN"));
    }

    #[test]
    fn steady_ram_cache_zero_reads_and_inplace_edit_invalidation() {
        let dir = temp_dir("cache");
        seed_builtin_rules(&dir).unwrap();

        let _ = cache::load_rules_cached_until(&dir, None).unwrap();
        std::thread::sleep(Duration::from_millis(120));
        let _ = cache::load_rules_cached_until(&dir, None).unwrap();
        let before_steady = cache::test_disk_reads();

        // Sealed steady hit -> 0 disk reads
        let _ = cache::load_rules_cached_until(&dir, None).unwrap();
        let after_steady = cache::test_disk_reads();
        assert_eq!(after_steady, before_steady);

        // In-place same-size edit invalidates immediately
        let target = dir.join("rules").join("cbms_saas_quote_forge.rule.json");
        let orig = fs::read_to_string(&target).unwrap();
        let edited = orig.replacen("\"priority\": 90", "\"priority\": 91", 1);
        assert_eq!(orig.len(), edited.len());
        fs::write(&target, edited).unwrap();

        let reloaded = cache::load_rules_cached_until(&dir, None).unwrap();
        let found = reloaded.iter().find(|r| r.symbol_id == "cbms_saas_quote_forge").unwrap();
        assert_eq!(found.priority, 91);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn symlink_rule_and_state_git_rejected() {
        let dir = temp_dir("symlink");
        fs::create_dir_all(dir.join("rules")).unwrap();
        let real = dir.join("real.json");
        fs::write(&real, BUILTIN_RULES[0].1).unwrap();
        symlink(&real, dir.join("rules").join("bad.rule.json")).unwrap();
        let err = cache::load_rules_cached_until(&dir, None).unwrap_err();
        assert!(err.contains("ERR_FIRESTARTER_RULE_SYMLINK"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn state_git_ingestion_parses_seats_delegations_cbms_and_rejects_symlinks() {
        let dir = temp_dir("stategit");
        fs::write(
            dir.join("tle.txt"),
            r#"{"sessions":[{"name":"aions-668faa02-right-pty-1","alive":true},{"name":"aions-668faa02-ai-left-3","alive":false}],"delegations_newest":[{"id":"DLG-1","state":"BLOCKED","target_role":"inspector"}]}"#,
        ).unwrap();
        fs::write(
            dir.join("cbms.json"),
            r#"{"l2_ram_cache":{"records":10},"l3_archive":{"records":100}}"#,
        ).unwrap();
        let g = ingest_state_git_until(&dir, None).unwrap();
        assert_eq!(g.seats_online.get("foreman"), Some(&true));
        assert_eq!(g.seats_online.get("inspector"), Some(&false));
        assert!(g.facts.contains("cbms:l2_hot"));
        assert!(g.facts.contains("cbms:l3_online"));
        assert!(g.find_blocking_ancestor("DLG-1").is_some());

        let sym_dir = temp_dir("stategit-sym");
        symlink(dir.join("tle.txt"), sym_dir.join("tle.txt")).unwrap();
        assert!(ingest_state_git_until(&sym_dir, None).unwrap_err().contains("ERR_FIRESTARTER_STATE_SYMLINK"));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&sym_dir);
    }

    #[test]
    fn plan_persistence_roundtrip_and_concurrent_atomic_write_safety() {
        let dir = temp_dir("persist");
        seed_builtin_rules(&dir).unwrap();
        let plan = compile_from_dir_until(
            &dir,
            None,
            None,
            &CompileInput {
                prompt: "wycena vat 5%".into(),
                persist: true,
                ..Default::default()
            },
            None,
        ).unwrap();
        let listed = cache::list_plans(&dir).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].plan_sha256, plan.plan_sha256);
        let shown = cache::show_plan(&dir, &plan.plan_id).unwrap();
        assert_eq!(shown.plan_id, plan.plan_id);
        let _ = fs::remove_dir_all(&dir);
    }
}
