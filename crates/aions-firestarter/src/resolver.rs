// SPDX-License-Identifier: MIT

use crate::ir::{
    compute_plan_sha256, valid_id, DecisionGap, ExecutionPlan, ExecutionWave, GapKind, IrAction,
    IrStep, PlanVerdict,
};
use crate::symbols::{CbmsCodebook, CbmsRuleSymbol};
use crate::threads::ThreadGraph;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CompileInput {
    pub prompt: String,
    #[serde(default)]
    pub params: BTreeMap<String, Value>,
    #[serde(default)]
    pub force_symbols: Vec<String>,
    #[serde(default)]
    pub persist: bool,
}

fn ascii_fold_lower(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'ą' | 'Ą' => 'a',
            'ć' | 'Ć' => 'c',
            'ę' | 'Ę' => 'e',
            'ł' | 'Ł' => 'l',
            'ń' | 'Ń' => 'n',
            'ó' | 'Ó' => 'o',
            'ś' | 'Ś' => 's',
            'ź' | 'Ź' | 'ż' | 'Ż' => 'z',
            other => other.to_ascii_lowercase(),
        })
        .collect()
}

fn has_workflow_intent(folded: &str) -> bool {
    const HINTS: &[&str] = &[
        "vat", "invoice", "faktura", "wycena", "saas", "escrow", "milestone", "fsm", "anvil",
        "rust_anvil", "forge_contract", "spitfire", "foreman", "verifier", "inspector", "audyt",
        "audit", "fleet", "flota", "cbms", "status", "diagnostyka", "tle", "zweryfikuj", "stage",
        "zbuduj", "wykuj", "kompiluj", "plan",
    ];
    HINTS.iter().any(|h| folded.contains(h))
}

fn extract_bps_from_prompt(folded: &str) -> Option<i64> {
    let bytes = folded.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'%' {
            let mut start = i;
            while start > 0 && bytes[start - 1].is_ascii_digit() {
                start -= 1;
            }
            if start < i {
                if let Ok(pct) = folded[start..i].parse::<i64>() {
                    if (0..=100).contains(&pct) {
                        return Some(pct * 100);
                    }
                }
            }
        }
    }
    if let Some(pos) = folded.find("bps") {
        let prefix = folded[..pos].trim_end();
        let digits: String = prefix
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        if !digits.is_empty() {
            if let Ok(bps) = digits.parse::<i64>() {
                if (0..=10000).contains(&bps) {
                    return Some(bps);
                }
            }
        }
    }
    None
}

fn extract_contract_id_from_prompt(prompt: &str) -> Option<String> {
    for marker in ["contract_id=", "contract_id:", "contract="] {
        if let Some(idx) = prompt.find(marker) {
            let rest = prompt[idx + marker.len()..].trim_start();
            let tok: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect();
            if valid_id(&tok).is_ok() {
                return Some(tok);
            }
        }
    }
    None
}

fn substitute_string(s: &str, params: &BTreeMap<String, Value>) -> String {
    let mut out = s.to_string();
    for (k, v) in params {
        let rep = match v {
            Value::String(sv) => sv.clone(),
            Value::Number(nv) => nv.to_string(),
            Value::Bool(bv) => bv.to_string(),
            _ => continue,
        };
        out = out.replace(&format!("{{{k}}}"), &rep);
    }
    out
}

fn materialize_action(template: &IrAction, params: &BTreeMap<String, Value>) -> IrAction {
    match template {
        IrAction::SpitfireMatrix {
            matrix_id,
            module_id,
            params: base_params,
        } => {
            let mut merged = base_params.clone();
            for (k, v) in params {
                merged.insert(k.clone(), v.clone());
            }
            IrAction::SpitfireMatrix {
                matrix_id: substitute_string(matrix_id, params),
                module_id: substitute_string(module_id, params),
                params: merged,
            }
        }
        IrAction::SpitfireAnvil {
            contract_id,
            module_id,
        } => IrAction::SpitfireAnvil {
            contract_id: substitute_string(contract_id, params),
            module_id: substitute_string(module_id, params),
        },
        IrAction::SpitfireChamber {
            chamber,
            module_id,
            spec,
        } => IrAction::SpitfireChamber {
            chamber: chamber.clone(),
            module_id: substitute_string(module_id, params),
            spec: spec.clone(),
        },
        IrAction::RevolverFire {
            chambers,
            need,
            read_only,
        } => IrAction::RevolverFire {
            chambers: chambers.clone(),
            need: substitute_string(need, params),
            read_only: *read_only,
        },
        IrAction::DelegateSeat {
            target_role,
            reason,
        } => IrAction::DelegateSeat {
            target_role: target_role.clone(),
            reason: substitute_string(reason, params),
        },
    }
}

pub fn compile_plan(
    rules: &[CbmsRuleSymbol],
    book: &CbmsCodebook,
    graph: &ThreadGraph,
    input: &CompileInput,
) -> Result<ExecutionPlan, String> {
    let t0 = Instant::now();
    let rule_map: BTreeMap<String, &CbmsRuleSymbol> =
        rules.iter().map(|r| (r.symbol_id.clone(), r)).collect();

    let folded = ascii_fold_lower(&input.prompt);
    let mut selected: BTreeMap<String, u32> = BTreeMap::new();

    for sid in &input.force_symbols {
        let r = rule_map
            .get(sid)
            .ok_or_else(|| format!("ERR_FIRESTARTER_UNKNOWN_SYMBOL: '{sid}'"))?;
        selected.insert(r.symbol_id.clone(), r.priority);
    }

    if selected.is_empty() && has_workflow_intent(&folded) {
        for r in rules {
            let mut hits = 0u32;
            for trig in &r.triggers {
                let tf = ascii_fold_lower(trig);
                if !tf.is_empty() && folded.contains(&tf) {
                    hits += 1;
                }
            }
            if hits > 0 {
                selected.insert(r.symbol_id.clone(), r.priority.saturating_add(hits * 10));
            }
        }
    }

    let forced_set: BTreeSet<String> = input.force_symbols.iter().cloned().collect();
    let mut gaps: Vec<DecisionGap> = Vec::new();
    let mut withheld_groups: BTreeSet<String> = BTreeSet::new();
    let mut withheld: BTreeSet<String> = BTreeSet::new();
    let mut withheld_produced_facts: BTreeSet<String> = BTreeSet::new();

    // Phase 1: resolve exclusive_group on selected symbols BEFORE transitive closure.
    let mut pre_by_group: BTreeMap<String, Vec<(&CbmsRuleSymbol, u32)>> = BTreeMap::new();
    for (sid, sc) in &selected {
        let r = rule_map[sid];
        if let Some(grp) = &r.exclusive_group {
            pre_by_group.entry(grp.clone()).or_default().push((r, *sc));
        }
    }
    for (grp, mut members) in pre_by_group {
        if members.len() > 1 {
            members.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.symbol_id.cmp(&b.0.symbol_id)));
            let forced_cnt = members
                .iter()
                .filter(|(r, _)| forced_set.contains(&r.symbol_id))
                .count();
            if forced_cnt > 1 || members[0].1 == members[1].1 {
                let mut opts: Vec<String> = members.iter().map(|(r, _)| r.symbol_id.clone()).collect();
                opts.sort();
                gaps.push(DecisionGap {
                    gap_id: format!("gap_ambig_{grp}"),
                    symbol_id: opts[0].clone(),
                    kind: GapKind::AmbiguousBranch,
                    blocker_ref: Some(grp.clone()),
                    question_for_llm: format!("Multiple mutually exclusive rules matched group '{grp}'; choose one."),
                    options: opts,
                });
                withheld_groups.insert(grp.clone());
                for (r, _) in &members {
                    withheld.insert(r.symbol_id.clone());
                    for pf in &r.provides_facts {
                        withheld_produced_facts.insert(pf.clone());
                    }
                    selected.remove(&r.symbol_id);
                }
            } else {
                for (r, _) in &members[1..] {
                    selected.remove(&r.symbol_id);
                }
            }
        }
    }

    // Transitive closure over requires_symbols with cycle detection.
    let mut closure: BTreeSet<String> = selected.keys().cloned().collect();
    let mut stack: Vec<String> = closure.iter().cloned().collect();
    while let Some(cur) = stack.pop() {
        let r = rule_map
            .get(&cur)
            .ok_or_else(|| format!("ERR_FIRESTARTER_UNKNOWN_SYMBOL: '{cur}'"))?;
        for dep in &r.requires_symbols {
            if !rule_map.contains_key(dep) {
                return Err(format!("ERR_FIRESTARTER_MISSING_DEP_SYMBOL: '{dep}'"));
            }
            if closure.insert(dep.clone()) {
                stack.push(dep.clone());
            }
        }
    }

    // Phase 2: post-closure transitive exclusive_group conflict guard.
    let mut post_by_group: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for sid in &closure {
        if let Some(grp) = &rule_map[sid].exclusive_group {
            post_by_group.entry(grp.clone()).or_default().push(sid.clone());
        }
    }
    for (grp, mut members) in post_by_group {
        if members.len() > 1 {
            members.sort();
            withheld_groups.insert(grp.clone());
            if !gaps.iter().any(|g| g.kind == GapKind::AmbiguousBranch && g.blocker_ref.as_deref() == Some(&grp)) {
                gaps.push(DecisionGap {
                    gap_id: format!("gap_ambig_{grp}"),
                    symbol_id: members[0].clone(),
                    kind: GapKind::AmbiguousBranch,
                    blocker_ref: Some(grp.clone()),
                    question_for_llm: format!("Transitive dependencies pulled conflicting rules in group '{grp}'; choose one."),
                    options: members.clone(),
                });
            }
        }
    }
    for sid in &closure {
        let r = rule_map[sid];
        if let Some(grp) = &r.exclusive_group {
            if withheld_groups.contains(grp) {
                withheld.insert(sid.clone());
                for pf in &r.provides_facts {
                    withheld_produced_facts.insert(pf.clone());
                }
            }
        }
    }
    if !withheld.is_empty() || !withheld_produced_facts.is_empty() {
        let mut changed = true;
        while changed {
            changed = false;
            for sid in &closure {
                if withheld.contains(sid) {
                    continue;
                }
                let r = rule_map[sid];
                let dep_withheld = r.requires_symbols.iter().any(|d| withheld.contains(d));
                let fact_withheld = r.requires_facts.iter().any(|rf| {
                    !graph.facts.contains(rf)
                        && withheld_produced_facts.contains(rf)
                        && !closure.iter().any(|other| {
                            other != sid
                                && !withheld.contains(other)
                                && rule_map[other].provides_facts.contains(rf)
                        })
                });
                if dep_withheld || fact_withheld {
                    withheld.insert(sid.clone());
                    for pf in &r.provides_facts {
                        withheld_produced_facts.insert(pf.clone());
                    }
                    changed = true;
                }
            }
        }
        for w in &withheld {
            closure.remove(w);
            selected.remove(w);
        }
        // Recompute reachable closure from surviving selected symbols so orphaned deps of withheld branches are pruned.
        let mut reachable: BTreeSet<String> = selected.keys().cloned().collect();
        let mut rstack: Vec<String> = reachable.iter().cloned().collect();
        while let Some(cur) = rstack.pop() {
            if let Some(r) = rule_map.get(&cur) {
                for dep in &r.requires_symbols {
                    if closure.contains(dep) && reachable.insert(dep.clone()) {
                        rstack.push(dep.clone());
                    }
                }
            }
        }
        closure = reachable;
    }

    if closure.is_empty() {
        let schema = "aions.firestarter.ir.v1".to_string();
        let verdict = if gaps.is_empty() {
            PlanVerdict::NoMatchingSymbols
        } else {
            PlanVerdict::NeedsLlmDecision
        };
        let cbms_signature = "CBMS[∅]".to_string();
        let plan_sha256 = compute_plan_sha256(
            &schema,
            verdict,
            &cbms_signature,
            &[],
            &[],
            &[],
            &gaps,
        )?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        return Ok(ExecutionPlan {
            schema,
            plan_id: format!("fs-{}", &plan_sha256[..12]),
            plan_sha256,
            cbms_signature,
            created_ts_unix: now,
            compile_us: t0.elapsed().as_micros() as u64,
            verdict,
            active_symbols: Vec::new(),
            thread_summary: graph.summary(),
            waves: Vec::new(),
            steps: Vec::new(),
            decision_gaps: gaps,
        });
    }

    // Resolve parameters, thread readiness, and seat availability.
    let mut resolved_params_by_sym: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();
    for sid in &closure {
        let r = rule_map[sid];
        if let IrAction::RevolverFire { read_only, .. } = &r.action_template {
            if !read_only {
                return Err(format!("ERR_FIRESTARTER_WRITE_REVOLVER_FORBIDDEN: '{sid}'"));
            }
        }
        let mut pmap = BTreeMap::new();
        for rp in &r.required_params {
            if let Some(v) = input.params.get(&rp.name) {
                pmap.insert(rp.name.clone(), v.clone());
            } else if rp.extract_hint.as_deref() == Some("bps_or_pct") {
                if let Some(bps) = extract_bps_from_prompt(&folded) {
                    pmap.insert(rp.name.clone(), Value::from(bps));
                } else if let Some(def) = &rp.default {
                    pmap.insert(rp.name.clone(), def.clone());
                } else {
                    gaps.push(DecisionGap {
                        gap_id: format!("gap_param_{sid}_{}", rp.name),
                        symbol_id: sid.clone(),
                        kind: GapKind::MissingParam,
                        blocker_ref: Some(rp.name.clone()),
                        question_for_llm: format!("Provide parameter '{}' ({}) for '{}'.", rp.name, rp.kind, sid),
                        options: Vec::new(),
                    });
                }
            } else if rp.extract_hint.as_deref() == Some("contract_id") {
                if let Some(cid) = extract_contract_id_from_prompt(&input.prompt) {
                    pmap.insert(rp.name.clone(), Value::String(cid));
                } else if let Some(def) = &rp.default {
                    pmap.insert(rp.name.clone(), def.clone());
                } else {
                    gaps.push(DecisionGap {
                        gap_id: format!("gap_param_{sid}_{}", rp.name),
                        symbol_id: sid.clone(),
                        kind: GapKind::MissingParam,
                        blocker_ref: Some(rp.name.clone()),
                        question_for_llm: format!("Provide '{}' for RUST_ANVIL symbol '{}'.", rp.name, sid),
                        options: Vec::new(),
                    });
                }
            } else if let Some(def) = &rp.default {
                pmap.insert(rp.name.clone(), def.clone());
            } else {
                gaps.push(DecisionGap {
                    gap_id: format!("gap_param_{sid}_{}", rp.name),
                    symbol_id: sid.clone(),
                    kind: GapKind::MissingParam,
                    blocker_ref: Some(rp.name.clone()),
                    question_for_llm: format!("Provide parameter '{}' for '{}'.", rp.name, sid),
                    options: Vec::new(),
                });
            }
        }
        resolved_params_by_sym.insert(sid.clone(), pmap);

        for tid in &r.requires_threads_ready {
            if let Some((blocker_id, reason)) = graph.find_blocking_ancestor(tid) {
                gaps.push(DecisionGap {
                    gap_id: format!("gap_thread_{sid}_{tid}"),
                    symbol_id: sid.clone(),
                    kind: GapKind::BlockedThread,
                    blocker_ref: Some(blocker_id.clone()),
                    question_for_llm: format!("Thread '{tid}' is blocked by '{blocker_id}' ({reason}). Resolve blocker first."),
                    options: vec!["wait".to_string(), "escalate".to_string()],
                });
            }
        }
        for seat in &r.requires_seats_online {
            if graph.seats_online.get(seat).copied() == Some(false) {
                gaps.push(DecisionGap {
                    gap_id: format!("gap_seat_{sid}_{seat}"),
                    symbol_id: sid.clone(),
                    kind: GapKind::OfflineSeat,
                    blocker_ref: Some(seat.clone()),
                    question_for_llm: format!("Seat '{seat}' is offline; route elsewhere or queue."),
                    options: vec!["queue".to_string(), "reroute".to_string()],
                });
            }
        }
    }

    // Build DAG edges: requires_symbols + provides_facts -> requires_facts.
    let mut fact_producers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for sid in &closure {
        for f in &rule_map[sid].provides_facts {
            fact_producers.entry(f.clone()).or_default().push(sid.clone());
        }
    }

    let mut preds: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut succs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for sid in &closure {
        preds.insert(sid.clone(), BTreeSet::new());
        succs.insert(sid.clone(), BTreeSet::new());
    }
    for sid in &closure {
        let r = rule_map[sid];
        for dep in &r.requires_symbols {
            preds.get_mut(sid).unwrap().insert(dep.clone());
            succs.get_mut(dep).unwrap().insert(sid.clone());
        }
        for rf in &r.requires_facts {
            if graph.facts.contains(rf) {
                continue;
            }
            if let Some(prods) = fact_producers.get(rf) {
                for p in prods {
                    if p != sid {
                        preds.get_mut(sid).unwrap().insert(p.clone());
                        succs.get_mut(p).unwrap().insert(sid.clone());
                    }
                }
            }
        }
    }

    // Lexicographic Kahn's algorithm.
    let mut in_deg: BTreeMap<String, usize> =
        preds.iter().map(|(k, v)| (k.clone(), v.len())).collect();
    let mut frontier: BTreeSet<String> = in_deg
        .iter()
        .filter(|(_, &d)| d == 0)
        .map(|(k, _)| k.clone())
        .collect();
    let mut wave_of: BTreeMap<String, u32> = BTreeMap::new();
    let mut order: Vec<String> = Vec::with_capacity(closure.len());

    while let Some(u) = frontier.pop_first() {
        let w = preds[&u]
            .iter()
            .filter_map(|p| wave_of.get(p).map(|pw| pw + 1))
            .max()
            .unwrap_or(0);
        wave_of.insert(u.clone(), w);
        order.push(u.clone());
        for v in &succs[&u] {
            let d = in_deg.get_mut(v).unwrap();
            *d -= 1;
            if *d == 0 {
                frontier.insert(v.clone());
            }
        }
    }

    if order.len() != closure.len() {
        let stuck: Vec<String> = in_deg
            .into_iter()
            .filter(|(_, d)| *d > 0)
            .map(|(k, _)| k)
            .collect();
        return Err(format!("ERR_FIRESTARTER_DAG_CYCLE: {}", stuck.join(",")));
    }

    let mut wave_map: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    let mut steps: Vec<IrStep> = Vec::with_capacity(order.len());
    let mut sig_parts: Vec<String> = Vec::with_capacity(order.len());

    for (idx, sid) in order.iter().enumerate() {
        let r = rule_map[sid];
        let w = wave_of[sid];
        let step_id = format!("step_{:02}_{}", idx + 1, sid);
        let glyph = book.encode_roots(&r.es_roots);
        sig_parts.push(format!("{glyph}:{sid}"));
        wave_map.entry(w).or_default().push(step_id.clone());
        let pmap = &resolved_params_by_sym[sid];
        steps.push(IrStep {
            step_id,
            symbol_id: sid.clone(),
            cbms_glyph: glyph,
            wave: w,
            depends_on: preds[sid].iter().cloned().collect(),
            produces_facts: r.provides_facts.clone(),
            target_thread: r.target_thread.clone(),
            action: materialize_action(&r.action_template, pmap),
        });
    }

    let waves: Vec<ExecutionWave> = wave_map
        .into_iter()
        .map(|(wave, step_ids)| ExecutionWave {
            wave,
            parallel: step_ids.len() > 1,
            step_ids,
        })
        .collect();

    let verdict = if gaps.iter().any(|g| g.kind == GapKind::BlockedThread) {
        PlanVerdict::BlockedByThread
    } else if !gaps.is_empty() {
        PlanVerdict::NeedsLlmDecision
    } else {
        PlanVerdict::ReadyDeterministic
    };

    let active_symbols: Vec<String> = closure.into_iter().collect();
    let cbms_signature = format!("CBMS[{}]", sig_parts.join("->"));
    let schema = "aions.firestarter.ir.v1".to_string();
    let plan_sha256 = compute_plan_sha256(
        &schema,
        verdict,
        &cbms_signature,
        &active_symbols,
        &waves,
        &steps,
        &gaps,
    )?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut seen_groups: BTreeSet<String> = BTreeSet::new();
    for st in &steps {
        if let Some(grp) = &rule_map[&st.symbol_id].exclusive_group {
            if withheld_groups.contains(grp) || !seen_groups.insert(grp.clone()) {
                return Err(format!("ERR_FIRESTARTER_EXCLUSIVE_GROUP_CONFLICT: '{grp}'"));
            }
        }
    }

    Ok(ExecutionPlan {
        schema,
        plan_id: format!("fs-{}", &plan_sha256[..12]),
        plan_sha256,
        cbms_signature,
        created_ts_unix: now,
        compile_us: t0.elapsed().as_micros() as u64,
        verdict,
        active_symbols,
        thread_summary: graph.summary(),
        waves,
        steps,
        decision_gaps: gaps,
    })
}
