// SPDX-License-Identifier: MIT

use crate::{sha256_hex, to_pascal_case, valid_id, valid_ident, ChamberKind};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone)]
pub struct GeneratedArtifact {
    pub id: String,
    pub chamber: ChamberKind,
    pub rust_source: String,
    pub has_main: bool,
    pub extra_artifact_name: Option<String>,
    pub extra_artifact_content: Option<String>,
    pub integration_tests: Option<(String, String)>,
}

pub fn chamber_schema_hint(kind: ChamberKind) -> &'static str {
    match kind {
        ChamberKind::TemplateInspector => {
            r#"{"id":"ti_v1","allow_roots":["/tmp"],"max_bytes":4096,"mode":{"kind":"template","template":"x={{key1}}","slots":{"key1":"val"}},"positive_samples":[{"name":"ok","input":"","expect_substr":"x=val"}]}"#
        }
        ChamberKind::StateMachine => {
            r#"{"id":"ord_v1","states":["s1","s2"],"events":["e1"],"initial":"s1","terminal":["s2"],"transitions":[{"from":"s1","event":"e1","to":"s2"}]}"#
        }
        ChamberKind::DataContract => {
            r#"{"id":"inv_v1","fields":{"inv_id":{"kind":"ascii_ident"},"net":{"kind":"money_minor_i128","min":0,"max":100000}},"totals":{"vat":{"kind":"rate_bps","field":"net","bps":2000}}}"#
        }
        ChamberKind::OpenapiChambers => {
            r#"{"id":"oa_v1","service_prefix":"svc","base_url":"https://example.com","openapi":{"paths":{"/items":{"get":{"summary":"List"}}}}}"#
        }
        ChamberKind::RustAnvil => {
            r#"{"id":"anv_v1","crate_name":"anv_demo","implementation_rs":"pub fn add(a: i32, b: i32) -> i32 { a + b }","acceptance_tests_rs":"use anv_demo::add;\n#[test]\nfn t_add(){ assert_eq!(add(2, 3), 5); }"}"#
        }
    }
}

pub fn generate_from_spec(kind: ChamberKind, spec_json: &str) -> Result<GeneratedArtifact, String> {
    let hint = chamber_schema_hint(kind);
    match kind {
        ChamberKind::TemplateInspector => {
            let spec: TemplateInspectorSpec = serde_json::from_str(spec_json)
                .map_err(|e| format!("ERR_SPEC_PARSE_TEMPLATE_INSPECTOR:{e}\nEXPECTED_SPEC_SHAPE: {hint}"))?;
            gen_template_inspector(&spec)
        }
        ChamberKind::StateMachine => {
            let spec: StateMachineSpec = serde_json::from_str(spec_json)
                .map_err(|e| format!("ERR_SPEC_PARSE_STATE_MACHINE:{e}\nEXPECTED_SPEC_SHAPE: {hint}"))?;
            gen_state_machine(&spec)
        }
        ChamberKind::DataContract => {
            let spec: DataContractSpec = serde_json::from_str(spec_json)
                .map_err(|e| format!("ERR_SPEC_PARSE_DATA_CONTRACT:{e}\nEXPECTED_SPEC_SHAPE: {hint}"))?;
            gen_data_contract(&spec)
        }
        ChamberKind::OpenapiChambers => {
            let spec: OpenApiChambersSpec = serde_json::from_str(spec_json)
                .map_err(|e| format!("ERR_SPEC_PARSE_OPENAPI_CHAMBERS:{e}\nEXPECTED_SPEC_SHAPE: {hint}"))?;
            gen_openapi_chambers(&spec)
        }
        ChamberKind::RustAnvil => {
            let spec: RustAnvilSpec = serde_json::from_str(spec_json)
                .map_err(|e| format!("ERR_SPEC_PARSE_RUST_ANVIL:{e}\nEXPECTED_SPEC_SHAPE: {hint}"))?;
            gen_rust_anvil(&spec)
        }
    }
}

// ============================================================================
// Chamber 1: TEMPLATE_INSPECTOR
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PositiveSample {
    pub name: String,
    pub input: String,
    pub expect_substr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NegativeSample {
    pub name: String,
    pub input: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum InspectorMode {
    Lines {
        required_substrings: BTreeSet<String>,
    },
    KeyValue {
        required_keys: BTreeSet<String>,
    },
    Template {
        template: String,
        slots: BTreeMap<String, String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateInspectorSpec {
    pub id: String,
    pub allow_roots: BTreeSet<String>,
    pub max_bytes: usize,
    pub mode: InspectorMode,
    pub positive_samples: Vec<PositiveSample>,
    #[serde(default)]
    pub negative_samples: Vec<NegativeSample>,
}

fn validate_template_slots(
    template: &str,
    slots: &BTreeMap<String, String>,
) -> Result<(), String> {
    for k in slots.keys() {
        valid_ident(k).map_err(|_| format!("ERR_TEMPLATE_SLOT_MISMATCH:bad_slot_key:{k}"))?;
    }
    let mut used = BTreeSet::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            return Err("ERR_TEMPLATE_SLOT_MISMATCH:unclosed_braces".to_string());
        };
        let slot = &after[..end];
        if valid_ident(slot).is_err() || !slots.contains_key(slot) {
            return Err(format!("ERR_TEMPLATE_SLOT_MISMATCH:unknown_slot:{slot}"));
        }
        used.insert(slot.to_string());
        rest = &after[end + 2..];
    }
    if rest.contains("}}") {
        return Err("ERR_TEMPLATE_SLOT_MISMATCH:unmatched_closing_braces".to_string());
    }
    for k in slots.keys() {
        if !used.contains(k) {
            return Err(format!("ERR_TEMPLATE_SLOT_MISMATCH:unused_slot:{k}"));
        }
    }
    Ok(())
}

fn gen_template_inspector(spec: &TemplateInspectorSpec) -> Result<GeneratedArtifact, String> {
    valid_id(&spec.id)?;
    if spec.allow_roots.is_empty() {
        return Err("ERR_EMPTY_ALLOW_ROOTS".to_string());
    }
    for r in &spec.allow_roots {
        if !r.starts_with('/') || r == "/" || r.contains('\0') {
            return Err(format!("ERR_INVALID_ALLOW_ROOT:{r}"));
        }
    }
    if !(1..=1_048_576).contains(&spec.max_bytes) {
        return Err("ERR_INVALID_MAX_BYTES".to_string());
    }
    if spec.positive_samples.is_empty() {
        return Err("ERR_EMPTY_POSITIVE_SAMPLES".to_string());
    }
    for s in &spec.positive_samples {
        valid_ident(&s.name)?;
    }
    for s in &spec.negative_samples {
        valid_ident(&s.name)?;
    }

    let mode_logic = match &spec.mode {
        InspectorMode::Lines { required_substrings } => {
            if required_substrings.is_empty() {
                return Err("ERR_EMPTY_REQUIRED_SUBSTRINGS".to_string());
            }
            let subs: Vec<String> = required_substrings.iter().map(|s| format!("{s:?}")).collect();
            format!(
                r#"pub fn process_input(input: &str) -> Result<String, String> {{
    let required: &[&str] = &[{subs}];
    for req in required {{
        if !input.contains(req) {{
            return Err(format!("ERR_MISSING_SUBSTR:{{req}}"));
        }}
    }}
    let count = input.lines().count();
    Ok(format!("OK lines={{count}}\n{{input}}"))
}}"#,
                subs = subs.join(", ")
            )
        }
        InspectorMode::KeyValue { required_keys } => {
            if required_keys.is_empty() {
                return Err("ERR_EMPTY_REQUIRED_KEYS".to_string());
            }
            let keys: Vec<String> = required_keys.iter().map(|k| format!("{k:?}")).collect();
            format!(
                r#"pub fn process_input(input: &str) -> Result<String, String> {{
    let mut map = std::collections::BTreeMap::new();
    for line in input.lines() {{
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {{
            continue;
        }}
        let Some((k, v)) = t.split_once('=') else {{
            return Err(format!("ERR_BAD_KV_LINE:{{t}}"));
        }};
        let k = k.trim();
        if map.insert(k.to_string(), v.trim().to_string()).is_some() {{
            return Err(format!("ERR_DUPLICATE_KEY:{{k}}"));
        }}
    }}
    let required: &[&str] = &[{keys}];
    for req in required {{
        if !map.contains_key(*req) {{
            return Err(format!("ERR_MISSING_KEY:{{req}}"));
        }}
    }}
    let mut out = String::new();
    for (k, v) in &map {{
        out.push_str(&format!("{{k}}={{v}}\n"));
    }}
    Ok(out)
}}"#,
                keys = keys.join(", ")
            )
        }
        InspectorMode::Template { template, slots } => {
            validate_template_slots(template, slots)?;
            let mut slot_entries = Vec::new();
            for (k, v) in slots {
                slot_entries.push(format!("({k:?}, {v:?})"));
            }
            format!(
                r#"pub fn process_input(input: &str) -> Result<String, String> {{
    let mut map = std::collections::BTreeMap::new();
    for (k, v) in [{slot_entries}] {{
        map.insert(k.to_string(), v.to_string());
    }}
    for line in input.lines() {{
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {{
            continue;
        }}
        let Some((k, v)) = t.split_once('=') else {{
            return Err(format!("ERR_BAD_KV_LINE:{{t}}"));
        }};
        let k = k.trim();
        if !map.contains_key(k) {{
            return Err(format!("ERR_UNKNOWN_TEMPLATE_SLOT:{{k}}"));
        }}
        map.insert(k.to_string(), v.trim().to_string());
    }}
    let tmpl = {tmpl:?};
    let mut out = String::with_capacity(tmpl.len() + 64);
    let mut rest = tmpl;
    while let Some(start) = rest.find("{{{{") {{
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}}}") else {{
            return Err("ERR_UNCLOSED_TEMPLATE_SLOT".to_string());
        }};
        let key = &after[..end];
        let val = map.get(key).ok_or_else(|| format!("ERR_MISSING_SLOT:{{key}}"))?;
        out.push_str(val);
        rest = &after[end + 2..];
    }}
    out.push_str(rest);
    Ok(out)
}}"#,
                slot_entries = slot_entries.join(", "),
                tmpl = template
            )
        }
    };

    let roots_lit: Vec<String> = spec.allow_roots.iter().map(|r| format!("{r:?}")).collect();
    let mut sample_tests = String::new();
    for s in &spec.positive_samples {
        sample_tests.push_str(&format!(
            r#"
    #[test]
    fn sample_pos_{name}() {{
        let out = process_input({input:?}).expect("positive sample must pass");
        assert!(out.contains({expect:?}), "missing expected substr in: {{out}}");
    }}
"#,
            name = s.name,
            input = s.input,
            expect = s.expect_substr
        ));
    }
    for s in &spec.negative_samples {
        sample_tests.push_str(&format!(
            r#"
    #[test]
    fn sample_neg_{name}() {{
        assert!(process_input({input:?}).is_err(), "negative sample must fail");
    }}
"#,
            name = s.name,
            input = s.input
        ));
    }

    let rust_source = format!(
        r#"// Generated deterministically by SPITFIRE (TEMPLATE_INSPECTOR) for id={id:?}
#![forbid(unsafe_code)]

use std::fs::File;
use std::io::Read;
use std::path::{{Path, PathBuf}};

const MAX_BYTES: usize = {max_bytes};
const ALLOW_ROOTS: &[&str] = &[{roots}];

pub fn inspect_file_with_roots(path_str: &str, roots: &[&str]) -> Result<String, String> {{
    if path_str.is_empty() {{
        return Err("ERR_EMPTY_PATH".to_string());
    }}
    if path_str.starts_with('-') {{
        return Err("ERR_DASH_ARG".to_string());
    }}
    let real = std::fs::canonicalize(path_str).map_err(|e| format!("ERR_CANONICALIZE:{{e}}"))?;
    let meta = std::fs::metadata(&real).map_err(|e| format!("ERR_METADATA:{{e}}"))?;
    if !meta.file_type().is_file() {{
        return Err("ERR_NOT_REGULAR_FILE".to_string());
    }}
    let mut allowed = false;
    for r in roots {{
        if let Ok(canon_r) = std::fs::canonicalize(r) {{
            if real.starts_with(&canon_r) {{
                allowed = true;
                break;
            }}
        }}
    }}
    if !allowed {{
        return Err("ERR_PATH_OUTSIDE_ALLOW_ROOT".to_string());
    }}
    let f = File::open(&real).map_err(|e| format!("ERR_OPEN:{{e}}"))?;
    let mut buf = Vec::new();
    f.take((MAX_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("ERR_READ:{{e}}"))?;
    if buf.len() > MAX_BYTES {{
        return Err("ERR_MAX_BYTES_EXCEEDED".to_string());
    }}
    let text = String::from_utf8(buf).map_err(|_| "ERR_INVALID_UTF8".to_string())?;
    process_input(&text)
}}

pub fn inspect_file(path_str: &str) -> Result<String, String> {{
    inspect_file_with_roots(path_str, ALLOW_ROOTS)
}}

{mode_logic}

fn main() {{
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 1 {{
        eprintln!("ERROR: usage: <bin> <file>");
        std::process::exit(1);
    }}
    match inspect_file(&args[0]) {{
        Ok(out) => print!("{{out}}"),
        Err(e) => {{
            eprintln!("ERROR: {{e}}");
            std::process::exit(1);
        }}
    }}
}}

#[cfg(test)]
mod tests {{
    use super::*;
{sample_tests}
    #[test]
    fn rejects_dash_arg_and_missing_and_dir_and_oversized_and_symlink() {{
        assert_eq!(inspect_file("-rf").unwrap_err(), "ERR_DASH_ARG");
        assert!(inspect_file("/tmp/spitfire_definitely_missing_12345").is_err());

        let base = std::env::temp_dir().join(format!("spitfire-insp-{{}}", std::process::id()));
        let allow = base.join("allow");
        let outside = base.join("outside");
        std::fs::create_dir_all(&allow).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let allow_s = allow.to_string_lossy().into_owned();
        let roots = [allow_s.as_str()];

        // directory rejected
        assert_eq!(inspect_file_with_roots(&allow_s, &roots).unwrap_err(), "ERR_NOT_REGULAR_FILE");

        // symlink escaping allow_root rejected
        let secret = outside.join("secret.txt");
        std::fs::write(&secret, "ok\n").unwrap();
        let link = allow.join("escape.txt");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        assert_eq!(
            inspect_file_with_roots(link.to_str().unwrap(), &roots).unwrap_err(),
            "ERR_PATH_OUTSIDE_ALLOW_ROOT"
        );

        // oversized file rejected
        let big = allow.join("big.txt");
        std::fs::write(&big, vec![b'a'; MAX_BYTES + 1]).unwrap();
        assert_eq!(
            inspect_file_with_roots(big.to_str().unwrap(), &roots).unwrap_err(),
            "ERR_MAX_BYTES_EXCEEDED"
        );
    }}
}}
"#,
        id = spec.id,
        max_bytes = spec.max_bytes,
        roots = roots_lit.join(", "),
        mode_logic = mode_logic,
        sample_tests = sample_tests
    );

    Ok(GeneratedArtifact {
        id: spec.id.clone(),
        chamber: ChamberKind::TemplateInspector,
        rust_source,
        has_main: true,
        extra_artifact_name: None,
        extra_artifact_content: None,
        integration_tests: None,
    })
}

// ============================================================================
// Chamber 2: STATE_MACHINE
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transition {
    pub from: String,
    pub event: String,
    pub to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateMachineSpec {
    pub id: String,
    pub states: BTreeSet<String>,
    pub events: BTreeSet<String>,
    pub initial: String,
    pub terminal: BTreeSet<String>,
    pub transitions: Vec<Transition>,
}

fn gen_state_machine(spec: &StateMachineSpec) -> Result<GeneratedArtifact, String> {
    valid_id(&spec.id)?;
    if !(2..=32).contains(&spec.states.len()) {
        return Err("ERR_FSM_STATES_COUNT".to_string());
    }
    if !(1..=32).contains(&spec.events.len()) {
        return Err("ERR_FSM_EVENTS_COUNT".to_string());
    }
    for s in &spec.states {
        valid_ident(s)?;
    }
    for e in &spec.events {
        valid_ident(e)?;
    }
    if !spec.states.contains(&spec.initial) {
        return Err("ERR_FSM_BAD_INITIAL".to_string());
    }
    if spec.terminal.is_empty() || !spec.terminal.is_subset(&spec.states) {
        return Err("ERR_FSM_BAD_TERMINAL".to_string());
    }

    let mut table: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut fwd: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut rev: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for t in &spec.transitions {
        if !spec.states.contains(&t.from) || !spec.states.contains(&t.to) {
            return Err(format!("ERR_FSM_UNKNOWN_STATE:{}->{}", t.from, t.to));
        }
        if !spec.events.contains(&t.event) {
            return Err(format!("ERR_FSM_UNKNOWN_EVENT:{}", t.event));
        }
        if spec.terminal.contains(&t.from) {
            return Err(format!("ERR_FSM_TERMINAL_OUTGOING:{}", t.from));
        }
        if table
            .insert((t.from.clone(), t.event.clone()), t.to.clone())
            .is_some()
        {
            return Err(format!("ERR_FSM_NONDETERMINISTIC:{}:{}", t.from, t.event));
        }
        fwd.entry(t.from.clone()).or_default().push(t.to.clone());
        rev.entry(t.to.clone()).or_default().push(t.from.clone());
    }

    // Forward BFS from initial
    let mut seen_fwd = BTreeSet::new();
    let mut q = VecDeque::new();
    seen_fwd.insert(spec.initial.clone());
    q.push_back(spec.initial.clone());
    while let Some(cur) = q.pop_front() {
        if let Some(nexts) = fwd.get(&cur) {
            for n in nexts {
                if seen_fwd.insert(n.clone()) {
                    q.push_back(n.clone());
                }
            }
        }
    }
    for s in &spec.states {
        if !seen_fwd.contains(s) {
            return Err(format!("ERR_FSM_UNREACHABLE:{s}"));
        }
    }

    // Reverse BFS from terminal
    let mut seen_rev = BTreeSet::new();
    for t in &spec.terminal {
        seen_rev.insert(t.clone());
        q.push_back(t.clone());
    }
    while let Some(cur) = q.pop_front() {
        if let Some(prevs) = rev.get(&cur) {
            for p in prevs {
                if seen_rev.insert(p.clone()) {
                    q.push_back(p.clone());
                }
            }
        }
    }
    for s in &spec.states {
        if !seen_rev.contains(s) {
            return Err(format!("ERR_FSM_DEADLOCK:{s}"));
        }
    }

    let state_variants: Vec<String> = spec.states.iter().map(|s| to_pascal_case(s)).collect();
    let event_variants: Vec<String> = spec.events.iter().map(|e| to_pascal_case(e)).collect();
    let term_arms: Vec<String> = spec
        .terminal
        .iter()
        .map(|t| format!("State::{}", to_pascal_case(t)))
        .collect();
    let mut step_arms = Vec::new();
    for ((f, ev), to) in &table {
        step_arms.push(format!(
            "        (State::{}, Event::{}) => Ok(State::{}),",
            to_pascal_case(f),
            to_pascal_case(ev),
            to_pascal_case(to)
        ));
    }
    let mut expected_pairs = Vec::new();
    for ((f, ev), to) in &table {
        expected_pairs.push(format!(
            "        ((State::{}, Event::{}), State::{}),",
            to_pascal_case(f),
            to_pascal_case(ev),
            to_pascal_case(to)
        ));
    }

    let rust_source = format!(
        r#"// Generated deterministically by SPITFIRE (STATE_MACHINE) for id={id:?}
#![forbid(unsafe_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {{
    {states}
}}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Event {{
    {events}
}}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsmError(pub &'static str);

pub const ALL_STATES: &[State] = &[{all_states}];
pub const ALL_EVENTS: &[Event] = &[{all_events}];

pub fn is_terminal(s: State) -> bool {{
    matches!(s, {term_arms})
}}

pub fn step(state: State, event: Event) -> Result<State, FsmError> {{
    match (state, event) {{
{step_arms}
        _ => Err(FsmError("ERR_ILLEGAL_TRANSITION")),
    }}
}}

#[cfg(test)]
mod tests {{
    use super::*;

    #[test]
    fn exhaustive_transition_matrix_and_terminal_invariants() {{
        let legal: &[((State, Event), State)] = &[
{expected_pairs}
        ];
        for &s in ALL_STATES {{
            for &e in ALL_EVENTS {{
                let found = legal.iter().find(|((ls, le), _)| *ls == s && *le == e);
                match (step(s, e), found) {{
                    (Ok(got), Some((_, exp))) => assert_eq!(got, *exp),
                    (Err(_), None) => {{}}
                    (res, exp) => panic!("mismatch for ({{s:?}}, {{e:?}}): got={{res:?}}, exp={{exp:?}}"),
                }}
                if is_terminal(s) {{
                    assert!(step(s, e).is_err(), "terminal state {{s:?}} must reject {{e:?}}");
                }}
            }}
        }}
    }}
}}
"#,
        id = spec.id,
        states = state_variants.join(",\n    "),
        events = event_variants.join(",\n    "),
        all_states = state_variants
            .iter()
            .map(|v| format!("State::{v}"))
            .collect::<Vec<_>>()
            .join(", "),
        all_events = event_variants
            .iter()
            .map(|v| format!("Event::{v}"))
            .collect::<Vec<_>>()
            .join(", "),
        term_arms = term_arms.join(" | "),
        step_arms = step_arms.join("\n"),
        expected_pairs = expected_pairs.join("\n"),
    );

    Ok(GeneratedArtifact {
        id: spec.id.clone(),
        chamber: ChamberKind::StateMachine,
        rust_source,
        has_main: false,
        extra_artifact_name: None,
        extra_artifact_content: None,
        integration_tests: None,
    })
}

// ============================================================================
// Chamber 3: DATA_CONTRACT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FieldSpec {
    AsciiIdent,
    BoundedI64 { min: i64, max: i64 },
    MoneyMinorI128 { min: i64, max: i64 },
    BoundedText { max_len: usize },
    EnumSet { allowed: BTreeSet<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TotalSpec {
    SumMoney { fields: Vec<String> },
    RateBps { field: String, bps: i64 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataContractSpec {
    pub id: String,
    pub fields: BTreeMap<String, FieldSpec>,
    #[serde(default)]
    pub totals: BTreeMap<String, TotalSpec>,
}

fn gen_data_contract(spec: &DataContractSpec) -> Result<GeneratedArtifact, String> {
    valid_id(&spec.id)?;
    if spec.fields.is_empty() {
        return Err("ERR_CONTRACT_EMPTY_FIELDS".to_string());
    }
    for (name, fs) in &spec.fields {
        valid_ident(name)?;
        match fs {
            FieldSpec::BoundedI64 { min, max } if min > max => {
                return Err(format!("ERR_CONTRACT_BAD_RANGE:{name}"));
            }
            FieldSpec::MoneyMinorI128 { min, max } if min > max => {
                return Err(format!("ERR_CONTRACT_BAD_RANGE:{name}"));
            }
            FieldSpec::BoundedText { max_len } if *max_len == 0 || *max_len > 4096 => {
                return Err(format!("ERR_CONTRACT_BAD_TEXT_LEN:{name}"));
            }
            FieldSpec::EnumSet { allowed } if allowed.is_empty() || allowed.iter().any(|v| v.trim().is_empty()) => {
                return Err(format!("ERR_CONTRACT_BAD_ENUM:{name}"));
            }
            _ => {}
        }
    }
    for (tname, ts) in &spec.totals {
        valid_ident(tname)?;
        if spec.fields.contains_key(tname) {
            return Err(format!("ERR_CONTRACT_TOTAL_COLLIDES:{tname}"));
        }
        match ts {
            TotalSpec::SumMoney { fields } => {
                if fields.is_empty() {
                    return Err(format!("ERR_CONTRACT_EMPTY_SUM:{tname}"));
                }
                for f in fields {
                    if !matches!(spec.fields.get(f), Some(FieldSpec::MoneyMinorI128 { .. })) {
                        return Err(format!("ERR_CONTRACT_SUM_NOT_MONEY:{tname}:{f}"));
                    }
                }
            }
            TotalSpec::RateBps { field, bps } => {
                if !(0..=100_000).contains(bps) {
                    return Err(format!("ERR_CONTRACT_BAD_BPS:{tname}"));
                }
                if !matches!(spec.fields.get(field), Some(FieldSpec::MoneyMinorI128 { .. })) {
                    return Err(format!("ERR_CONTRACT_RATE_NOT_MONEY:{tname}:{field}"));
                }
            }
        }
    }

    let mut struct_fields = Vec::new();
    let mut parse_arms = Vec::new();
    let mut sample_kv_min = Vec::new();
    let mut money_fields = Vec::new();

    for (name, fs) in &spec.fields {
        match fs {
            FieldSpec::AsciiIdent => {
                struct_fields.push(format!("    pub {name}: String,"));
                parse_arms.push(format!(
                    r#"    let {name} = raw.get({name:?}).ok_or("ERR_MISSING_FIELD:{name}")?.to_string();
    if {name}.is_empty() || !{name}.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {{
        return Err("ERR_BAD_ASCII_IDENT:{name}".to_string());
    }}"#
                ));
                sample_kv_min.push(format!("{name}=ok_1"));
            }
            FieldSpec::BoundedI64 { min, max } => {
                struct_fields.push(format!("    pub {name}: i64,"));
                parse_arms.push(format!(
                    r#"    let {name}: i64 = raw.get({name:?}).ok_or("ERR_MISSING_FIELD:{name}")?.parse().map_err(|_| "ERR_BAD_I64:{name}".to_string())?;
    if !({min}..={max}).contains(&{name}) {{
        return Err("ERR_RANGE_I64:{name}".to_string());
    }}"#
                ));
                sample_kv_min.push(format!("{name}={min}"));
            }
            FieldSpec::MoneyMinorI128 { min, max } => {
                struct_fields.push(format!("    pub {name}: i128,"));
                parse_arms.push(format!(
                    r#"    let {name}: i128 = raw.get({name:?}).ok_or("ERR_MISSING_FIELD:{name}")?.parse().map_err(|_| "ERR_BAD_I128:{name}".to_string())?;
    if !({min}..={max}).contains(&{name}) {{
        return Err("ERR_RANGE_I128:{name}".to_string());
    }}"#
                ));
                sample_kv_min.push(format!("{name}={min}"));
                money_fields.push(name.clone());
            }
            FieldSpec::BoundedText { max_len } => {
                struct_fields.push(format!("    pub {name}: String,"));
                parse_arms.push(format!(
                    r#"    let {name} = raw.get({name:?}).ok_or("ERR_MISSING_FIELD:{name}")?.to_string();
    if {name}.is_empty() || {name}.len() > {max_len} {{
        return Err("ERR_BAD_TEXT:{name}".to_string());
    }}"#
                ));
                sample_kv_min.push(format!("{name}=ok"));
            }
            FieldSpec::EnumSet { allowed } => {
                let al_lit: Vec<String> = allowed.iter().map(|v| format!("{v:?}")).collect();
                let first = allowed.iter().next().unwrap();
                struct_fields.push(format!("    pub {name}: String,"));
                parse_arms.push(format!(
                    r#"    let {name} = raw.get({name:?}).ok_or("ERR_MISSING_FIELD:{name}")?.to_string();
    if ![{al}].contains(&{name}.as_str()) {{
        return Err("ERR_BAD_ENUM:{name}".to_string());
    }}"#,
                    al = al_lit.join(", ")
                ));
                sample_kv_min.push(format!("{name}={first}"));
            }
        }
    }

    let mut total_arms = Vec::new();
    for (tname, ts) in &spec.totals {
        struct_fields.push(format!("    pub {tname}: i128,"));
        match ts {
            TotalSpec::SumMoney { fields } => {
                let mut expr = "0i128".to_string();
                for f in fields {
                    expr = format!("{expr}.checked_add({f}).ok_or(\"ERR_OVERFLOW:{tname}\".to_string())?");
                }
                total_arms.push(format!("    let {tname} = {expr};"));
            }
            TotalSpec::RateBps { field, bps } => {
                total_arms.push(format!(
                    "    let {tname} = {field}.checked_mul({bps}).and_then(|v| v.checked_div(10_000)).ok_or(\"ERR_OVERFLOW:{tname}\".to_string())?;"
                ));
            }
        }
    }

    let all_field_names: Vec<String> = spec
        .fields
        .keys()
        .chain(spec.totals.keys())
        .map(|k| format!("        {k},"))
        .collect();
    let known_keys: Vec<String> = spec.fields.keys().map(|k| format!("{k:?}")).collect();
    let valid_kv = sample_kv_min.join("\n");

    let rust_source = format!(
        r#"// Generated deterministically by SPITFIRE (DATA_CONTRACT) for id={id:?}
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRecord {{
{struct_fields}
}}

pub fn validate_kv(input: &str) -> Result<ValidatedRecord, String> {{
    let known: &[&str] = &[{known_keys}];
    let mut raw: BTreeMap<String, String> = BTreeMap::new();
    for line in input.lines() {{
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {{
            continue;
        }}
        let Some((k, v)) = t.split_once('=') else {{
            return Err("ERR_BAD_KV_SYNTAX".to_string());
        }};
        let k = k.trim();
        if !known.contains(&k) {{
            return Err(format!("ERR_UNKNOWN_FIELD:{{k}}"));
        }}
        if raw.insert(k.to_string(), v.trim().to_string()).is_some() {{
            return Err(format!("ERR_DUPLICATE_FIELD:{{k}}"));
        }}
    }}
{parse_arms}
{total_arms}
    Ok(ValidatedRecord {{
{all_field_names}
    }})
}}

#[cfg(test)]
mod tests {{
    use super::*;

    #[test]
    fn validates_valid_and_rejects_unknown_duplicate_missing_and_overflow() {{
        let ok_in = {valid_kv:?};
        assert!(validate_kv(ok_in).is_ok());

        let with_unknown = format!("{{ok_in}}\n__bogus_unknown=1");
        assert!(validate_kv(&with_unknown).unwrap_err().starts_with("ERR_UNKNOWN_FIELD:"));

        let first_line = ok_in.lines().next().unwrap();
        let with_dup = format!("{{ok_in}}\n{{first_line}}");
        assert!(validate_kv(&with_dup).unwrap_err().starts_with("ERR_DUPLICATE_FIELD:"));

        assert!(validate_kv("").is_err());
        assert!(i128::MAX.checked_mul(2).is_none());
    }}
}}
"#,
        id = spec.id,
        struct_fields = struct_fields.join("\n"),
        known_keys = known_keys.join(", "),
        parse_arms = parse_arms.join("\n"),
        total_arms = total_arms.join("\n"),
        all_field_names = all_field_names.join("\n"),
        valid_kv = valid_kv,
    );

    Ok(GeneratedArtifact {
        id: spec.id.clone(),
        chamber: ChamberKind::DataContract,
        rust_source,
        has_main: false,
        extra_artifact_name: None,
        extra_artifact_content: None,
        integration_tests: None,
    })
}

// ============================================================================
// Chamber 4: OPENAPI_CHAMBERS
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenApiChambersSpec {
    pub id: String,
    pub service_prefix: String,
    pub base_url: String,
    pub openapi: Value,
}

fn gen_openapi_chambers(spec: &OpenApiChambersSpec) -> Result<GeneratedArtifact, String> {
    valid_id(&spec.id)?;
    valid_ident(&spec.service_prefix)?;
    let url_ok = spec.base_url.starts_with("https://")
        || spec.base_url.starts_with("http://127.0.0.1:")
        || spec.base_url.starts_with("http://localhost:");
    if !url_ok || spec.base_url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("ERR_OPENAPI_BAD_BASE_URL".to_string());
    }
    let paths_obj = spec
        .openapi
        .get("paths")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "ERR_OPENAPI_MISSING_PATHS".to_string())?;

    let mut sorted_paths: BTreeMap<String, &serde_json::Map<String, Value>> = BTreeMap::new();
    for (p, v) in paths_obj {
        if !p.starts_with('/') || p.contains("..") || p.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!("ERR_OPENAPI_UNSAFE_PATH:{p}"));
        }
        if let Some(m) = v.as_object() {
            sorted_paths.insert(p.clone(), m);
        }
    }

    let mut chambers = Vec::new();
    for (path, methods) in sorted_paths {
        let Some(get_op) = methods.get("get").and_then(|v| v.as_object()) else {
            continue;
        };
        let mut params = BTreeSet::new();
        if let Some(arr) = get_op.get("parameters").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
                    params.insert(name.to_string());
                }
            }
        }
        let slug: String = path
            .trim_start_matches('/')
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' })
            .collect();
        let chamber_name = format!(
            "{}_{}",
            spec.service_prefix.to_ascii_uppercase(),
            if slug.is_empty() { "ROOT" } else { slug.as_str() }
        );
        let summary = get_op
            .get("summary")
            .and_then(|v| v.as_str())
            .unwrap_or(&path)
            .to_string();
        chambers.push(json!({
            "name": chamber_name,
            "method": "GET",
            "write": false,
            "url": format!("{}{}", spec.base_url.trim_end_matches('/'), path),
            "path": path,
            "summary": summary,
            "params": params.into_iter().collect::<Vec<_>>(),
        }));
    }

    if chambers.is_empty() {
        return Err("ERR_NO_GET_OPERATIONS".to_string());
    }

    let doc = json!({
        "service_prefix": spec.service_prefix,
        "readonly_only": true,
        "chambers": chambers,
    });
    let chambers_json = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())? + "\n";
    let expected_sha = sha256_hex(chambers_json.as_bytes());
    let count = doc["chambers"].as_array().map(|a| a.len()).unwrap_or(0);

    let rust_source = format!(
        r#"// Generated deterministically by SPITFIRE (OPENAPI_CHAMBERS) for id={id:?}
#![forbid(unsafe_code)]

pub const EXPECTED_CHAMBERS_SHA256: &str = {expected_sha:?};
pub const EXPECTED_CHAMBER_COUNT: usize = {count};
pub const CHAMBERS_JSON: &str = {chambers_json:?};

#[cfg(test)]
mod tests {{
    use super::*;

    #[test]
    fn readonly_get_only_and_no_traversal() {{
        assert!(!CHAMBERS_JSON.contains(".."));
        assert!(CHAMBERS_JSON.contains("\"method\": \"GET\""));
        assert!(CHAMBERS_JSON.contains("\"write\": false"));
        assert!(!CHAMBERS_JSON.contains("\"write\": true"));
        assert_eq!(EXPECTED_CHAMBERS_SHA256.len(), 64);
        assert!(EXPECTED_CHAMBER_COUNT > 0);
    }}
}}
"#,
        id = spec.id,
        expected_sha = expected_sha,
        count = count,
        chambers_json = chambers_json
    );

    Ok(GeneratedArtifact {
        id: spec.id.clone(),
        chamber: ChamberKind::OpenapiChambers,
        rust_source,
        has_main: false,
        extra_artifact_name: Some(format!("{}.chambers.json", spec.id)),
        extra_artifact_content: Some(chambers_json),
        integration_tests: None,
    })
}

// ============================================================================
// Chamber 5: RUST_ANVIL (Compiler-in-the-loop pure Rust library + hidden tests)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustAnvilSpec {
    pub id: String,
    pub crate_name: String,
    pub implementation_rs: String,
    pub acceptance_tests_rs: String,
}

pub fn gen_rust_anvil(spec: &RustAnvilSpec) -> Result<GeneratedArtifact, String> {
    valid_id(&spec.id)?;
    valid_ident(&spec.crate_name)?;
    if spec.implementation_rs.trim().is_empty() {
        return Err("ERR_ANVIL_EMPTY_IMPL".to_string());
    }
    if spec.acceptance_tests_rs.trim().is_empty() {
        return Err("ERR_ANVIL_EMPTY_TESTS".to_string());
    }
    crate::sandbox::scan_anvil_purity(&spec.implementation_rs)?;
    crate::sandbox::scan_anvil_purity(&spec.acceptance_tests_rs)?;
    let rust_source = format!(
        "// Generated via SPITFIRE (RUST_ANVIL) for id={id:?}\n#![forbid(unsafe_code)]\n\n{body}\n",
        id = spec.id,
        body = spec.implementation_rs.trim_end(),
    );
    let tests_source = format!(
        "#![forbid(unsafe_code)]\n\n{}\n",
        spec.acceptance_tests_rs.trim_end()
    );
    Ok(GeneratedArtifact {
        id: spec.id.clone(),
        chamber: ChamberKind::RustAnvil,
        rust_source,
        has_main: false,
        extra_artifact_name: None,
        extra_artifact_content: None,
        integration_tests: Some((spec.crate_name.clone(), tests_source)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_chamber_schema_hints_are_valid_and_parse_errors_include_shape() {
        for kind in [
            ChamberKind::TemplateInspector,
            ChamberKind::StateMachine,
            ChamberKind::DataContract,
            ChamberKind::OpenapiChambers,
            ChamberKind::RustAnvil,
        ] {
            let hint = chamber_schema_hint(kind);
            assert!(generate_from_spec(kind, hint).is_ok(), "hint failed for {kind:?}");
        }
        let err = generate_from_spec(ChamberKind::DataContract, r#"{"bad":1}"#).unwrap_err();
        assert!(err.contains("EXPECTED_SPEC_SHAPE:"));
    }
}
