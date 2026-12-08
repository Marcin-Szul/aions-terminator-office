// darkstar-header-v1 | AUTHOR: Consigliere (Gravi, right-pty-1) | 2026-12-06 | Tool-call argument assembly, malformed-call sentinel, schema preflight, pseudo tool-call markup detection (MiMi tool reliability P0)
//
// Why this module exists (evidence: MiMi session 2026-12-05, messages 1123-1127):
//   * `InferenceOperation` used `serde_json::from_str(&args_raw).unwrap_or(Value::Null)`, so a tool call whose
//     arguments were cut off at the 4096-token output limit (or were otherwise malformed) silently became
//     `arguments: null` and was dispatched anyway. The tool then answered `ERR_ARG: name is required`, the model
//     repeated the identical call, and every attempt burned ~150 s.
//   * `finish_reason` was never read from the stream, so `length` exhaustion was invisible.
//
// Rules implemented here:
//   1. Never convert malformed arguments into `null`. A call that cannot be assembled into a JSON *object* becomes
//      a "malformed call" (a sentinel object). The tool dispatcher must refuse to run it.
//   2. Required arguments are validated against the tool's own JSON schema BEFORE dispatch.
//   3. `ERR_ARG*` results are non-retryable as written; retries are bounded per tool per turn.
//   4. XML-like pseudo tool calls in assistant TEXT are data, never executed; they are flagged.
use serde_json::{json, Value};

/// Key of the sentinel object that replaces arguments that could not be assembled.
pub const MALFORMED_KEY: &str = "__aions_malformed_tool_call";

pub const ERR_ARG_TRUNCATED: &str = "ERR_ARG_TRUNCATED";
pub const ERR_ARG_JSON: &str = "ERR_ARG_JSON";
pub const ERR_ARG_NOT_OBJECT: &str = "ERR_ARG_NOT_OBJECT";
pub const ERR_ARG_REPEATED: &str = "ERR_ARG_REPEATED";
pub const ERR_ARG_RETRY_BUDGET: &str = "ERR_ARG_RETRY_BUDGET";

/// After this many argument errors for the same tool in one turn the tool is refused until the owner speaks again.
pub const MAX_ARG_ERRORS_PER_TOOL_PER_TURN: usize = 3;

/// Details of a call whose arguments could not be assembled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MalformedCall {
    pub code: String,
    pub detail: String,
    pub raw_len: usize,
    pub finish_reason: Option<String>,
}

fn kind_of(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn malformed(code: &str, detail: String, raw_len: usize, finish_reason: Option<&str>) -> Value {
    json!({
        MALFORMED_KEY: {
            "code": code,
            "detail": detail,
            "raw_len": raw_len,
            "finish_reason": finish_reason,
        }
    })
}

/// Assemble the streamed `arguments` text of one tool call.
///
/// * empty / whitespace-only text is a call with no arguments: `{}` (schema preflight then reports what is missing)
/// * a JSON object is returned as is
/// * anything else (truncated JSON, garbage, `null`, arrays, strings) becomes the malformed sentinel
pub fn assemble_arguments(raw: &str, finish_reason: Option<&str>) -> Value {
    let t = raw.trim();
    if t.is_empty() {
        // An EMPTY argument stream is a legitimate no-argument call ONLY if the model finished normally. If it hit the
        // output limit the arguments never arrived (independent reviewer finding): never run a tool on that.
        if finish_reason == Some("length") {
            return malformed(ERR_ARG_TRUNCATED, "the arguments never arrived (output limit reached)".into(), raw.len(), finish_reason);
        }
        return json!({});
    }
    match serde_json::from_str::<Value>(t) {
        Ok(v @ Value::Object(_)) => v,
        Ok(other) => malformed(
            ERR_ARG_NOT_OBJECT,
            format!("tool arguments must be a JSON object, got {}", kind_of(&other)),
            raw.len(),
            finish_reason,
        ),
        Err(e) => {
            let truncated = finish_reason == Some("length") || e.is_eof();
            let code = if truncated { ERR_ARG_TRUNCATED } else { ERR_ARG_JSON };
            malformed(code, format!("{e}"), raw.len(), finish_reason)
        }
    }
}

/// `Some` when `args` is the malformed-call sentinel produced by [`assemble_arguments`].
pub fn malformed_call(args: &Value) -> Option<MalformedCall> {
    let m = args.as_object()?.get(MALFORMED_KEY)?;
    Some(MalformedCall {
        code: m.get("code").and_then(Value::as_str).unwrap_or(ERR_ARG_JSON).to_string(),
        detail: m.get("detail").and_then(Value::as_str).unwrap_or("").to_string(),
        raw_len: m.get("raw_len").and_then(Value::as_u64).unwrap_or(0) as usize,
        finish_reason: m.get("finish_reason").and_then(Value::as_str).map(String::from),
    })
}

/// What goes back to the model on the wire: the sentinel is never echoed as if it were real arguments.
pub fn arguments_for_wire(args: &Value) -> String {
    if malformed_call(args).is_some() {
        "{}".to_string()
    } else {
        args.to_string()
    }
}

/// Actionable, non-retryable error text for a malformed call. `chunk_hint` is tool-specific advice.
pub fn malformed_error_text(tool: &str, m: &MalformedCall, chunk_hint: Option<&str>) -> String {
    let why = match m.code.as_str() {
        ERR_ARG_TRUNCATED => format!(
            "your call was cut off before the arguments were complete (finish_reason={}, {} bytes received). \
             The tool was NOT run.",
            m.finish_reason.as_deref().unwrap_or("unknown"),
            m.raw_len
        ),
        ERR_ARG_NOT_OBJECT => format!("{} The tool was NOT run.", m.detail),
        _ => format!("the arguments were not valid JSON ({}). The tool was NOT run.", m.detail),
    };
    let hint = chunk_hint
        .map(|h| format!(" {h}"))
        .unwrap_or_else(|| " Send a complete call with shorter arguments.".to_string());
    format!(
        "{code}: {tool}: {why} Do NOT repeat the same call unchanged — it will fail the same way.{hint}",
        code = m.code
    )
}

fn type_ok(expected: &Value, v: &Value) -> bool {
    let one = |t: &str| match t {
        "string" => v.is_string(),
        "boolean" => v.is_boolean(),
        "integer" => v.is_i64() || v.is_u64() || v.as_f64().map(|f| f.fract() == 0.0).unwrap_or(false),
        "number" => v.is_number(),
        "array" => v.is_array(),
        "object" => v.is_object(),
        "null" => v.is_null(),
        _ => true,
    };
    match expected {
        Value::String(t) => one(t),
        Value::Array(ts) => ts.iter().filter_map(Value::as_str).any(one),
        _ => true,
    }
}

/// Validate `args` against the tool's JSON schema (`required` presence + declared primitive types).
/// Unknown properties are tolerated (we are never stricter than the upstream tool about extras).
pub fn validate_against_schema(tool: &str, args: &Value, schema: &Value) -> Result<(), String> {
    let Some(obj) = args.as_object() else {
        return Err(format!(
            "ERR_ARG: {tool}: arguments must be a JSON object, got {}. Send a complete call.",
            kind_of(args)
        ));
    };
    let mut missing: Vec<&str> = Vec::new();
    if let Some(req) = schema.get("required").and_then(Value::as_array) {
        for k in req.iter().filter_map(Value::as_str) {
            match obj.get(k) {
                None | Some(Value::Null) => missing.push(k),
                Some(_) => {}
            }
        }
    }
    if !missing.is_empty() {
        return Err(format!(
            "ERR_ARG: {tool}: missing required argument(s): {}. Provide every required argument in ONE complete call; \
             do not repeat this call unchanged.",
            missing.join(", ")
        ));
    }
    if let Some(props) = schema.get("properties").and_then(Value::as_object) {
        let mut bad: Vec<String> = Vec::new();
        for (k, v) in obj {
            if let Some(t) = props.get(k).and_then(|p| p.get("type")) {
                if !type_ok(t, v) {
                    bad.push(format!("'{k}' must be {} (got {})", t_name(t), kind_of(v)));
                }
            }
        }
        if !bad.is_empty() {
            return Err(format!("ERR_ARG: {tool}: {}. Fix the argument types and call again.", bad.join("; ")));
        }
    }
    Ok(())
}

fn t_name(t: &Value) -> String {
    match t {
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("|"),
        _ => "valid".into(),
    }
}

/// Assistant TEXT that looks like a pseudo tool call (XML-like markup). It is never executed.
pub fn contains_pseudo_tool_markup(text: &str) -> bool {
    const MARKERS: &[&str] = &[
        "<tool_call>",
        "</tool_call>",
        "<tool_call ",
        "<function=",
        "<function_call>",
        "<invoke ",
        "<|tool_call|>",
        "<tool_use>",
    ];
    let low = text.to_ascii_lowercase();
    MARKERS.iter().any(|m| low.contains(m))
}

/// Remove XML-like pseudo-tool-call blocks (closed or unclosed trailing) from assistant text
/// when tools are disabled (e.g. tool-budget / loop-abort wrap-up).
pub fn strip_pseudo_tool_markup(text: &str) -> String {
    let mut out = text.to_string();
    for (open, close) in [
        ("<tool_call>", "</tool_call>"),
        ("<tool_call ", "</tool_call>"),
        ("<function_call>", "</function_call>"),
        ("<tool_use>", "</tool_use>"),
    ] {
        loop {
            let low = out.to_ascii_lowercase();
            let Some(start) = low.find(open) else { break };
            if let Some(rel_end) = low[start..].find(close) {
                let end = start + rel_end + close.len();
                out.replace_range(start..end, "");
            } else {
                out.truncate(start);
                break;
            }
        }
    }
    // Also strip any standalone `<function=...` / `<invoke ...` / `<|tool_call|>` blocks to EOF.
    for marker in ["<function=", "<invoke ", "<|tool_call|>"] {
        let low = out.to_ascii_lowercase();
        if let Some(start) = low.find(marker) {
            out.truncate(start);
        }
    }
    // Strip any stray leftover closing tags.
    for close in ["</tool_call>", "</function_call>", "</tool_use>", "</function>", "</invoke>"] {
        loop {
            let low = out.to_ascii_lowercase();
            let Some(start) = low.find(close) else { break };
            out.replace_range(start..start + close.len(), "");
        }
    }
    out.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_object_is_kept_verbatim() {
        let v = assemble_arguments(r#"{"name":"a","text":"b","append":true}"#, Some("tool_calls"));
        assert_eq!(v, json!({"name":"a","text":"b","append":true}));
        assert!(malformed_call(&v).is_none());
    }

    #[test]
    fn empty_arguments_are_an_empty_object_never_null() {
        for raw in ["", "   ", "\n"] {
            assert_eq!(assemble_arguments(raw, None), json!({}));
        }
    }

    #[test]
    fn empty_arguments_cut_by_the_output_limit_are_truncated_not_a_zero_arg_call() {
        let m = malformed_call(&assemble_arguments("", Some("length"))).expect("must be malformed");
        assert_eq!(m.code, ERR_ARG_TRUNCATED);
        assert_eq!(assemble_arguments("", Some("tool_calls")), json!({}), "a normal finish keeps the zero-arg call");
        assert_eq!(assemble_arguments("  ", None), json!({}));
    }

    #[test]
    fn null_literal_is_malformed_not_dispatched_as_null() {
        let v = assemble_arguments("null", None);
        let m = malformed_call(&v).expect("null must be malformed");
        assert_eq!(m.code, ERR_ARG_NOT_OBJECT);
    }

    #[test]
    fn non_object_json_is_malformed() {
        for raw in ["[1,2]", "\"text\"", "42", "true"] {
            let m = malformed_call(&assemble_arguments(raw, None)).unwrap_or_else(|| panic!("{raw} must be malformed"));
            assert_eq!(m.code, ERR_ARG_NOT_OBJECT, "{raw}");
        }
    }

    #[test]
    fn partial_json_is_truncated_even_without_finish_reason() {
        let m = malformed_call(&assemble_arguments(r#"{"name":"x","text":"abc"#, Some("stop"))).unwrap();
        assert_eq!(m.code, ERR_ARG_TRUNCATED);
        assert!(m.raw_len > 0);
    }

    #[test]
    fn finish_reason_length_marks_broken_json_as_truncated() {
        let m = malformed_call(&assemble_arguments(r#"{"name":"x","text":"abc"#, Some("length"))).unwrap();
        assert_eq!(m.code, ERR_ARG_TRUNCATED);
        assert_eq!(m.finish_reason.as_deref(), Some("length"));
    }

    #[test]
    fn garbage_json_is_json_error_not_truncation() {
        let m = malformed_call(&assemble_arguments(r#"{"name":x}"#, Some("stop"))).unwrap();
        assert_eq!(m.code, ERR_ARG_JSON);
    }

    #[test]
    fn sentinel_is_never_sent_back_to_the_model_as_arguments() {
        let v = assemble_arguments(r#"{"text":"cut"#, Some("length"));
        assert_eq!(arguments_for_wire(&v), "{}");
        assert_eq!(arguments_for_wire(&json!({"a":1})), r#"{"a":1}"#);
    }

    fn note_schema() -> Value {
        json!({"type":"object","properties":{"name":{"type":"string"},"text":{"type":"string"},"append":{"type":"boolean"}},"required":["name","text"]})
    }

    #[test]
    fn schema_preflight_reports_missing_required() {
        let e = validate_against_schema("note_write", &json!({}), &note_schema()).unwrap_err();
        assert!(e.starts_with("ERR_ARG: note_write: missing required argument(s): name, text"), "{e}");
        let e = validate_against_schema("note_write", &json!({"name":"a"}), &note_schema()).unwrap_err();
        assert!(e.contains("text") && !e.contains("name,"), "{e}");
        let e = validate_against_schema("note_write", &json!({"name":null,"text":"x"}), &note_schema()).unwrap_err();
        assert!(e.contains("name"), "null counts as missing: {e}");
    }

    #[test]
    fn schema_preflight_checks_declared_types_and_tolerates_extras() {
        assert!(validate_against_schema("n", &json!({"name":"a","text":"b","extra":1}), &note_schema()).is_ok());
        let e = validate_against_schema("n", &json!({"name":"a","text":"b","append":"yes"}), &note_schema()).unwrap_err();
        assert!(e.contains("'append' must be boolean (got string)"), "{e}");
    }

    #[test]
    fn schema_preflight_rejects_non_object() {
        let e = validate_against_schema("n", &Value::Null, &note_schema()).unwrap_err();
        assert!(e.contains("must be a JSON object"), "{e}");
    }

    #[test]
    fn integer_type_accepts_whole_floats_only() {
        let s = json!({"type":"object","properties":{"n":{"type":"integer"}},"required":[]});
        assert!(validate_against_schema("t", &json!({"n":3}), &s).is_ok());
        assert!(validate_against_schema("t", &json!({"n":3.0}), &s).is_ok());
        assert!(validate_against_schema("t", &json!({"n":3.5}), &s).is_err());
    }

    #[test]
    fn pseudo_tool_markup_is_detected_case_insensitively() {
        assert!(contains_pseudo_tool_markup("ok <tool_call>{\"name\":\"note_write\"}</tool_call>"));
        assert!(contains_pseudo_tool_markup("<FUNCTION=note_write><parameter=name>x</parameter>"));
        assert!(!contains_pseudo_tool_markup("Zapisałam notatkę w pliku plan.md."));
    }

    #[test]
    fn malformed_error_text_is_actionable() {
        let m = malformed_call(&assemble_arguments(r#"{"text":"cut"#, Some("length"))).unwrap();
        let t = malformed_error_text("note_write", &m, Some("Split the document with part/parts."));
        assert!(t.starts_with("ERR_ARG_TRUNCATED: note_write:"), "{t}");
        assert!(t.contains("NOT run") && t.contains("Do NOT repeat") && t.contains("part/parts"), "{t}");
    }

    #[test]
    fn strip_pseudo_tool_markup_removes_closed_and_unclosed_blocks() {
        assert_eq!(
            strip_pseudo_tool_markup("Podsumowanie.\n<tool_call>\n<function=note_write>\n</function>\n</tool_call>"),
            "Podsumowanie."
        );
        assert_eq!(
            strip_pseudo_tool_markup("Tekst przed\n<tool_call>\n<function=note_write>\n<parameter=name>x"),
            "Tekst przed"
        );
        assert_eq!(
            strip_pseudo_tool_markup("<function=note_write></function>"),
            ""
        );
        assert_eq!(
            strip_pseudo_tool_markup("Zwykła odpowiedź bez tagów."),
            "Zwykła odpowiedź bez tagów."
        );
        assert_eq!(strip_pseudo_tool_markup("Wynik.</tool_call>"), "Wynik.");
    }
}
