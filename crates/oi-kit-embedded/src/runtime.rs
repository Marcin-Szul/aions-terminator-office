// darkstar-header-v1 | AUTHOR: Consigliere (Gravi, right-pty-1) | 2026-12-02 | oi-kit Operation, Emitter, ToolProvider, SessionLoader, EffectHandler, StateMachine
// Licensed under the Apache License, Version 2.0 (see LICENSE-APACHE).
// Derived from aaif-goose/goose@c56d53e53e3ad917f10c23493b83168c5c13113e; modified by AIONS (2026-12-02)
// to remove rmcp/zstd/local-inference/context-management dependencies for embedded Terminator use.

use crate::provider::{
    Conversation, Message, MessagePart, ModelConfig, Provider, ProviderResponseMeta,
    ProviderStreamChunk, Role, TokenUsage, ToolCall, ToolDefinition,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::{mpsc, watch};

pub type OperationFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolResult {
    pub call_id: String,
    pub tool_name: String,
    pub output: String,
    pub is_error: bool,
    pub receipt: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RuntimeEvent {
    TextDelta {
        session_id: String,
        turn_id: String,
        stage: String,
        delta: String,
    },
    ReasoningDelta {
        session_id: String,
        turn_id: String,
        stage: String,
        delta: String,
    },
    ToolStarted {
        session_id: String,
        turn_id: String,
        stage: String,
        tool_name: String,
        call_id: String,
        arg_preview: String,
    },
    ToolFinished {
        session_id: String,
        turn_id: String,
        stage: String,
        tool_name: String,
        call_id: String,
        is_error: bool,
        arg_preview: String,
        elapsed_ms: u64,
    },
    StageStatus {
        session_id: String,
        run_id: String,
        stage: String,
        step_seq: u32,
        status: String,
    },
    TurnComplete {
        session_id: String,
        turn_id: String,
        usage: TokenUsage,
        meta: ProviderResponseMeta,
    },
    Error {
        session_id: String,
        turn_id: String,
        message: String,
    },
}

pub fn summarize_tool_args(args: &serde_json::Value) -> String {
    let Some(obj) = args.as_object() else {
        return String::new();
    };
    const SAFE_KEYS: &[&str] = &[
        "path", "paths", "query", "q", "url", "name", "id", "task_id", "project",
        "target_role", "space", "maxResults", "$top", "limit", "start_line",
    ];
    let mut parts = Vec::new();
    for &k in SAFE_KEYS {
        let Some(v) = obj.get(k) else { continue };
        let piece = match v {
            serde_json::Value::String(s) => {
                let mut clean = s.split_whitespace().collect::<Vec<_>>().join(" ");
                if k == "url" {
                    if let Some(idx) = clean.find('?') {
                        clean.truncate(idx);
                    }
                }
                if clean.is_empty() {
                    continue;
                }
                if clean.chars().count() > 42 {
                    clean = format!("{}…", clean.chars().take(41).collect::<String>());
                }
                if parts.is_empty() && matches!(k, "path" | "query" | "q" | "url" | "name" | "id") {
                    clean
                } else {
                    format!("{k}={clean}")
                }
            }
            serde_json::Value::Number(n) => format!("{k}={n}"),
            serde_json::Value::Bool(b) => format!("{k}={b}"),
            serde_json::Value::Array(arr) => format!("{k}=[{}]", arr.len()),
            _ => continue,
        };
        parts.push(piece);
        if parts.len() >= 2 {
            break;
        }
    }
    let joined = parts.join(", ");
    if joined.chars().count() > 48 {
        format!("{}…", joined.chars().take(47).collect::<String>())
    } else {
        joined
    }
}

#[derive(Clone)]
pub struct Emitter {
    tx: mpsc::UnboundedSender<RuntimeEvent>,
}

impl Emitter {
    pub fn new() -> (Self, mpsc::UnboundedReceiver<RuntimeEvent>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Self { tx }, rx)
    }

    pub fn emit(&self, ev: RuntimeEvent) {
        let _ = self.tx.send(ev);
    }
}

#[derive(Debug, Clone)]
pub enum ConversationEffect {
    AppendMessage(Message),
    RecordReceipt { key: String, receipt: Value },
    UpdateCheckpoint { label: String, payload: Value },
}

pub trait MachineSession: Send + Sync {
    fn id(&self) -> &str;
    fn conversation(&self) -> &Conversation;
}

pub trait SessionLoader<S>: Send + Sync {
    fn load<'a>(&'a self, session_id: &'a str) -> OperationFuture<'a, Result<S, String>>;
}

pub trait EffectHandler<S, E>: Send + Sync {
    fn apply_effects<'a>(
        &'a self,
        session: &'a mut S,
        effects: Vec<E>,
        emit: &'a Emitter,
    ) -> OperationFuture<'a, Result<(), String>>;
}

pub trait ToolProvider: Send + Sync {
    fn list_tools(&self) -> Vec<ToolDefinition>;

    fn call_tool<'a>(
        &'a self,
        call: &'a ToolCall,
    ) -> OperationFuture<'a, Result<ToolResult, String>>;

    /// AIONS 2026-12-06 (tool reliability P0): argument preflight. Runs BEFORE `call_tool`; an `Err` means the call
    /// is refused and never reaches the dispatcher. Default: the tool's own JSON schema (`required` + types).
    fn validate_call(&self, call: &ToolCall) -> Result<(), String> {
        match self.list_tools().into_iter().find(|d| d.name == call.name) {
            Some(d) => crate::tool_args::validate_against_schema(&call.name, &call.arguments, &d.input_schema),
            None => Ok(()),
        }
    }

    /// Tool-specific advice appended to the error for a truncated / malformed call (e.g. how to chunk a write).
    fn malformed_hint(&self, _tool: &str) -> Option<String> {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationOutcome {
    Continue,
    Done,
    NotApplicable,
    AbortLoop(String),
}

pub trait Operation<S, E = ConversationEffect>: Send + Sync {
    fn name(&self) -> &'static str;

    fn run<'a>(
        &'a self,
        session: &'a S,
        emit: &'a Emitter,
        cancel: watch::Receiver<bool>,
    ) -> OperationFuture<'a, Result<(OperationOutcome, Vec<E>), String>>;
}

/// Single-lane inference operation backed by `Provider`.
pub struct InferenceOperation {
    pub provider: Arc<dyn Provider>,
    pub system_prompt: String,
    pub model_config: ModelConfig,
    pub tools: Vec<ToolDefinition>,
    pub turn_id: String,
    pub stage: String,
}

impl<S: MachineSession + Sync> Operation<S, ConversationEffect> for InferenceOperation {
    fn name(&self) -> &'static str {
        "inference"
    }

    fn run<'a>(
        &'a self,
        session: &'a S,
        emit: &'a Emitter,
        cancel: watch::Receiver<bool>,
    ) -> OperationFuture<'a, Result<(OperationOutcome, Vec<ConversationEffect>), String>> {
        Box::pin(async move {
            let conv = session.conversation();
            if matches!(conv.messages.last().map(|m| m.role), Some(Role::Assistant))
                && conv
                    .messages
                    .last()
                    .map(|m| m.tool_requests().is_empty())
                    .unwrap_or(true)
            {
                return Ok((OperationOutcome::NotApplicable, Vec::new()));
            }
            let mut rx = self
                .provider
                .stream_chat(
                    &self.system_prompt,
                    &conv.messages,
                    &self.tools,
                    &self.model_config,
                    cancel,
                )
                .await?;
            let mut text = String::new();
            let mut reasoning = String::new();
            let mut usage = TokenUsage::default();
            let mut meta = ProviderResponseMeta::default();
            let mut tc_acc: BTreeMap<usize, (String, String, String)> = BTreeMap::new();
            // AIONS 2026-12-06 (tool reliability P0): remember why the model stopped.
            let mut finish_reason: Option<String> = None;

            while let Some(chunk) = rx.recv().await {
                match chunk? {
                    ProviderStreamChunk::ResponseMeta(m) => meta = m,
                    ProviderStreamChunk::FinishReason(r) => finish_reason = Some(r),
                    ProviderStreamChunk::TextDelta(d) => {
                        text.push_str(&d);
                        emit.emit(RuntimeEvent::TextDelta {
                            session_id: session.id().to_string(),
                            turn_id: self.turn_id.clone(),
                            stage: self.stage.clone(),
                            delta: d,
                        });
                    }
                    ProviderStreamChunk::ReasoningDelta(d) => {
                        reasoning.push_str(&d);
                        emit.emit(RuntimeEvent::ReasoningDelta {
                            session_id: session.id().to_string(),
                            turn_id: self.turn_id.clone(),
                            stage: self.stage.clone(),
                            delta: d,
                        });
                    }
                    ProviderStreamChunk::ToolCallDelta {
                        index,
                        id,
                        name,
                        arguments_delta,
                    } => {
                        let entry = tc_acc.entry(index).or_default();
                        if let Some(i) = id {
                            entry.0 = i;
                        }
                        if let Some(n) = name {
                            entry.1 = n;
                        }
                        entry.2.push_str(&arguments_delta);
                    }
                    ProviderStreamChunk::Usage(u) => usage = u,
                    ProviderStreamChunk::Done => break,
                }
            }

            let mut parts = Vec::new();
            if !reasoning.is_empty() {
                parts.push(MessagePart::Reasoning { text: reasoning });
            }
            // XML-like pseudo tool calls inside ordinary text are DATA: never executed, only flagged.
            let pseudo_markup = crate::tool_args::contains_pseudo_tool_markup(&text);
            if pseudo_markup && self.tools.is_empty() {
                let cleaned = crate::tool_args::strip_pseudo_tool_markup(&text);
                text = if cleaned.is_empty() {
                    "Zatrzymano pętlę narzędzi — podsumowanie powyżej w wynikach narzędzi.".to_string()
                } else {
                    cleaned
                };
            }
            let suppressed_native = if self.tools.is_empty() && !tc_acc.is_empty() {
                let n = tc_acc.len();
                tc_acc.clear();
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"native_tool_call_suppressed_tools_disabled","session_id":session.id(),"turn_id":self.turn_id,"count":n,"finish_reason":finish_reason})
                );
                if text.trim().is_empty() {
                    text = "Zatrzymano pętlę narzędzi — podsumowanie powyżej w wynikach narzędzi.".to_string();
                }
                n
            } else {
                0
            };
            if !text.is_empty() {
                parts.push(MessagePart::Text { text });
            }
            let has_tools = !tc_acc.is_empty();
            for (_, (id, name, args_raw)) in tc_acc {
                // Never `unwrap_or(Null)`: malformed / truncated arguments become an explicit sentinel that the
                // dispatcher refuses to run (see tool_args.rs).
                let arguments = crate::tool_args::assemble_arguments(&args_raw, finish_reason.as_deref());
                parts.push(MessagePart::ToolRequest {
                    call: ToolCall {
                        id,
                        name,
                        arguments,
                    },
                });
            }
            if pseudo_markup && !has_tools {
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"pseudo_tool_markup_in_text","session_id":session.id(),"turn_id":self.turn_id,"finish_reason":finish_reason})
                );
            }
            // AIONS modification (Klaudia 2026-12-03): keep the turn's token usage on the assistant message so the
            // OpenCode-compatible message view can report it (MiMi sidebar context counter).
            let usage_meta = serde_json::json!({
                "input_tokens": usage.input_tokens,
                "output_tokens": usage.output_tokens,
                "reasoning_tokens": usage.reasoning_tokens,
                "cache_read_tokens": usage.cache_read_tokens,
            });
            emit.emit(RuntimeEvent::TurnComplete {
                session_id: session.id().to_string(),
                turn_id: self.turn_id.clone(),
                usage,
                meta,
            });
            let mut metadata = BTreeMap::from([("usage".to_string(), usage_meta)]);
            if let Some(fr) = &finish_reason {
                metadata.insert("finish_reason".to_string(), serde_json::json!(fr));
            }
            if pseudo_markup {
                metadata.insert("pseudo_tool_markup".to_string(), serde_json::json!(true));
            }
            if suppressed_native > 0 {
                metadata.insert("suppressed_native_tool_calls".to_string(), serde_json::json!(suppressed_native));
            }
            let msg = Message {
                role: Role::Assistant,
                parts,
                metadata,
            };
            let outcome = if has_tools {
                OperationOutcome::Continue
            } else {
                OperationOutcome::Done
            };
            Ok((outcome, vec![ConversationEffect::AppendMessage(msg)]))
        })
    }
}

/// Sequential safe tool execution operation (mirrors `oi-kit-agent/src/tool.rs`).
pub struct ToolOperation {
    pub tool_provider: Arc<dyn ToolProvider>,
    pub turn_id: String,
    pub stage: String,
}

impl<S: MachineSession + Sync> Operation<S, ConversationEffect> for ToolOperation {
    fn name(&self) -> &'static str {
        "tool"
    }

    fn run<'a>(
        &'a self,
        session: &'a S,
        emit: &'a Emitter,
        cancel: watch::Receiver<bool>,
    ) -> OperationFuture<'a, Result<(OperationOutcome, Vec<ConversationEffect>), String>> {
        Box::pin(async move {
            let Some(last) = session.conversation().messages.last() else {
                return Ok((OperationOutcome::NotApplicable, Vec::new()));
            };
            let calls = last.tool_requests();
            if calls.is_empty() {
                return Ok((OperationOutcome::NotApplicable, Vec::new()));
            }
            let mut effects = Vec::new();
            let mut resp_parts = Vec::new();
            let mut loop_aborted = false;
            for call in calls {
                if *cancel.borrow() {
                    return Err("ERR_CANCELLED".into());
                }
                let arg_preview = summarize_tool_args(&call.arguments);
                let t0 = std::time::Instant::now();
                emit.emit(RuntimeEvent::ToolStarted {
                    session_id: session.id().to_string(),
                    turn_id: self.turn_id.clone(),
                    stage: self.stage.clone(),
                    tool_name: call.name.clone(),
                    call_id: call.id.clone(),
                    arg_preview: arg_preview.clone(),
                });
                // Klaudia 2026-12-03 (owner audit): a model can poll the same tool with the same arguments in a loop.
                // From the third identical call in one turn, answer without running the tool.
                //
                // AIONS 2026-12-06 (tool reliability P0): a malformed / truncated / schema-invalid call NEVER reaches
                // the dispatcher. It gets an explicit non-retryable ERR_ARG* result, repeats are bounded, and the
                // session continues (a failed tool is a result, not the end of the turn).
                let msgs = session.conversation().messages.as_slice();
                let res = if let Some(refusal) = preflight_refusal(self.tool_provider.as_ref(), &call) {
                    if arg_error_count_this_turn(msgs, &call.name) >= 4 {
                        loop_aborted = true;
                    }
                    refuse_arg_error(msgs, &call, refusal)
                } else {
                    let repeats = repeated_calls_this_turn(msgs, &call);
                    if repeats >= 3 {
                        if repeats >= 4 {
                            loop_aborted = true;
                        }
                        ToolResult {
                            call_id: call.id.clone(),
                            tool_name: call.name.clone(),
                            output: format!(
                                "REPEATED CALL ({repeats} times this turn with the same arguments): the result has not changed. \
                                 Do not call it again. Answer the owner now from what you already have, or end your turn and wait \
                                 for the crew report."
                            ),
                            is_error: true,
                            receipt: None,
                        }
                    } else {
                        dispatch_bounded(self.tool_provider.as_ref(), &call, &cancel).await?
                    }
                };
                emit.emit(RuntimeEvent::ToolFinished {
                    session_id: session.id().to_string(),
                    turn_id: self.turn_id.clone(),
                    stage: self.stage.clone(),
                    tool_name: call.name.clone(),
                    call_id: call.id.clone(),
                    is_error: res.is_error,
                    arg_preview,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                });
                if let Some(r) = res.receipt {
                    effects.push(ConversationEffect::RecordReceipt {
                        key: res.call_id.clone(),
                        receipt: r,
                    });
                }
                resp_parts.push(MessagePart::ToolResponse {
                    call_id: res.call_id,
                    tool_name: res.tool_name,
                    output: res.output,
                    is_error: res.is_error,
                });
            }
            effects.push(ConversationEffect::AppendMessage(Message {
                role: Role::Tool,
                parts: resp_parts,
                metadata: BTreeMap::new(),
            }));
            if loop_aborted {
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"tool_loop_aborted","session_id":session.id(),"turn_id":self.turn_id})
                );
                return Ok((OperationOutcome::AbortLoop("ERR_TOOL_LOOP_ABORTED".into()), effects));
            }
            Ok((OperationOutcome::Continue, effects))
        })
    }
}

/// Sequential `StateMachine` for single-lane interactive turns.
pub struct StateMachine<S, E = ConversationEffect> {
    pub ops: Vec<Arc<dyn Operation<S, E>>>,
    pub max_steps: usize,
}

impl<S: MachineSession + Sync, E: Send + 'static> StateMachine<S, E> {
    pub fn new(ops: Vec<Arc<dyn Operation<S, E>>>, max_steps: usize) -> Self {
        Self { ops, max_steps }
    }

    pub async fn run(
        &self,
        session: &mut S,
        handler: &dyn EffectHandler<S, E>,
        emit: &Emitter,
        cancel: watch::Receiver<bool>,
    ) -> Result<(), String> {
        for _ in 0..self.max_steps {
            if *cancel.borrow() {
                return Err("ERR_CANCELLED".into());
            }
            let mut progressed = false;
            for op in &self.ops {
                let (outcome, effects) = op.run(session, emit, cancel.clone()).await?;
                if !effects.is_empty() {
                    handler.apply_effects(session, effects, emit).await?;
                }
                match outcome {
                    OperationOutcome::NotApplicable => continue,
                    OperationOutcome::Continue => {
                        progressed = true;
                        break;
                    }
                    OperationOutcome::Done => return Ok(()),
                    OperationOutcome::AbortLoop(err) => return Err(err),
                }
            }
            if !progressed {
                return Ok(());
            }
        }
        Err("ERR_MAX_STEPS_EXCEEDED".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::ProviderFuture;

    struct DummySession {
        id: String,
        conv: Conversation,
    }
    impl MachineSession for DummySession {
        fn id(&self) -> &str {
            &self.id
        }
        fn conversation(&self) -> &Conversation {
            &self.conv
        }
    }
    struct DummyHandler;
    impl EffectHandler<DummySession, ConversationEffect> for DummyHandler {
        fn apply_effects<'a>(
            &'a self,
            session: &'a mut DummySession,
            effects: Vec<ConversationEffect>,
            _emit: &'a Emitter,
        ) -> OperationFuture<'a, Result<(), String>> {
            Box::pin(async move {
                for e in effects {
                    if let ConversationEffect::AppendMessage(m) = e {
                        session.conv.push(m);
                    }
                }
                Ok(())
            })
        }
    }
    struct MockProvider;
    impl Provider for MockProvider {
        fn name(&self) -> &str {
            "mock"
        }
        fn stream_chat<'a>(
            &'a self,
            _sys: &'a str,
            _msgs: &'a [Message],
            _tools: &'a [ToolDefinition],
            _cfg: &'a ModelConfig,
            _cancel: watch::Receiver<bool>,
        ) -> ProviderFuture<'a, Result<mpsc::Receiver<Result<ProviderStreamChunk, String>>, String>>
        {
            Box::pin(async move {
                let (tx, rx) = mpsc::channel(8);
                let _ = tx.send(Ok(ProviderStreamChunk::TextDelta("hello ".into()))).await;
                let _ = tx.send(Ok(ProviderStreamChunk::TextDelta("world".into()))).await;
                let _ = tx.send(Ok(ProviderStreamChunk::Done)).await;
                Ok(rx)
            })
        }
    }

    #[tokio::test]
    async fn state_machine_runs_single_turn() {
        let (emit, mut rx) = Emitter::new();
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let mut sess = DummySession {
            id: "ses_test".into(),
            conv: Conversation {
                messages: vec![Message::text(Role::User, "hi")],
            },
        };
        let inf = Arc::new(InferenceOperation {
            provider: Arc::new(MockProvider),
            system_prompt: "sys".into(),
            model_config: ModelConfig::default(),
            tools: vec![],
            turn_id: "turn_1".into(),
            stage: "interactive".into(),
        });
        let sm = StateMachine::new(vec![inf], 4);
        sm.run(&mut sess, &DummyHandler, &emit, cancel_rx).await.unwrap();
        assert_eq!(sess.conv.messages.last().unwrap().text_content(), "hello world");
        let mut saw_delta = false;
        while let Ok(ev) = rx.try_recv() {
            if matches!(ev, RuntimeEvent::TextDelta { .. }) {
                saw_delta = true;
            }
        }
        assert!(saw_delta);
    }
}

/// How many times this exact call (same tool name and arguments) was requested since the last user message,
/// including the current one (which is already in the last assistant message).
pub fn repeated_calls_this_turn(msgs: &[Message], call: &ToolCall) -> usize {
    let start = msgs.iter().rposition(|m| m.role == Role::User).map(|i| i + 1).unwrap_or(0);
    msgs[start..]
        .iter()
        .flat_map(|m| m.tool_requests())
        .filter(|c| c.name == call.name && c.arguments == call.arguments)
        .count()
}

// ---------------------------------------------------------------------------------------------------------------
// AIONS 2026-12-06 — tool reliability P0: bounded, fail-closed dispatch
// ---------------------------------------------------------------------------------------------------------------

fn tool_error_result(call: &ToolCall, output: String) -> ToolResult {
    ToolResult {
        call_id: call.id.clone(),
        tool_name: call.name.clone(),
        output,
        is_error: true,
        receipt: None,
    }
}

/// Per-call wall-clock budget. `AIONS_TOOL_TIMEOUT_SECS` (1..=1800), default 300 s.
pub fn tool_timeout() -> std::time::Duration {
    let secs = std::env::var("AIONS_TOOL_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(300)
        .clamp(1, 1800);
    std::time::Duration::from_secs(secs)
}

/// `Some(error)` when the call must not be dispatched: malformed/truncated arguments or a schema violation.
fn preflight_refusal(tp: &dyn ToolProvider, call: &ToolCall) -> Option<String> {
    if let Some(m) = crate::tool_args::malformed_call(&call.arguments) {
        let hint = tp.malformed_hint(&call.name);
        return Some(crate::tool_args::malformed_error_text(&call.name, &m, hint.as_deref()));
    }
    tp.validate_call(call).err()
}

/// Earlier argument errors (`ERR_ARG*`) for `tool` since the last user message.
pub fn arg_error_count_this_turn(msgs: &[Message], tool: &str) -> usize {
    let start = msgs.iter().rposition(|m| m.role == Role::User).map(|i| i + 1).unwrap_or(0);
    msgs[start..]
        .iter()
        .flat_map(|m| m.parts.iter())
        .filter(|p| matches!(p, MessagePart::ToolResponse { tool_name, output, is_error, .. }
            if *is_error && tool_name == tool && output.starts_with("ERR_ARG")))
        .count()
}

/// Build the result for a refused call. `ERR_ARG*` is non-retryable as written; retries are bounded.
fn refuse_arg_error(msgs: &[Message], call: &ToolCall, base: String) -> ToolResult {
    use crate::tool_args::{ERR_ARG_REPEATED, ERR_ARG_RETRY_BUDGET, MAX_ARG_ERRORS_PER_TOOL_PER_TURN};
    let prior = arg_error_count_this_turn(msgs, &call.name);
    let repeats = repeated_calls_this_turn(msgs, call);
    let output = if prior >= MAX_ARG_ERRORS_PER_TOOL_PER_TURN {
        format!(
            "{ERR_ARG_RETRY_BUDGET}: {tool}: {prior} argument errors already happened for this tool in this turn, so it is \
             refused until the owner writes again. Do not call it again. Tell the owner exactly what you were trying to do \
             and what failed, or answer from what you already have. Last error: {base}",
            tool = call.name
        )
    } else if repeats >= 2 {
        format!(
            "{ERR_ARG_REPEATED}: {tool}: this identical call was already sent {n} times this turn and was NOT run again. \
             Change the arguments (or stop). {base}",
            tool = call.name,
            n = repeats - 1
        )
    } else {
        base
    };
    tool_error_result(call, output)
}

async fn wait_cancel(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            // Sender dropped: nobody can cancel any more; never treat that as a cancellation.
            std::future::pending::<()>().await;
        }
    }
}

/// Run the dispatcher with a timeout and cancellation. A failing or hanging tool becomes an error RESULT so the
/// session continues; only a real cancellation aborts the turn (`ERR_CANCELLED`, unchanged behaviour).
async fn dispatch_bounded(tp: &dyn ToolProvider, call: &ToolCall, cancel: &watch::Receiver<bool>) -> Result<ToolResult, String> {
    let dur = tool_timeout();
    let mut cancel_w = cancel.clone();
    let mut fut = tp.call_tool(call);
    tokio::select! {
        r = tokio::time::timeout(dur, &mut fut) => match r {
            Ok(Ok(res)) => Ok(res),
            Ok(Err(e)) if e == "ERR_CANCELLED" => Err(e),
            Ok(Err(e)) => Ok(tool_error_result(call, format!("ERR_TOOL_EXEC: {}: {e}", call.name))),
            Err(_) => Ok(tool_error_result(
                call,
                format!(
                    "ERR_TOOL_TIMEOUT: {} did not finish within {} s and was abandoned. It may still have taken effect — \
                     check the result (read the file / list the records) before repeating a write.",
                    call.name,
                    dur.as_secs()
                ),
            )),
        },
        _ = wait_cancel(&mut cancel_w) => Err("ERR_CANCELLED".into()),
    }
}

#[cfg(test)]
mod repeat_tests {
    use super::*;

    fn req(name: &str, args: serde_json::Value) -> Message {
        Message { role: Role::Assistant, parts: vec![MessagePart::ToolRequest { call: ToolCall { id: "c".into(), name: name.into(), arguments: args } }], metadata: Default::default() }
    }

    #[test]
    fn counts_identical_calls_only_in_the_current_turn() {
        let a = serde_json::json!({"id":"DLG-1"});
        let call = ToolCall { id: "x".into(), name: "tle_check".into(), arguments: a.clone() };
        let msgs = vec![req("tle_check", a.clone()), Message::text(Role::User, "status"), req("tle_check", a.clone()), req("tle_check", serde_json::json!({"id":"DLG-2"})), req("tle_check", a.clone())];
        assert_eq!(repeated_calls_this_turn(&msgs, &call), 2);
        let mut more = msgs.clone();
        more.push(req("tle_check", a.clone()));
        assert_eq!(repeated_calls_this_turn(&more, &call), 3);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// AIONS 2026-12-06 — regression tests for the tool-call parser / dispatcher (tool reliability P0)
// ---------------------------------------------------------------------------------------------------------------
#[cfg(test)]
mod reliability_tests {
    use super::*;
    use crate::provider::ProviderFuture;
    use serde_json::json;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    struct Sess {
        id: String,
        conv: Conversation,
    }
    impl MachineSession for Sess {
        fn id(&self) -> &str {
            &self.id
        }
        fn conversation(&self) -> &Conversation {
            &self.conv
        }
    }
    struct Handler;
    impl EffectHandler<Sess, ConversationEffect> for Handler {
        fn apply_effects<'a>(&'a self, session: &'a mut Sess, effects: Vec<ConversationEffect>, _emit: &'a Emitter) -> OperationFuture<'a, Result<(), String>> {
            Box::pin(async move {
                for e in effects {
                    if let ConversationEffect::AppendMessage(m) = e {
                        session.conv.push(m);
                    }
                }
                Ok(())
            })
        }
    }

    /// Provider that replays one scripted round per `stream_chat` call.
    struct Scripted {
        rounds: Mutex<VecDeque<Vec<ProviderStreamChunk>>>,
    }
    impl Provider for Scripted {
        fn name(&self) -> &str {
            "scripted"
        }
        fn stream_chat<'a>(&'a self, _s: &'a str, _m: &'a [Message], _t: &'a [ToolDefinition], _c: &'a ModelConfig, _x: watch::Receiver<bool>) -> ProviderFuture<'a, Result<mpsc::Receiver<Result<ProviderStreamChunk, String>>, String>> {
            Box::pin(async move {
                let round = self.rounds.lock().unwrap().pop_front().unwrap_or_else(|| vec![ProviderStreamChunk::TextDelta("(script exhausted)".into()), ProviderStreamChunk::Done]);
                let (tx, rx) = mpsc::channel(round.len() + 1);
                for c in round {
                    let _ = tx.send(Ok(c)).await;
                }
                Ok(rx)
            })
        }
    }

    #[derive(Clone, Copy)]
    enum Mode {
        Ok,
        Slow(u64),
        Boom,
    }
    struct Tools {
        dispatched: Arc<AtomicUsize>,
        last_args: Arc<Mutex<Vec<Value>>>,
        mode: Mode,
    }
    impl ToolProvider for Tools {
        fn list_tools(&self) -> Vec<ToolDefinition> {
            vec![ToolDefinition {
                name: "note_write".into(),
                description: "write a note".into(),
                input_schema: json!({"type":"object","properties":{"name":{"type":"string"},"text":{"type":"string"},"append":{"type":"boolean"}},"required":["name","text"]}),
            }]
        }
        fn call_tool<'a>(&'a self, call: &'a ToolCall) -> OperationFuture<'a, Result<ToolResult, String>> {
            Box::pin(async move {
                self.dispatched.fetch_add(1, Ordering::SeqCst);
                self.last_args.lock().unwrap().push(call.arguments.clone());
                match self.mode {
                    Mode::Ok => Ok(ToolResult { call_id: call.id.clone(), tool_name: call.name.clone(), output: "saved".into(), is_error: false, receipt: None }),
                    Mode::Slow(ms) => {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                        Ok(ToolResult { call_id: call.id.clone(), tool_name: call.name.clone(), output: "saved late".into(), is_error: false, receipt: None })
                    }
                    Mode::Boom => Err("backend exploded".into()),
                }
            })
        }
        fn malformed_hint(&self, tool: &str) -> Option<String> {
            (tool == "note_write").then(|| "Split the document with part/parts.".to_string())
        }
    }

    fn call_round(args_chunks: &[&str], finish: &str) -> Vec<ProviderStreamChunk> {
        let mut v = Vec::new();
        for (i, a) in args_chunks.iter().enumerate() {
            v.push(ProviderStreamChunk::ToolCallDelta {
                index: 0,
                id: if i == 0 { Some("call_1".into()) } else { None },
                name: if i == 0 { Some("note_write".into()) } else { None },
                arguments_delta: (*a).to_string(),
            });
        }
        v.push(ProviderStreamChunk::FinishReason(finish.into()));
        v.push(ProviderStreamChunk::Done);
        v
    }

    fn text_round(t: &str) -> Vec<ProviderStreamChunk> {
        vec![ProviderStreamChunk::TextDelta(t.into()), ProviderStreamChunk::FinishReason("stop".into()), ProviderStreamChunk::Done]
    }

    struct Run {
        sess: Sess,
        dispatched: usize,
        args: Vec<Value>,
        result: Result<(), String>,
    }

    async fn run_script(rounds: Vec<Vec<ProviderStreamChunk>>, mode: Mode, max_steps: usize, cancel: Option<watch::Receiver<bool>>) -> Run {
        let dispatched = Arc::new(AtomicUsize::new(0));
        let last_args = Arc::new(Mutex::new(Vec::new()));
        let tools: Arc<dyn ToolProvider> = Arc::new(Tools { dispatched: dispatched.clone(), last_args: last_args.clone(), mode });
        let provider: Arc<dyn Provider> = Arc::new(Scripted { rounds: Mutex::new(rounds.into()) });
        let (emit, _rx) = Emitter::new();
        let (_keep_tx, keep_rx) = watch::channel(false);
        let cancel_rx = cancel.unwrap_or(keep_rx);
        let mut sess = Sess { id: "ses_rel".into(), conv: Conversation { messages: vec![Message::text(Role::User, "zapisz notatkę")] } };
        let inf = Arc::new(InferenceOperation { provider, system_prompt: "sys".into(), model_config: ModelConfig::default(), tools: tools.list_tools(), turn_id: "turn_rel".into(), stage: "interactive".into() });
        let sm = StateMachine::new(vec![Arc::new(ToolOperation { tool_provider: tools, turn_id: "turn_rel".into(), stage: "interactive".into() }), inf], max_steps);
        let result = sm.run(&mut sess, &Handler, &emit, cancel_rx).await;
        let n = dispatched.load(Ordering::SeqCst);
        let args = last_args.lock().unwrap().clone();
        Run { sess, dispatched: n, args, result }
    }

    fn tool_outputs(r: &Run) -> Vec<String> {
        r.sess
            .conv
            .messages
            .iter()
            .flat_map(|m| m.parts.iter())
            .filter_map(|p| match p {
                MessagePart::ToolResponse { output, .. } => Some(output.clone()),
                _ => None,
            })
            .collect()
    }

    fn last_text(r: &Run) -> String {
        r.sess.conv.messages.last().map(|m| m.text_content()).unwrap_or_default()
    }

    // 1. valid native tool call
    #[tokio::test]
    async fn valid_native_tool_call_is_dispatched_exactly_once_with_assembled_arguments() {
        let r = run_script(vec![call_round(&[r#"{"name":"plan","#, r#""text":"zawartość","append":false}"#], "tool_calls"), text_round("Zapisałam.")], Mode::Ok, 6, None).await;
        r.result.as_ref().unwrap();
        assert_eq!(r.dispatched, 1);
        assert_eq!(r.args[0], json!({"name":"plan","text":"zawartość","append":false}));
        assert_eq!(last_text(&r), "Zapisałam.");
        assert_eq!(tool_outputs(&r), vec!["saved".to_string()]);
    }

    // 2. empty arguments
    #[tokio::test]
    async fn empty_arguments_never_reach_the_dispatcher() {
        let r = run_script(vec![call_round(&[""], "tool_calls"), text_round("ok")], Mode::Ok, 6, None).await;
        r.result.as_ref().unwrap();
        assert_eq!(r.dispatched, 0, "empty arguments must be refused before dispatch");
        let out = tool_outputs(&r);
        assert!(out[0].starts_with("ERR_ARG: note_write: missing required argument(s): name, text"), "{}", out[0]);
    }

    // 3. missing required arguments
    #[tokio::test]
    async fn missing_required_argument_is_named_and_not_dispatched() {
        let r = run_script(vec![call_round(&[r#"{"name":"a"}"#], "tool_calls"), text_round("ok")], Mode::Ok, 6, None).await;
        r.result.as_ref().unwrap();
        assert_eq!(r.dispatched, 0);
        let out = tool_outputs(&r);
        assert!(out[0].contains("missing required argument(s): text"), "{}", out[0]);
    }

    // 4. null arguments
    #[tokio::test]
    async fn null_arguments_are_rejected_not_converted_to_null_and_dispatched() {
        let r = run_script(vec![call_round(&["null"], "tool_calls"), text_round("ok")], Mode::Ok, 6, None).await;
        r.result.as_ref().unwrap();
        assert_eq!(r.dispatched, 0);
        assert!(tool_outputs(&r)[0].starts_with("ERR_ARG_NOT_OBJECT: note_write:"), "{:?}", tool_outputs(&r));
        // the stored call must not carry a Null argument payload
        let stored = r.sess.conv.messages.iter().flat_map(|m| m.tool_requests()).next().unwrap();
        assert_ne!(stored.arguments, Value::Null);
        assert!(crate::tool_args::malformed_call(&stored.arguments).is_some());
    }

    // 5. partial JSON
    #[tokio::test]
    async fn partial_json_is_refused_as_truncated() {
        let r = run_script(vec![call_round(&[r#"{"name":"a","text":"abc"#], "tool_calls"), text_round("ok")], Mode::Ok, 6, None).await;
        r.result.as_ref().unwrap();
        assert_eq!(r.dispatched, 0);
        let o = &tool_outputs(&r)[0];
        assert!(o.starts_with("ERR_ARG_TRUNCATED: note_write:") && o.contains("NOT run") && o.contains("part/parts"), "{o}");
    }

    // 6 + 7. truncated at the 4096-token output limit, finish_reason = length
    #[tokio::test]
    async fn truncation_at_4096_tokens_with_finish_reason_length_is_never_dispatched() {
        let long = "x".repeat(20_000);
        let cut = format!(r#"{{"name":"mapa","text":"{long}"#); // cut off mid-string, like the 2026-12-05 incident
        let r = run_script(vec![call_round(&[&cut[..cut.len() / 2], &cut[cut.len() / 2..]], "length"), text_round("ok")], Mode::Ok, 6, None).await;
        r.result.as_ref().unwrap();
        assert_eq!(r.dispatched, 0, "a call truncated by length exhaustion must never run");
        let o = &tool_outputs(&r)[0];
        assert!(o.starts_with("ERR_ARG_TRUNCATED: note_write:") && o.contains("finish_reason=length"), "{o}");
        let m = r.sess.conv.messages.iter().find(|m| !m.tool_requests().is_empty()).unwrap();
        assert_eq!(m.metadata.get("finish_reason"), Some(&json!("length")));
    }

    #[tokio::test]
    async fn finish_reason_length_marks_even_nearly_complete_json_as_truncated() {
        let r = run_script(vec![call_round(&[r#"{"name":"a","text":"b""#], "length"), text_round("ok")], Mode::Ok, 6, None).await; // missing closing brace
        r.result.as_ref().unwrap();
        assert_eq!(r.dispatched, 0);
        assert!(tool_outputs(&r)[0].starts_with("ERR_ARG_TRUNCATED"));
    }

    // 8. tool timeout
    #[tokio::test]
    async fn tool_timeout_becomes_an_error_result_and_the_session_continues() {
        std::env::set_var("AIONS_TOOL_TIMEOUT_SECS", "1");
        let t0 = std::time::Instant::now();
        let r = run_script(vec![call_round(&[r#"{"name":"a","text":"b"}"#], "tool_calls"), text_round("Sprawdzę zapis.")], Mode::Slow(5_000), 6, None).await;
        std::env::remove_var("AIONS_TOOL_TIMEOUT_SECS");
        r.result.as_ref().unwrap();
        assert!(t0.elapsed() < Duration::from_secs(4), "must not wait for the slow tool");
        assert!(tool_outputs(&r)[0].starts_with("ERR_TOOL_TIMEOUT: note_write did not finish within 1 s"), "{:?}", tool_outputs(&r));
        assert_eq!(last_text(&r), "Sprawdzę zapis.", "session continues after a timeout");
    }

    // 9. cancellation
    #[tokio::test]
    async fn cancellation_interrupts_a_running_tool_promptly() {
        let (tx, rx) = watch::channel(false);
        let canceller = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let _ = tx.send(true);
            tx
        });
        let t0 = std::time::Instant::now();
        let r = run_script(vec![call_round(&[r#"{"name":"a","text":"b"}"#], "tool_calls"), text_round("never")], Mode::Slow(10_000), 6, Some(rx)).await;
        let _tx = canceller.await.unwrap();
        assert_eq!(r.result, Err("ERR_CANCELLED".to_string()));
        assert!(t0.elapsed() < Duration::from_secs(3), "cancel must not wait for the tool");
    }

    // 10. repeated identical malformed calls are bounded
    #[tokio::test]
    async fn identical_malformed_calls_cannot_loop_forever() {
        let bad = r#"{"name":"a","text":"cut"#;
        let rounds = vec![
            call_round(&[bad], "length"),
            call_round(&[bad], "length"),
            call_round(&[bad], "length"),
            call_round(&[bad], "length"),
            text_round("Nie mogę zapisać; powiem właścicielowi."),
        ];
        let r = run_script(rounds, Mode::Ok, 12, None).await;
        r.result.as_ref().unwrap();
        assert_eq!(r.dispatched, 0, "malformed calls must never reach the dispatcher, however often repeated");
        let o = tool_outputs(&r);
        assert!(o[0].starts_with("ERR_ARG_TRUNCATED"), "{}", o[0]);
        assert!(o[1].starts_with("ERR_ARG_REPEATED"), "{}", o[1]);
        assert!(o[2].starts_with("ERR_ARG_REPEATED"), "{}", o[2]);
        assert!(o[3].starts_with("ERR_ARG_RETRY_BUDGET"), "{}", o[3]);
        assert_eq!(last_text(&r), "Nie mogę zapisać; powiem właścicielowi.");
    }

    // 11. recovery with corrected arguments
    #[tokio::test]
    async fn bounded_recovery_with_corrected_arguments_succeeds() {
        let rounds = vec![
            call_round(&[r#"{"name":"a","text":"cut"#], "length"),
            call_round(&[r#"{"name":"a","text":"krótsza treść","part":1}"#], "tool_calls"),
            text_round("Zapisane w częściach."),
        ];
        let r = run_script(rounds, Mode::Ok, 8, None).await;
        r.result.as_ref().unwrap();
        assert_eq!(r.dispatched, 1, "only the corrected call may run");
        assert_eq!(r.args[0]["text"], json!("krótsza treść"));
        let o = tool_outputs(&r);
        assert!(o[0].starts_with("ERR_ARG_TRUNCATED") && o[1] == "saved", "{o:?}");
        assert_eq!(last_text(&r), "Zapisane w częściach.");
    }

    // 12. long documents (complete JSON) are not harmed by the new validation
    #[tokio::test]
    async fn long_complete_document_arguments_are_dispatched_intact() {
        let doc = "Zażółć gęślą jaźń. ".repeat(8_000); // ~150 KB
        let args = json!({"name":"duzy-dokument","text":doc}).to_string();
        let mid = args.len() / 3;
        let mut cut = mid;
        while !args.is_char_boundary(cut) {
            cut += 1;
        }
        let r = run_script(vec![call_round(&[&args[..cut], &args[cut..]], "tool_calls"), text_round("ok")], Mode::Ok, 6, None).await;
        r.result.as_ref().unwrap();
        assert_eq!(r.dispatched, 1);
        assert_eq!(r.args[0]["text"].as_str().unwrap().len(), doc.len());
    }

    // pseudo tool-call markup in ordinary text
    #[tokio::test]
    async fn pseudo_tool_call_markup_in_text_is_never_executed_and_is_flagged() {
        let markup = r#"Zapisuję: <tool_call>{"name":"note_write","arguments":{"name":"a","text":"b"}}</tool_call>"#;
        let r = run_script(vec![text_round(markup)], Mode::Ok, 6, None).await;
        r.result.as_ref().unwrap();
        assert_eq!(r.dispatched, 0, "XML-like pseudo tool calls must never execute");
        let m = r.sess.conv.messages.last().unwrap();
        assert!(m.tool_requests().is_empty());
        assert_eq!(m.metadata.get("pseudo_tool_markup"), Some(&json!(true)));
        assert!(m.text_content().contains("<tool_call>"), "the text itself is preserved as text");
    }

    // a failing tool is a result, not the end of the turn
    #[tokio::test]
    async fn dispatcher_error_becomes_a_result_and_does_not_abort_the_turn() {
        let r = run_script(vec![call_round(&[r#"{"name":"a","text":"b"}"#], "tool_calls"), text_round("Narzędzie zawiodło, ale rozmawiamy dalej.")], Mode::Boom, 6, None).await;
        r.result.as_ref().unwrap();
        assert_eq!(r.dispatched, 1);
        assert!(tool_outputs(&r)[0].starts_with("ERR_TOOL_EXEC: note_write: backend exploded"), "{:?}", tool_outputs(&r));
        assert_eq!(last_text(&r), "Narzędzie zawiodło, ale rozmawiamy dalej.");
    }

    // the sentinel is replayed as {} to the model, never as internal data
    #[test]
    fn replayed_malformed_call_is_sent_as_empty_object() {
        let call = ToolCall { id: "c".into(), name: "note_write".into(), arguments: crate::tool_args::assemble_arguments(r#"{"text":"cut"#, Some("length")) };
        let msgs = vec![Message { role: Role::Assistant, parts: vec![MessagePart::ToolRequest { call }], metadata: Default::default() }];
        let wire = crate::provider::messages_to_openai_json("", &msgs);
        assert_eq!(wire[0]["tool_calls"][0]["function"]["arguments"], json!("{}"));
    }

    #[tokio::test]
    async fn repeated_valid_calls_abort_loop_at_fourth_repeat_with_responses_persisted() {
        let valid = r#"{"name":"a","text":"b"}"#;
        let rounds = (0..10).map(|_| call_round(&[valid], "tool_calls")).collect();
        let r = run_script(rounds, Mode::Ok, 30, None).await;
        assert_eq!(r.result.as_ref().map_err(String::as_str), Err("ERR_TOOL_LOOP_ABORTED"));
        assert_eq!(r.dispatched, 2, "only the first 2 identical calls should dispatch");
        assert_eq!(tool_outputs(&r).len(), 4, "all 4 tool requests must have persisted ToolResponses");
        assert!(tool_outputs(&r)[2].starts_with("REPEATED CALL (3"));
        assert!(tool_outputs(&r)[3].starts_with("REPEATED CALL (4"));
    }

    #[tokio::test]
    async fn fifth_malformed_call_aborts_loop_after_retry_budget() {
        let cut = r#"{"name":"a","text":"cut"#;
        let rounds = (0..10).map(|_| call_round(&[cut], "length")).collect();
        let r = run_script(rounds, Mode::Ok, 30, None).await;
        assert_eq!(r.result.as_ref().map_err(String::as_str), Err("ERR_TOOL_LOOP_ABORTED"));
        assert_eq!(r.dispatched, 0);
        assert_eq!(tool_outputs(&r).len(), 5);
        assert!(tool_outputs(&r)[3].starts_with("ERR_ARG_RETRY_BUDGET"));
        assert!(tool_outputs(&r)[4].starts_with("ERR_ARG_RETRY_BUDGET"));
    }

    #[tokio::test]
    async fn tool_less_inference_strips_pseudo_tool_markup() {
        let prov = Arc::new(Scripted {
            rounds: Mutex::new(VecDeque::from(vec![text_round(
                "Podsumowanie.\n<tool_call>\n<function=note_write>\n</function>\n</tool_call>",
            )])),
        });
        let (emit, _rx) = Emitter::new();
        let (_tx, cancel) = watch::channel(false);
        let mut sess = Sess { id: "s".into(), conv: Conversation { messages: vec![Message::text(Role::User, "hi")] } };
        let inf = Arc::new(InferenceOperation {
            provider: prov,
            system_prompt: "sys".into(),
            model_config: ModelConfig::default(),
            tools: vec![],
            turn_id: "t".into(),
            stage: "interactive".into(),
        });
        StateMachine::new(vec![inf], 4).run(&mut sess, &Handler, &emit, cancel).await.unwrap();
        let m = sess.conv.messages.last().unwrap();
        assert_eq!(m.text_content(), "Podsumowanie.");
        assert_eq!(m.metadata.get("pseudo_tool_markup"), Some(&json!(true)));
    }

    #[tokio::test]
    async fn tool_less_inference_suppresses_native_tool_call_deltas() {
        let prov = Arc::new(Scripted {
            rounds: Mutex::new(VecDeque::from(vec![vec![
                ProviderStreamChunk::ToolCallDelta {
                    index: 0,
                    id: Some("c1".into()),
                    name: Some("note_write".into()),
                    arguments_delta: r#"{"name":"x","text":"y"}"#.into(),
                },
                ProviderStreamChunk::FinishReason("tool_calls".into()),
                ProviderStreamChunk::Done,
            ]])),
        });
        let (emit, _rx) = Emitter::new();
        let (_tx, cancel) = watch::channel(false);
        let mut sess = Sess { id: "s".into(), conv: Conversation { messages: vec![Message::text(Role::User, "hi")] } };
        let inf = Arc::new(InferenceOperation {
            provider: prov,
            system_prompt: "sys".into(),
            model_config: ModelConfig::default(),
            tools: vec![],
            turn_id: "t".into(),
            stage: "interactive".into(),
        });
        StateMachine::new(vec![inf], 1).run(&mut sess, &Handler, &emit, cancel).await.unwrap();
        let m = sess.conv.messages.last().unwrap();
        assert!(m.tool_requests().is_empty(), "tools=[] must never persist ToolRequests");
        assert!(!m.text_content().trim().is_empty());
        assert_eq!(m.metadata.get("suppressed_native_tool_calls"), Some(&json!(1)));
    }
}
