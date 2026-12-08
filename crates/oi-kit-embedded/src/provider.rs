// darkstar-header-v1 | AUTHOR: Consigliere (Gravi, right-pty-1) | 2026-12-02 | oi-kit Provider trait & OpenAI-compat SSE client
// Licensed under the Apache License, Version 2.0 (see LICENSE-APACHE).
// Derived from aaif-goose/goose@c56d53e53e3ad917f10c23493b83168c5c13113e; modified by AIONS (2026-12-02)
// to remove rmcp/zstd/local-inference/context-management dependencies for embedded Terminator use.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};

pub type ProviderFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MessagePart {
    Text { text: String },
    Reasoning { text: String },
    ToolRequest { call: ToolCall },
    ToolResponse {
        call_id: String,
        tool_name: String,
        output: String,
        is_error: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    pub parts: Vec<MessagePart>,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
}

impl Message {
    pub fn text(role: Role, text: impl Into<String>) -> Self {
        Self {
            role,
            parts: vec![MessagePart::Text { text: text.into() }],
            metadata: BTreeMap::new(),
        }
    }

    pub fn text_content(&self) -> String {
        let mut out = String::new();
        for p in &self.parts {
            if let MessagePart::Text { text } = p {
                out.push_str(text);
            }
        }
        out
    }

    pub fn tool_requests(&self) -> Vec<ToolCall> {
        self.parts
            .iter()
            .filter_map(|p| match p {
                MessagePart::ToolRequest { call } => Some(call.clone()),
                _ => None,
            })
            .collect()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Conversation {
    pub messages: Vec<Message>,
}

impl Conversation {
    pub fn push(&mut self, msg: Message) {
        self.messages.push(msg);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub reasoning_tokens: u64,
    pub cache_read_tokens: u64,
    #[serde(default)]
    pub predicted_n: Option<u64>,
    #[serde(default)]
    pub prompt_n: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModelConfig {
    pub model_id: String,
    pub temperature: Option<f32>,
    pub max_tokens: Option<u32>,
    pub extra_headers: BTreeMap<String, String>,
    pub extra_body: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProviderResponseMeta {
    pub gear_used: Option<String>,
    pub session_id: Option<String>,
    pub turn_id: Option<String>,
    pub model_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ProviderStreamChunk {
    ResponseMeta(ProviderResponseMeta),
    TextDelta(String),
    ReasoningDelta(String),
    ToolCallDelta {
        index: usize,
        id: Option<String>,
        name: Option<String>,
        arguments_delta: String,
    },
    Usage(TokenUsage),
    /// AIONS 2026-12-06 (tool reliability P0): the model's `finish_reason` (`stop`, `tool_calls`, `length`, ...).
    /// Without it a tool call cut off at the output limit was indistinguishable from a complete one.
    FinishReason(String),
    Done,
}

/// Core streaming `Provider` contract derived from `oi-kit-provider-types`.
pub trait Provider: Send + Sync {
    fn name(&self) -> &str;

    fn stream_chat<'a>(
        &'a self,
        system_prompt: &'a str,
        messages: &'a [Message],
        tools: &'a [ToolDefinition],
        config: &'a ModelConfig,
        cancel: watch::Receiver<bool>,
    ) -> ProviderFuture<'a, Result<mpsc::Receiver<Result<ProviderStreamChunk, String>>, String>>;
}

/// Lightweight OpenAI-compatible `/v1/chat/completions` SSE provider for AIONS OS distro models.
pub struct OpenAiCompatProvider {
    pub host: String,
    pub api_key: Option<String>,
    pub provider_name: String,
}

impl OpenAiCompatProvider {
    pub fn new(host: impl Into<String>, api_key: Option<String>) -> Self {
        Self {
            host: host.into(),
            api_key,
            provider_name: "openai-compat".into(),
        }
    }
}

pub fn messages_to_openai_json(system_prompt: &str, messages: &[Message]) -> Vec<Value> {
    let mut out = Vec::with_capacity(messages.len() + 1);
    if !system_prompt.is_empty() {
        out.push(json!({ "role": "system", "content": system_prompt }));
    }
    for m in messages {
        match m.role {
            Role::System => out.push(json!({ "role": "system", "content": m.text_content() })),
            Role::User => out.push(json!({ "role": "user", "content": m.text_content() })),
            Role::Assistant => {
                let text = m.text_content();
                let calls = m.tool_requests();
                if calls.is_empty() {
                    out.push(json!({ "role": "assistant", "content": text }));
                } else {
                    let tc_json: Vec<Value> = calls
                        .into_iter()
                        .map(|c| {
                            json!({
                                "id": c.id,
                                "type": "function",
                                "function": {
                                    "name": c.name,
                                    // A malformed (never-run) call is replayed as `{}`, never as the internal sentinel.
                                    "arguments": crate::tool_args::arguments_for_wire(&c.arguments),
                                }
                            })
                        })
                        .collect();
                    out.push(json!({
                        "role": "assistant",
                        "content": if text.is_empty() { Value::Null } else { json!(text) },
                        "tool_calls": tc_json,
                    }));
                }
            }
            Role::Tool => {
                for p in &m.parts {
                    if let MessagePart::ToolResponse {
                        call_id,
                        tool_name,
                        output,
                        ..
                    } = p
                    {
                        out.push(json!({
                            "role": "tool",
                            "tool_call_id": call_id,
                            "name": tool_name,
                            "content": output,
                        }));
                    }
                }
            }
        }
    }
    out
}

/// Resolves when the cancel flag is set. A dropped sender is NOT a cancellation (nobody can cancel any more).
/// Upper bound for one HTTP chunk of the B2 SSE stream (allocation guard against a hostile/garbled size line).
pub const MAX_SSE_CHUNK_BYTES: usize = 16 * 1024 * 1024;

async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

pub async fn stream_openai_sse_over_tcp(
    host: &str,
    path: &str,
    headers: &BTreeMap<String, String>,
    body_json: &Value,
    mut cancel: watch::Receiver<bool>,
) -> Result<mpsc::Receiver<Result<ProviderStreamChunk, String>>, String> {
    // AIONS 2026-12-06 (tool reliability P1): the handshake (connect, send, wait for the status line + headers) was NOT
    // cancellable. llama-server only answers once prefill is done (60-90 s on a big context), so `/stop` during prefill
    // was ignored until the first byte arrived. The handshake now races the cancel signal.
    let handshake = async {
        let mut stream = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(host))
            .await
            .map_err(|_| format!("connect timeout {host}"))?
            .map_err(|e| format!("connect {host}: {e}"))?;

        let body_str = body_json.to_string();
        let mut req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Type: application/json\r\nAccept: text/event-stream\r\nContent-Length: {}\r\n",
            body_str.len()
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");

        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write hdr: {e}"))?;
        stream
            .write_all(body_str.as_bytes())
            .await
            .map_err(|e| format!("write body: {e}"))?;
        stream.flush().await.map_err(|e| format!("flush: {e}"))?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        let n = reader
            .read_line(&mut status_line)
            .await
            .map_err(|e| format!("read status: {e}"))?;
        if n == 0 {
            return Err(format!("EOF before HTTP status from {host}{path}"));
        }
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);

        let mut meta = ProviderResponseMeta::default();
        let mut is_chunked = false;
        loop {
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .await
                .map_err(|e| format!("read hdr line: {e}"))?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vt = v.trim().to_string();
                match kl.as_str() {
                    "x-aions-gear-used" => meta.gear_used = Some(vt),
                    "x-aions-session-id" => meta.session_id = Some(vt),
                    "x-aions-turn-id" => meta.turn_id = Some(vt),
                    "transfer-encoding" if vt.to_ascii_lowercase().contains("chunked") => {
                        is_chunked = true;
                    }
                    _ => {}
                }
            }
        }

        if status_code != 200 {
            let mut err_body = String::new();
            let _ = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut err_body)).await;
            return Err(format!("HTTP {status_code} from {host}{path}: {}", err_body.trim()));
        }

        Ok::<_, String>((reader, meta, is_chunked))
    };
    let (mut reader, meta, is_chunked) = tokio::select! {
        r = handshake => r?,
        _ = wait_cancelled(&mut cancel) => return Err("ERR_CANCELLED".to_string()),
    };

    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(async move {
        let _ = tx.send(Ok(ProviderStreamChunk::ResponseMeta(meta))).await;
        // Klaudia QC R4 (QC-T3K-R4-003): buffer BYTES and decode only complete lines. The candidate decoded each
        // HTTP chunk on its own, so a multi-byte char (e.g. Polish "ł") split across chunks became U+FFFD.
        let mut sse_buf: Vec<u8> = Vec::new();
        // Klaudia 2026-12-08 (AIONS-Engram v1.7, Codex 1221275101879928): EVERY await on the socket (chunk size
        // line, chunk body, chunk CRLF, plain SSE line) and every send into `tx` races the cancel watch and
        // `tx.closed()`. A cancel / closed receiver in the middle of an incomplete chunk used to wait in
        // `read_exact` until B2 sent the rest; now `break` drops `reader` and the TCP socket closes at once. The
        // cancel notice is a non-blocking `try_send`, so a full 64-slot queue cannot hold the socket open.
        macro_rules! race {
            ($fut:expr) => {
                tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel) => {
                        let _ = tx.try_send(Err("ERR_CANCELLED".into()));
                        break;
                    }
                    _ = tx.closed() => break,
                    r = $fut => r,
                }
            };
        }
        loop {
            if *cancel.borrow() {
                let _ = tx.try_send(Err("ERR_CANCELLED".into()));
                break;
            }
            if is_chunked {
                let mut size_line = String::new();
                let read_res = race!(reader.read_line(&mut size_line));
                match read_res {
                    Ok(0) => {
                        // Klaudia QC R4 (QC-T3K-R4-004): EOF before `data: [DONE]` is a truncated stream (dropped
                        // connection, upstream crash), not a complete answer. The candidate reported a clean Done.
                        let _ = race!(tx.send(Err("ERR_STREAM_ENDED_BEFORE_DONE".into())));
                        break;
                    }
                    Ok(_) => {
                        let hex_str = size_line.trim().split(';').next().unwrap_or("").trim();
                        if hex_str.is_empty() {
                            continue;
                        }
                        let Ok(chunk_len) = usize::from_str_radix(hex_str, 16) else {
                            continue;
                        };
                        if chunk_len == 0 {
                            // QC-T3K-R4-004: HTTP body ended without the SSE `[DONE]` sentinel.
                            let _ = race!(tx.send(Err("ERR_STREAM_ENDED_BEFORE_DONE".into())));
                            break;
                        }
                        if chunk_len > MAX_SSE_CHUNK_BYTES {
                            let _ = race!(tx.send(Err(format!(
                                "ERR_CHUNK_TOO_LARGE: {chunk_len} > {MAX_SSE_CHUNK_BYTES}"
                            ))));
                            break;
                        }
                        let mut data = vec![0u8; chunk_len];
                        if let Err(e) = race!(reader.read_exact(&mut data)) {
                            let _ = race!(tx.send(Err(format!("chunked read: {e}"))));
                            break;
                        }
                        let mut crlf = [0u8; 2];
                        let _ = race!(reader.read_exact(&mut crlf));
                        sse_buf.extend_from_slice(&data);
                        while let Some(nl) = sse_buf.iter().position(|&b| b == b'\n') {
                            let raw: Vec<u8> = sse_buf.drain(..=nl).collect();
                            let line = String::from_utf8_lossy(&raw).trim().to_string();
                            if race!(handle_sse_line(&line, &tx)) {
                                return;
                            }
                        }
                    }
                    Err(e) => {
                        let _ = race!(tx.send(Err(format!("sse chunk hdr: {e}"))));
                        break;
                    }
                }
            } else {
                let mut line = String::new();
                let read_res = race!(reader.read_line(&mut line));
                match read_res {
                    Ok(0) => {
                        // Klaudia QC R4 (QC-T3K-R4-004): EOF before `data: [DONE]` is a truncated stream (dropped
                        // connection, upstream crash), not a complete answer. The candidate reported a clean Done.
                        let _ = race!(tx.send(Err("ERR_STREAM_ENDED_BEFORE_DONE".into())));
                        break;
                    }
                    Ok(_) => {
                        if race!(handle_sse_line(line.trim(), &tx)) {
                            return;
                        }
                    }
                    Err(e) => {
                        let _ = race!(tx.send(Err(format!("sse read: {e}"))));
                        break;
                    }
                }
            }
        }
    });
    Ok(rx)
}

async fn handle_sse_line(
    trimmed: &str,
    tx: &mpsc::Sender<Result<ProviderStreamChunk, String>>,
) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    let Some(data) = trimmed.strip_prefix("data:") else {
        return false;
    };
    let payload = data.trim();
    if payload == "[DONE]" {
        let _ = tx.send(Ok(ProviderStreamChunk::Done)).await;
        return true;
    }
    let Ok(val) = serde_json::from_str::<Value>(payload) else {
        return false;
    };
    let timings = val.get("timings");
    let t_pred = timings.and_then(|t| t.get("predicted_n")).and_then(|x| x.as_u64());
    let t_prompt = timings.and_then(|t| t.get("prompt_n")).and_then(|x| x.as_u64());
    let t_cache = timings.and_then(|t| t.get("cache_n")).and_then(|x| x.as_u64());
    if let Some(usage) = val.get("usage") {
        let tu = TokenUsage {
            input_tokens: usage.get("prompt_tokens").and_then(|x| x.as_u64()).unwrap_or(0),
            output_tokens: usage.get("completion_tokens").and_then(|x| x.as_u64()).unwrap_or(0),
            reasoning_tokens: usage
                .pointer("/completion_tokens_details/reasoning_tokens")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            cache_read_tokens: usage
                .pointer("/prompt_tokens_details/cached_tokens")
                .and_then(|x| x.as_u64())
                .or(t_cache)
                .unwrap_or(0),
            predicted_n: t_pred,
            prompt_n: t_prompt,
        };
        let _ = tx.send(Ok(ProviderStreamChunk::Usage(tu))).await;
    } else if let Some(pred) = t_pred {
        let pn = t_prompt.unwrap_or(0);
        let cn = t_cache.unwrap_or(0);
        let tu = TokenUsage {
            input_tokens: pn + cn,
            output_tokens: pred,
            reasoning_tokens: 0,
            cache_read_tokens: cn,
            predicted_n: Some(pred),
            prompt_n: t_prompt,
        };
        let _ = tx.send(Ok(ProviderStreamChunk::Usage(tu))).await;
    }
    if let Some(delta) = val.pointer("/choices/0/delta") {
        if let Some(rc) = delta.get("reasoning_content").and_then(|x| x.as_str()) {
            if !rc.is_empty() {
                let _ = tx
                    .send(Ok(ProviderStreamChunk::ReasoningDelta(rc.to_string())))
                    .await;
            }
        }
        if let Some(txt) = delta.get("content").and_then(|x| x.as_str()) {
            if !txt.is_empty() {
                let _ = tx
                    .send(Ok(ProviderStreamChunk::TextDelta(txt.to_string())))
                    .await;
            }
        }
        if let Some(tcs) = delta.get("tool_calls").and_then(|x| x.as_array()) {
            for tc in tcs {
                let index = tc.get("index").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
                let id = tc.get("id").and_then(|x| x.as_str()).map(String::from);
                let name = tc
                    .pointer("/function/name")
                    .and_then(|x| x.as_str())
                    .map(String::from);
                let arguments_delta = tc
                    .pointer("/function/arguments")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                let _ = tx
                    .send(Ok(ProviderStreamChunk::ToolCallDelta {
                        index,
                        id,
                        name,
                        arguments_delta,
                    }))
                    .await;
            }
        }
    }
    if let Some(fr) = val.pointer("/choices/0/finish_reason").and_then(|x| x.as_str()) {
        if !fr.is_empty() {
            let _ = tx.send(Ok(ProviderStreamChunk::FinishReason(fr.to_string()))).await;
        }
    }
    false
}

impl Provider for OpenAiCompatProvider {
    fn name(&self) -> &str {
        &self.provider_name
    }

    fn stream_chat<'a>(
        &'a self,
        system_prompt: &'a str,
        messages: &'a [Message],
        tools: &'a [ToolDefinition],
        config: &'a ModelConfig,
        cancel: watch::Receiver<bool>,
    ) -> ProviderFuture<'a, Result<mpsc::Receiver<Result<ProviderStreamChunk, String>>, String>> {
        Box::pin(async move {
            let mut headers = config.extra_headers.clone();
            if let Some(key) = &self.api_key {
                headers.insert("Authorization".into(), format!("Bearer {key}"));
            }
            let mut body = json!({
                "model": config.model_id,
                "stream": true,
                "messages": messages_to_openai_json(system_prompt, messages),
            });
            if let Some(t) = config.temperature {
                body["temperature"] = json!(t);
            }
            if let Some(mt) = config.max_tokens {
                body["max_tokens"] = json!(mt);
            }
            if !tools.is_empty() {
                let tool_defs: Vec<Value> = tools
                    .iter()
                    .map(|t| {
                        json!({
                            "type": "function",
                            "function": {
                                "name": t.name,
                                "description": t.description,
                                "parameters": t.input_schema,
                            }
                        })
                    })
                    .collect();
                body["tools"] = json!(tool_defs);
            }
            for (k, v) in &config.extra_body {
                body[k] = v.clone();
            }
            stream_openai_sse_over_tcp(&self.host, "/v1/chat/completions", &headers, &body, cancel)
                .await
        })
    }
}

#[cfg(test)]
mod finish_reason_tests {
    use super::*;

    async fn feed(line: &str) -> Vec<ProviderStreamChunk> {
        let (tx, mut rx) = mpsc::channel(16);
        let stop = handle_sse_line(line, &tx).await;
        drop(tx);
        let mut out = Vec::new();
        while let Some(c) = rx.recv().await {
            out.push(c.unwrap());
        }
        assert!(!stop || line.contains("[DONE]"));
        out
    }

    #[tokio::test]
    async fn sse_finish_reason_length_is_surfaced() {
        let chunks = feed(r#"data: {"choices":[{"index":0,"delta":{},"finish_reason":"length"}]}"#).await;
        assert!(chunks.iter().any(|c| matches!(c, ProviderStreamChunk::FinishReason(r) if r == "length")), "{chunks:?}");
    }

    #[tokio::test]
    async fn sse_finish_reason_null_is_ignored_and_deltas_still_flow() {
        let chunks = feed(r#"data: {"choices":[{"index":0,"delta":{"content":"hej"},"finish_reason":null}]}"#).await;
        assert!(chunks.iter().any(|c| matches!(c, ProviderStreamChunk::TextDelta(t) if t == "hej")));
        assert!(!chunks.iter().any(|c| matches!(c, ProviderStreamChunk::FinishReason(_))));
    }

    #[tokio::test]
    async fn sse_finish_reason_arrives_after_the_last_tool_call_delta() {
        let line = r#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{}"}}]},"finish_reason":"tool_calls"}]}"#;
        let chunks = feed(line).await;
        let tc = chunks.iter().position(|c| matches!(c, ProviderStreamChunk::ToolCallDelta { .. })).unwrap();
        let fr = chunks.iter().position(|c| matches!(c, ProviderStreamChunk::FinishReason(_))).unwrap();
        assert!(tc < fr);
    }
}

#[cfg(test)]
mod handshake_cancel_tests {
    use super::*;
    use std::time::Instant;

    /// llama-server answers only after prefill. A stop pressed during that wait must interrupt the request at once.
    #[tokio::test]
    async fn cancel_interrupts_a_stalled_handshake_promptly() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let _silent_server = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await; // never answers
        });
        let (tx, rx) = watch::channel(false);
        let t0 = Instant::now();
        let req = tokio::spawn(async move { stream_openai_sse_over_tcp(&addr, "/v1/chat/completions", &BTreeMap::new(), &json!({"model":"m"}), rx).await.err() });
        tokio::time::sleep(Duration::from_millis(250)).await;
        tx.send(true).unwrap();
        let err = req.await.unwrap();
        assert_eq!(err.as_deref(), Some("ERR_CANCELLED"));
        assert!(t0.elapsed() < Duration::from_secs(3), "took {:?}", t0.elapsed());
    }

    #[tokio::test]
    async fn a_dropped_cancel_sender_is_not_a_cancellation() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let _srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
            let body = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
            let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{body}").as_bytes()).await;
        });
        let (tx, rx) = watch::channel(false);
        drop(tx); // nobody can cancel any more
        let mut chunks = stream_openai_sse_over_tcp(&addr, "/v1/chat/completions", &BTreeMap::new(), &json!({"model":"m"}), rx).await.expect("stream must start");
        let mut text = String::new();
        let mut finish = None;
        while let Some(c) = chunks.recv().await {
            match c.unwrap() {
                ProviderStreamChunk::TextDelta(t) => text.push_str(&t),
                ProviderStreamChunk::FinishReason(f) => finish = Some(f),
                ProviderStreamChunk::Done => break,
                _ => {}
            }
        }
        assert_eq!(text, "ok");
        assert_eq!(finish.as_deref(), Some("stop"));
    }

    /// Mock B2: 200 + chunked, chunk size `size_line` and only `sent` body bytes, then waits for the client to close.
    async fn partial_chunk_server(
        size_line: &'static str,
        sent: usize,
    ) -> (
        String,
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Receiver<std::io::Result<usize>>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let (sent_tx, sent_rx) = tokio::sync::oneshot::channel();
        let (eof_tx, eof_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 8192];
            let _ = s.read(&mut buf).await;
            let mut out = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{size_line}\r\n").into_bytes();
            out.extend(std::iter::repeat_n(b'a', sent));
            s.write_all(&out).await.unwrap();
            let _ = sent_tx.send(());
            let mut one = [0u8; 16];
            let r = tokio::time::timeout(Duration::from_secs(2), s.read(&mut one))
                .await
                .unwrap_or_else(|_| {
                    Err(std::io::Error::other("timeout: socket left open mid-chunk"))
                });
            let _ = eof_tx.send(r);
        });
        (addr, sent_rx, eof_rx)
    }

    /// v1.7: cancel while `read_exact` waits for the rest of an incomplete chunk closes the socket at once.
    #[tokio::test]
    async fn cancel_mid_incomplete_chunk_closes_the_socket() {
        let (addr, sent_rx, eof_rx) = partial_chunk_server("400", 16).await;
        let (tx, rx) = watch::channel(false);
        let mut chunks = stream_openai_sse_over_tcp(
            &addr,
            "/v1/chat/completions",
            &BTreeMap::new(),
            &json!({"model":"m"}),
            rx,
        )
        .await
        .expect("headers arrived");
        sent_rx.await.unwrap();
        assert!(matches!(
            chunks.recv().await,
            Some(Ok(ProviderStreamChunk::ResponseMeta(_)))
        ));
        tokio::time::sleep(Duration::from_millis(50)).await; // transport is now inside read_exact(0x400)
        tx.send(true).unwrap();
        assert_eq!(
            eof_rx.await.unwrap().expect("read"),
            0,
            "real EOF before the chunk was completed"
        );
        assert!(matches!(chunks.recv().await, Some(Err(ref e)) if e == "ERR_CANCELLED"));
        assert!(chunks.recv().await.is_none());
    }

    /// v1.7: the consumer closing its receiver mid-chunk (no cancel signal at all) also closes the socket.
    #[tokio::test]
    async fn closed_receiver_mid_incomplete_chunk_closes_the_socket() {
        let (addr, sent_rx, eof_rx) = partial_chunk_server("400", 16).await;
        let (_tx, rx) = watch::channel(false);
        let mut chunks = stream_openai_sse_over_tcp(
            &addr,
            "/v1/chat/completions",
            &BTreeMap::new(),
            &json!({"model":"m"}),
            rx,
        )
        .await
        .expect("headers arrived");
        sent_rx.await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        chunks.close();
        assert_eq!(eof_rx.await.unwrap().expect("read"), 0);
    }

    /// v1.7: a chunk size above MAX_SSE_CHUNK_BYTES is refused before allocating.
    #[tokio::test]
    async fn oversized_chunk_is_refused_before_allocation() {
        let (addr, _sent_rx, eof_rx) = partial_chunk_server("7fffffffffff", 0).await;
        let (_tx, rx) = watch::channel(false);
        let mut chunks = stream_openai_sse_over_tcp(
            &addr,
            "/v1/chat/completions",
            &BTreeMap::new(),
            &json!({"model":"m"}),
            rx,
        )
        .await
        .expect("headers arrived");
        let mut err = None;
        while let Some(c) = chunks.recv().await {
            if let Err(e) = c {
                err = Some(e);
            }
        }
        assert!(
            err.as_deref()
                .is_some_and(|e| e.starts_with("ERR_CHUNK_TOO_LARGE")),
            "{err:?}"
        );
        assert_eq!(eof_rx.await.unwrap().expect("read"), 0);
    }
}
