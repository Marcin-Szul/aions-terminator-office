// darkstar-header-v1 | AUTHOR: Consigliere (Gravi, right-pty-1) | 2026-12-02 | Embedded oi-kit core (derived from aaif-goose/goose@c56d53e, Apache-2.0)
// Licensed under the Apache License, Version 2.0 (see LICENSE-APACHE).
// Derived from aaif-goose/goose@c56d53e53e3ad917f10c23493b83168c5c13113e; modified by AIONS (2026-12-02)
// to remove rmcp/zstd/local-inference/context-management dependencies for embedded Terminator use.

pub mod provider;
pub mod runtime;
pub mod tool_args;

pub use provider::{
    Conversation, Message, MessagePart, ModelConfig, OpenAiCompatProvider, Provider,
    ProviderFuture, ProviderResponseMeta, ProviderStreamChunk, Role, TokenUsage, ToolCall,
    ToolDefinition,
};
pub use runtime::{
    ConversationEffect, EffectHandler, Emitter, InferenceOperation, MachineSession, Operation,
    OperationFuture, OperationOutcome, RuntimeEvent, SessionLoader, StateMachine, ToolOperation,
    ToolProvider, ToolResult,
};
