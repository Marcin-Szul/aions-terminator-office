//! # aions-revolver
//!
//! One deterministic "tool revolver" for local LLM agents (pure Rust, no model in the loop):
//! - [`revolver`]: chambers from JSON, native commands without a shell, scripts from one directory, a fresh
//!   timestamped report; state snapshots in a git repo (commit only on change) with "what changed since last time".
//! - [`fire`]: run the planned steps in parallel (std threads) with your own tool callback.
//! - [`live_engram`]: "state over time" facts from the state repo, looked up in microseconds with `aions-engram`.
//! - [`clock`]: dependency-free civil time and UK stamps.

pub mod clock;
pub mod fire;
pub mod live_engram;
pub mod revolver;
