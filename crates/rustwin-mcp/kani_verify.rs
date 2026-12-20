//! Standalone Kani formal verification entry point for `rustwin-mcp` Constitutional Firewalls.
//!
//! Allows Amazon Kani (CBMC) on `ubuntu-latest` to symbolically verify the pure-Rust
//! `TaintPolicy` and `ImmutableControlPlaneGuard` modules without pulling in Windows-only
//! Win32 FFI from `rustwin-vram`. Zero external crates.

#![allow(dead_code)]

#[path = "src/json.rs"]
mod json;
#[path = "src/security.rs"]
mod security;
