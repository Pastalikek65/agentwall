#![deny(unsafe_op_in_unsafe_fn)]

//! Pre-execution shell AST command guard and cross-platform OS sandbox backends
//! (`bwrap`/Landlock on Linux, Seatbelt on macOS, Job Objects on Windows).
//!
//! # `unsafe` Policy (ADR-0003 / `INV-12`)
//!
//! This crate intentionally does **not** inherit workspace-level
//! `unsafe_code = "forbid"` so that Phase 4 OS FFI adapters (Linux Landlock
//! syscalls and Windows Job Object Win32 calls) can reside in tightly scoped
//! `platform::*::ffi` submodules under `#![deny(unsafe_op_in_unsafe_fn)]` and
//! mandatory `// SAFETY:` invariant proofs.
//!
//! Phase 1 workspace skeleton: contains zero `unsafe` code. Full `ShellGuard`
//! and `SandboxBackend` implementations land in Phase 4.
