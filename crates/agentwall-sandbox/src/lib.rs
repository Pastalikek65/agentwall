#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

//! Pre-execution shell AST command guard and honest cross-platform OS sandbox backends
//! (`bwrap`/Landlock on Linux, Seatbelt on macOS, Job Objects on Windows; `ADR-0003`, `INV-11`).
//!
//! # `unsafe` Policy (`INV-12`)
//!
//! Every pure-Rust module ([`error`], [`env`], [`backend`], [`shell_guard`]) enforces
//! `#[forbid(unsafe_code)]` at compile time. `unsafe` is permitted **solely** inside isolated
//! `platform::*::ffi` OS adapter submodules under `#![deny(unsafe_op_in_unsafe_fn)]` and
//! mandatory `// SAFETY:` proofs.

#[forbid(unsafe_code)]
pub mod backend;
#[forbid(unsafe_code)]
pub mod env;
#[forbid(unsafe_code)]
pub mod error;
pub mod platform;
#[forbid(unsafe_code)]
pub mod shell_guard;

pub use backend::{
    SandboxBackend, SandboxRunResult, SandboxSpec, expand_path_vars, expand_path_vars_with_home,
};
pub use env::{
    DEFAULT_SECRET_ENV_DENYLIST_GLOBS, EnvScrubConfig, scrub_current_process_env, scrub_environment,
};
pub use error::SandboxError;
