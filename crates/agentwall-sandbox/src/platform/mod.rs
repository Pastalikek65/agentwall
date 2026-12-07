//! Platform-specific OS sandbox backends (`linux` bwrap/Landlock, `macos` Seatbelt, `windows` Job Objects).
//!
//! Phase 4 Stage 2 implementation target (`feat/phase4-sandbox`). Any `unsafe` OS FFI code MUST
//! reside strictly inside dedicated `platform::*::ffi` submodules with `#![deny(unsafe_op_in_unsafe_fn)]`
//! and documented `// SAFETY:` invariant proofs (`INV-12`).
