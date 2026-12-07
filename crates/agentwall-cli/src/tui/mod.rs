//! Controlling-TTY `ratatui` interactive approval UI and ANSI/BiDi sanitizer (`ADR-0002`, `INV-10`).
//!
//! Phase 3 Stage 2 implementation target (`feat/phase3-tui`): `TtyApprovalHandler` implementing
//! `agentwall_core::ApprovalHandler` directly over `/dev/tty` (Unix) or `CONIN$`/`CONOUT$`
//! (Windows) without touching MCP `stdin`/`stdout`, strict terminal escape & Unicode BiDi/Tag
//! sanitization, serialized non-blocking approval queue, high-risk confirmation friction, and
//! panic-safe RAII terminal restoration.
