//! Controlling-TTY `ratatui` interactive approval UI and ANSI/BiDi sanitizer (`ADR-0002`, `INV-10`).
//!
//! Provides:
//! - [`sanitize`]: linear-time ANSI CSI/OSC/DCS/APC/PM/SOS, C0/C1, bare-CR, Unicode `BiDi`, and
//!   zero-width / Tag character sanitizer with UTF-8-safe byte truncation (`INV-10`, `TM-07`).
//! - [`ui`]: pure `ratatui` prompt state machine ([`ApprovalPromptState`], [`PendingConfirmation`])
//!   and panic-free modal renderer ([`render_approval_ui`]).
//! - [`tty`]: out-of-band controlling-TTY [`TtyApprovalHandler`] implementing
//!   `agentwall_core::ApprovalHandler` over `/dev/tty` (Unix) or `CONIN$`/`CONOUT$` (Windows)
//!   without ever reading `stdin` or writing `stdout`.

pub mod sanitize;
pub mod tty;
pub mod ui;

pub use sanitize::{SanitizedPreview, sanitize_terminal_text};
pub use tty::{TtyApprovalConfig, TtyApprovalHandler, TtyPromptDriver};
pub use ui::{ApprovalPromptState, PendingConfirmation, render_approval_ui};
