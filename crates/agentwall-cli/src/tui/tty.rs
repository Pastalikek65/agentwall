//! Controlling-TTY [`ApprovalHandler`] backend (`ADR-0002`, `INV-10`).
//!
//! Opens the process's controlling terminal directly — `/dev/tty` on Unix or `CONIN$` + `CONOUT$`
//! (both opened with `read(true).write(true)` / `GENERIC_READ | GENERIC_WRITE`) on Windows — so
//! interactive `ratatui` approvals **never** touch `stdin` or `stdout`, preserving byte-exact MCP
//! JSON-RPC stdio framing under `#![forbid(unsafe_code)]`.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use agentwall_core::{ApprovalHandler, ApprovalOutcome, ApprovalRequest, BoxFuture, CoreError};
use agentwall_policy::{ApprovalConfig, PolicyConfig, TtyMode};
use agentwall_redact::Redactor;
use crossterm::event::{self, Event};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use tokio::sync::Mutex as AsyncMutex;

use crate::tui::ui::{ApprovalPromptState, effective_timeout, render_approval_ui};

/// Polling cadence used to refresh the countdown clock and detect deadline expiry cleanly.
const EVENT_POLL_TICK: Duration = Duration::from_millis(100);

/// Runtime configuration for [`TtyApprovalHandler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtyApprovalConfig {
    /// Controlling terminal acquisition mode (`auto`, `tty_only`, or `headless_deny`).
    pub tty_mode: TtyMode,
    /// Maximum operator response wait before failing closed to [`ApprovalOutcome::TimedOut`].
    pub timeout: Duration,
    /// Strip ANSI/VT escape sequences, C0/C1 controls, and Unicode `BiDi`/Tag chars (`INV-10`).
    pub sanitize_terminal_escapes: bool,
    /// Maximum sanitized preview bytes rendered in the approval UI.
    pub max_preview_bytes: usize,
    /// Permit operator to choose `[S]` Session allow (`ApprovalOutcome::ApprovedSession`).
    pub allow_session_remember: bool,
    /// Require two-step confirmation for `High` / `Critical` severity requests (`TM-07`).
    pub require_confirmation_for_high_risk: bool,
}

impl Default for TtyApprovalConfig {
    fn default() -> Self {
        Self::from_approval_config(&ApprovalConfig::default())
    }
}

impl TtyApprovalConfig {
    /// Builds a [`TtyApprovalConfig`] from a validated [`PolicyConfig`]'s `[approval]` section.
    pub fn from_policy(policy: &PolicyConfig) -> Self {
        Self::from_approval_config(&policy.approval)
    }

    /// Builds a [`TtyApprovalConfig`] directly from an [`ApprovalConfig`].
    pub fn from_approval_config(approval: &ApprovalConfig) -> Self {
        Self {
            tty_mode: approval.tty_mode,
            timeout: Duration::from_secs(approval.timeout_seconds),
            sanitize_terminal_escapes: approval.sanitize_terminal_escapes,
            max_preview_bytes: approval.max_preview_bytes,
            allow_session_remember: approval.allow_session_remember,
            require_confirmation_for_high_risk: approval.require_confirmation_for_high_risk,
        }
    }
}

/// Low-level blocking controlling-TTY prompt runner used by [`TtyApprovalHandler`].
///
/// The default production driver opens `/dev/tty` (Unix) or `CONIN$`/`CONOUT$` (Windows) and
/// runs the interactive `ratatui` event loop with an RAII terminal-restoration guard. Custom
/// implementations may be supplied via [`TtyApprovalHandler::with_driver`] for deterministic
/// headless, redaction, and concurrency tests.
pub trait TtyPromptDriver: Send + Sync {
    /// Probes whether a controlling terminal is currently openable.
    fn probe_available(&self) -> bool;

    /// Executes one blocking approval prompt for a pre-sanitized [`ApprovalPromptState`].
    ///
    /// Returns:
    /// - `Ok(None)` when no controlling TTY is available (fails closed according to `tty_mode`)
    /// - `Ok(Some(outcome))` when the prompt completes (approved, denied, or timed out)
    /// - `Err(CoreError)` on unrecoverable terminal I/O failure.
    fn run_prompt(
        &self,
        state: ApprovalPromptState,
        timeout: Duration,
    ) -> Result<Option<ApprovalOutcome>, CoreError>;
}

/// Interactive controlling-TTY [`ApprovalHandler`] (`ADR-0002`, `INV-10`).
///
/// - Never reads `stdin` or writes `stdout`.
/// - Serializes concurrent `ASK` prompts behind an async mutex (`tokio::sync::Mutex`) and tracks
///   pending queue depth cleanly even across task cancellation.
/// - Executes all blocking TTY I/O inside [`tokio::task::spawn_blocking`] so Tokio workers stay
///   responsive for concurrent `ALLOW`/`DENY` traffic.
/// - Fails closed on missing TTY, timeout expiry, or I/O error.
pub struct TtyApprovalHandler {
    config: TtyApprovalConfig,
    redactor: Option<Arc<Redactor>>,
    prompt_mutex: Arc<AsyncMutex<()>>,
    waiting_count: Arc<AtomicUsize>,
    driver: Arc<dyn TtyPromptDriver>,
}

impl fmt::Debug for TtyApprovalHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TtyApprovalHandler")
            .field("config", &self.config)
            .field("has_redactor", &self.redactor.is_some())
            .field("waiting_count", &self.waiting_count.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl TtyApprovalHandler {
    /// Creates a new [`TtyApprovalHandler`] backed by the operating system's controlling TTY
    /// (`/dev/tty` on Unix, `CONIN$`/`CONOUT$` on Windows).
    pub fn new(config: TtyApprovalConfig, redactor: Option<Arc<Redactor>>) -> Self {
        Self::with_driver(config, redactor, Arc::new(SystemTtyDriver))
    }

    /// Creates a [`TtyApprovalHandler`] with a custom [`TtyPromptDriver`] (primarily for
    /// deterministic integration testing without requiring a live interactive console).
    pub fn with_driver(
        config: TtyApprovalConfig,
        redactor: Option<Arc<Redactor>>,
        driver: Arc<dyn TtyPromptDriver>,
    ) -> Self {
        Self {
            config,
            redactor,
            prompt_mutex: Arc::new(AsyncMutex::new(())),
            waiting_count: Arc::new(AtomicUsize::new(0)),
            driver,
        }
    }

    /// Returns the active [`TtyApprovalConfig`].
    pub const fn config(&self) -> &TtyApprovalConfig {
        &self.config
    }

    /// Probes whether the current process has an openable controlling terminal (`/dev/tty` on
    /// Unix, `CONIN$` and `CONOUT$` on Windows) without touching `stdin` or `stdout`.
    ///
    /// Intended for startup validation when `[approval].tty_mode = "tty_only"` so commands such
    /// as `agentwall mcp` can fail closed immediately if launched detached.
    pub fn probe_controlling_tty() -> bool {
        open_controlling_tty().is_ok()
    }

    /// Probes availability through this handler's configured [`TtyPromptDriver`].
    pub fn is_tty_available(&self) -> bool {
        self.driver.probe_available()
    }
}

impl ApprovalHandler for TtyApprovalHandler {
    fn request_approval(
        &self,
        request: ApprovalRequest,
    ) -> BoxFuture<'_, Result<ApprovalOutcome, CoreError>> {
        Box::pin(async move {
            if self.config.tty_mode == TtyMode::HeadlessDeny {
                return Ok(ApprovalOutcome::HeadlessDenied);
            }

            let mut queue_guard = QueueCounterGuard::enter(Arc::clone(&self.waiting_count));
            let _serial_guard = self.prompt_mutex.lock().await;
            let queued_behind = queue_guard.release();

            let timeout = effective_timeout(&request, &self.config);
            if timeout.is_zero() {
                return Ok(ApprovalOutcome::TimedOut);
            }

            let mut state =
                ApprovalPromptState::from_request(&request, &self.config, self.redactor.as_deref());
            state.set_pending_queue_depth(queued_behind);

            let driver = Arc::clone(&self.driver);
            let run_result = tokio::task::spawn_blocking(move || driver.run_prompt(state, timeout))
                .await
                .map_err(|err| {
                    CoreError::Approval(format!("interactive approval worker task failed: {err}"))
                })??;

            match run_result {
                Some(outcome) => Ok(outcome),
                None => match self.config.tty_mode {
                    TtyMode::Auto | TtyMode::HeadlessDeny => Ok(ApprovalOutcome::HeadlessDenied),
                    TtyMode::TtyOnly => Err(CoreError::Approval(
                        "controlling TTY is unavailable under tty_mode = \"tty_only\" (fail-closed)"
                            .to_owned(),
                    )),
                },
            }
        })
    }
}

/// Cancellation-safe RAII counter tracking how many approval requests are queued for the TTY.
struct QueueCounterGuard {
    counter: Arc<AtomicUsize>,
    active: bool,
}

impl QueueCounterGuard {
    fn enter(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self {
            counter,
            active: true,
        }
    }

    /// Releases this task's queued slot upon acquiring the prompt mutex and returns the count
    /// of *other* tasks still waiting behind it.
    fn release(&mut self) -> usize {
        if self.active {
            self.active = false;
            self.counter
                .fetch_sub(1, Ordering::SeqCst)
                .saturating_sub(1)
        } else {
            self.counter.load(Ordering::SeqCst)
        }
    }
}

impl Drop for QueueCounterGuard {
    fn drop(&mut self) {
        if self.active {
            self.counter.fetch_sub(1, Ordering::SeqCst);
            self.active = false;
        }
    }
}

/// Production controlling-TTY driver opening `/dev/tty` (Unix) or `CONIN$`/`CONOUT$` (Windows).
struct SystemTtyDriver;

impl TtyPromptDriver for SystemTtyDriver {
    fn probe_available(&self) -> bool {
        open_controlling_tty().is_ok()
    }

    fn run_prompt(
        &self,
        mut state: ApprovalPromptState,
        timeout: Duration,
    ) -> Result<Option<ApprovalOutcome>, CoreError> {
        let Ok(tty) = open_controlling_tty() else {
            return Ok(None);
        };

        let mut guard = TtySessionGuard::enter(tty).map_err(|err| {
            CoreError::Approval(format!(
                "failed to initialize controlling TTY approval session: {err}"
            ))
        })?;

        let deadline = Instant::now() + timeout;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Ok(Some(ApprovalOutcome::TimedOut));
            }
            let remaining = deadline.saturating_duration_since(now);
            state.set_remaining(remaining);

            guard
                .terminal
                .draw(|frame| render_approval_ui(frame, &state))
                .map_err(|err| {
                    CoreError::Approval(format!("failed to render approval UI to TTY: {err}"))
                })?;

            let wait = remaining.min(EVENT_POLL_TICK);
            match event::poll(wait) {
                Ok(true) => match event::read() {
                    Ok(Event::Key(key)) => {
                        if let Some(outcome) = state.handle_key(key) {
                            return Ok(Some(outcome));
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        return Err(CoreError::Approval(format!(
                            "failed to read controlling TTY input event: {err}"
                        )));
                    }
                },
                Ok(false) => {}
                Err(err) => {
                    return Err(CoreError::Approval(format!(
                        "failed to poll controlling TTY input: {err}"
                    )));
                }
            }
        }
    }
}

/// Platform handles to the process's controlling terminal, isolated from `stdin`/`stdout`.
struct ControllingTty {
    output: File,
    #[cfg(windows)]
    input: File,
}

#[cfg(unix)]
fn open_controlling_tty() -> io::Result<ControllingTty> {
    let output = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    Ok(ControllingTty { output })
}

#[cfg(windows)]
fn open_controlling_tty() -> io::Result<ControllingTty> {
    // Open both CONIN$ and CONOUT$ with GENERIC_READ | GENERIC_WRITE (ADR-0002) so Win32
    // console queries and key-event reads operate directly on the controlling console rather
    // than redirected MCP stdin/stdout pipes.
    let input = OpenOptions::new().read(true).write(true).open("CONIN$")?;
    let output = OpenOptions::new().read(true).write(true).open("CONOUT$")?;
    Ok(ControllingTty { output, input })
}

#[cfg(not(any(unix, windows)))]
fn open_controlling_tty() -> io::Result<ControllingTty> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "controlling TTY acquisition is unsupported on this platform",
    ))
}

/// RAII terminal session guard guaranteeing raw mode, alternate screen, and cursor visibility
/// are always restored on normal exit, timeout, error, or unwind.
struct TtySessionGuard {
    terminal: Terminal<CrosstermBackend<File>>,
    raw_mode_enabled: bool,
    alt_screen_entered: bool,
    #[cfg(windows)]
    _input: File,
}

impl TtySessionGuard {
    fn enter(tty: ControllingTty) -> io::Result<Self> {
        let ControllingTty {
            output,
            #[cfg(windows)]
            input,
        } = tty;

        let backend = CrosstermBackend::new(output);
        let terminal = Terminal::new(backend)?;

        let mut guard = Self {
            terminal,
            raw_mode_enabled: false,
            alt_screen_entered: false,
            #[cfg(windows)]
            _input: input,
        };

        enable_raw_mode()?;
        guard.raw_mode_enabled = true;

        execute!(guard.terminal.backend_mut(), EnterAlternateScreen)?;
        guard.alt_screen_entered = true;

        guard.terminal.hide_cursor()?;
        guard.terminal.clear()?;

        Ok(guard)
    }
}

impl Drop for TtySessionGuard {
    fn drop(&mut self) {
        if self.alt_screen_entered {
            let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
            self.alt_screen_entered = false;
        }
        let _ = self.terminal.show_cursor();
        let _ = self.terminal.backend_mut().flush();
        if self.raw_mode_enabled {
            let _ = disable_raw_mode();
            self.raw_mode_enabled = false;
        }
    }
}
