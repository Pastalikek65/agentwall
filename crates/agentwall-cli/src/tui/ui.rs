//! Pure `ratatui` approval state machine and renderer (`ADR-0002`, `INV-10`, `TM-07`).
//!
//! Designed with zero direct terminal I/O so every state transition, high-risk confirmation latch,
//! scroll saturation, and layout size from `10x5` to `200x60` can be verified deterministically
//! using `ratatui::backend::TestBackend`.

use std::fmt::Write as _;
use std::time::Duration;

use agentwall_core::{Action, ApprovalOutcome, ApprovalRequest, AuditSeverity, Direction};
use agentwall_redact::Redactor;
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction as LayoutDirection, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};

use crate::tui::sanitize::{SanitizedPreview, sanitize_inline_text, sanitize_terminal_text};
use crate::tui::tty::TtyApprovalConfig;

/// Maximum sanitized byte length retained for single-line metadata fields.
const METADATA_MAX_BYTES: usize = 512;

/// Number of lines scrolled per `PageUp` / `PageDown` keypress.
const PAGE_SCROLL_STEP: u16 = 10;

/// Fail-closed placeholder shown when defense-in-depth redaction fails (e.g. `InputTooLarge`).
const REDACTOR_FAIL_CLOSED_PLACEHOLDER: &str =
    "[preview suppressed: input exceeded redactor scan limit]";

/// High-risk operator action armed for explicit second-step confirmation (`TM-07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PendingConfirmation {
    /// Armed single-call approval (`ApprovalOutcome::ApprovedOnce`).
    AllowOnce,
    /// Armed in-memory session approval (`ApprovalOutcome::ApprovedSession`).
    AllowSession,
    /// Armed single-call approval with mandatory redaction (`ApprovalOutcome::ApprovedWithRedaction`).
    RedactAndAllow,
}

impl PendingConfirmation {
    /// Converts this confirmed action into its final [`ApprovalOutcome`].
    pub const fn into_outcome(self) -> ApprovalOutcome {
        match self {
            Self::AllowOnce => ApprovalOutcome::ApprovedOnce,
            Self::AllowSession => ApprovalOutcome::ApprovedSession,
            Self::RedactAndAllow => ApprovalOutcome::ApprovedWithRedaction,
        }
    }

    /// Returns a concise uppercase label displayed inside the confirmation banner.
    pub const fn label(self) -> &'static str {
        match self {
            Self::AllowOnce => "ALLOW ONCE",
            Self::AllowSession => "SESSION ALLOW",
            Self::RedactAndAllow => "REDACT & ALLOW",
        }
    }
}

/// Pure, pre-sanitized state for a single interactive approval prompt.
///
/// Every untrusted string field (`server`, `target_summary`, `rule_id`, `reason`,
/// `payload_preview`) is passed through optional defense-in-depth secret redaction and
/// [`sanitize_terminal_text`] during construction; raw untrusted input is never retained
/// or rendered (`INV-10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalPromptState {
    action: Action,
    direction: Direction,
    severity: AuditSeverity,
    server: String,
    target_summary: String,
    rule_id: String,
    reason: String,
    payload_preview: String,
    payload_lines: Vec<String>,
    truncated_bytes: usize,
    stripped_escape_count: usize,
    redact_required_by_policy: bool,
    remaining_secs: u64,
    scroll_offset: u16,
    pending_confirmation: Option<PendingConfirmation>,
    allow_session_remember: bool,
    require_confirmation_for_high_risk: bool,
    pending_queue_depth: usize,
}

impl ApprovalPromptState {
    /// Constructs a fully sanitized prompt state from an [`ApprovalRequest`], runtime
    /// [`TtyApprovalConfig`], and optional defense-in-depth [`Redactor`].
    pub fn from_request(
        request: &ApprovalRequest,
        config: &TtyApprovalConfig,
        redactor: Option<&Redactor>,
    ) -> Self {
        let mut total_stripped = 0usize;

        let raw_server = request.target.server.as_deref().unwrap_or("<none>");
        let server_san = redact_and_sanitize(
            raw_server,
            METADATA_MAX_BYTES,
            config.sanitize_terminal_escapes,
            true,
            redactor,
        );
        total_stripped = total_stripped.saturating_add(server_san.stripped_sequences);

        let raw_target = request.target.display_summary();
        let target_san = redact_and_sanitize(
            &raw_target,
            METADATA_MAX_BYTES,
            config.sanitize_terminal_escapes,
            true,
            redactor,
        );
        total_stripped = total_stripped.saturating_add(target_san.stripped_sequences);

        let raw_rule = request
            .evaluation
            .winning_rule_id
            .as_deref()
            .unwrap_or("<default>");
        let rule_san = redact_and_sanitize(
            raw_rule,
            METADATA_MAX_BYTES,
            config.sanitize_terminal_escapes,
            true,
            redactor,
        );
        total_stripped = total_stripped.saturating_add(rule_san.stripped_sequences);

        let reason_san = redact_and_sanitize(
            &request.evaluation.reason,
            METADATA_MAX_BYTES,
            config.sanitize_terminal_escapes,
            true,
            redactor,
        );
        total_stripped = total_stripped.saturating_add(reason_san.stripped_sequences);

        let payload_san = redact_and_sanitize(
            &request.redacted_preview,
            config.max_preview_bytes,
            config.sanitize_terminal_escapes,
            false,
            redactor,
        );
        total_stripped = total_stripped.saturating_add(payload_san.stripped_sequences);

        let payload_lines = if payload_san.text.is_empty() {
            Vec::new()
        } else {
            payload_san.text.lines().map(ToOwned::to_owned).collect()
        };

        let timeout = effective_timeout(request, config);
        let remaining_secs = ceil_seconds(timeout);

        Self {
            action: request.action,
            direction: request.direction,
            severity: request.severity,
            server: server_san.text,
            target_summary: target_san.text,
            rule_id: rule_san.text,
            reason: reason_san.text,
            payload_preview: payload_san.text,
            payload_lines,
            truncated_bytes: payload_san.truncated_bytes,
            stripped_escape_count: total_stripped,
            redact_required_by_policy: request.evaluation.redact_payload,
            remaining_secs,
            scroll_offset: 0,
            pending_confirmation: None,
            allow_session_remember: config.allow_session_remember,
            require_confirmation_for_high_risk: config.require_confirmation_for_high_risk,
            pending_queue_depth: 0,
        }
    }

    /// Returns the mediated [`Action`].
    pub const fn action(&self) -> Action {
        self.action
    }

    /// Returns the traffic [`Direction`].
    pub const fn direction(&self) -> Direction {
        self.direction
    }

    /// Returns the effective [`AuditSeverity`].
    pub const fn severity(&self) -> AuditSeverity {
        self.severity
    }

    /// Returns the sanitized MCP server label (or `"<none>"`).
    pub fn server(&self) -> &str {
        &self.server
    }

    /// Returns the sanitized target summary.
    pub fn target_summary(&self) -> &str {
        &self.target_summary
    }

    /// Returns the sanitized winning rule ID (or `"<default>"`).
    pub fn rule_id(&self) -> &str {
        &self.rule_id
    }

    /// Returns the sanitized policy reason string.
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// Returns the sanitized, bounded payload preview text.
    pub fn payload_preview(&self) -> &str {
        &self.payload_preview
    }

    /// Returns the pre-split sanitized payload lines.
    pub fn payload_lines(&self) -> &[String] {
        &self.payload_lines
    }

    /// Returns the number of payload bytes omitted by truncation (`0` if untruncated).
    pub const fn truncated_bytes(&self) -> usize {
        self.truncated_bytes
    }

    /// Returns the cumulative count of stripped escape sequences and disallowed controls across
    /// all untrusted fields in this prompt.
    pub const fn stripped_escape_count(&self) -> usize {
        self.stripped_escape_count
    }

    /// Returns `true` if policy evaluation also requires payload redaction on approval.
    pub const fn redact_required_by_policy(&self) -> bool {
        self.redact_required_by_policy
    }

    /// Returns the remaining timeout countdown in whole seconds.
    pub const fn remaining_secs(&self) -> u64 {
        self.remaining_secs
    }

    /// Updates the displayed countdown timer from the remaining [`Duration`].
    pub const fn set_remaining(&mut self, remaining: Duration) {
        self.remaining_secs = ceil_seconds(remaining);
    }

    /// Returns the current vertical scroll offset (in lines) for the payload preview pane.
    pub const fn scroll_offset(&self) -> u16 {
        self.scroll_offset
    }

    /// Returns the currently armed high-risk confirmation action, if any.
    pub const fn pending_confirmation(&self) -> Option<PendingConfirmation> {
        self.pending_confirmation
    }

    /// Returns `true` if the operator is permitted to choose session-scoped approval (`[S]`).
    pub const fn allow_session_remember(&self) -> bool {
        self.allow_session_remember
    }

    /// Returns `true` if this prompt requires explicit two-step confirmation before approval.
    pub const fn requires_high_risk_confirmation(&self) -> bool {
        self.require_confirmation_for_high_risk && self.severity.is_high_risk()
    }

    /// Returns the number of additional prompts waiting behind this prompt in the queue.
    pub const fn pending_queue_depth(&self) -> usize {
        self.pending_queue_depth
    }

    /// Sets the count of additional prompts queued behind this active prompt.
    pub const fn set_pending_queue_depth(&mut self, depth: usize) {
        self.pending_queue_depth = depth;
    }

    /// Processes a single [`KeyEvent`] and returns `Some(ApprovalOutcome)` once the operator
    /// reaches a final decision.
    ///
    /// Strictly ignores non-[`KeyEventKind::Press`] events (such as Windows `Release` events)
    /// and ignores modified hotkeys other than `Ctrl+C` (immediate deny).
    pub fn handle_key(&mut self, key: KeyEvent) -> Option<ApprovalOutcome> {
        if key.kind != KeyEventKind::Press {
            return None;
        }

        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c' | 'C'))
        {
            self.pending_confirmation = None;
            return Some(ApprovalOutcome::Denied);
        }

        // Reject unrelated Ctrl/Alt chord shortcuts so terminal/tmux prefixes cannot
        // accidentally trigger approvals.
        if key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            return None;
        }

        if let Some(pending) = self.pending_confirmation {
            return match key.code {
                KeyCode::Char('y' | 'Y') | KeyCode::Enter => {
                    self.pending_confirmation = None;
                    Some(pending.into_outcome())
                }
                KeyCode::Char('n' | 'N') | KeyCode::Esc => {
                    self.pending_confirmation = None;
                    None
                }
                KeyCode::Char('d' | 'D') => {
                    self.pending_confirmation = None;
                    Some(ApprovalOutcome::Denied)
                }
                other => {
                    self.handle_scroll_key(other);
                    None
                }
            };
        }

        match key.code {
            KeyCode::Char('a' | 'A') => self.request_or_commit(PendingConfirmation::AllowOnce),
            KeyCode::Char('s' | 'S') => {
                if self.allow_session_remember {
                    self.request_or_commit(PendingConfirmation::AllowSession)
                } else {
                    None
                }
            }
            KeyCode::Char('r' | 'R') => self.request_or_commit(PendingConfirmation::RedactAndAllow),
            KeyCode::Char('d' | 'D') | KeyCode::Esc => Some(ApprovalOutcome::Denied),
            other => {
                self.handle_scroll_key(other);
                None
            }
        }
    }

    fn request_or_commit(&mut self, action: PendingConfirmation) -> Option<ApprovalOutcome> {
        if self.requires_high_risk_confirmation() {
            self.pending_confirmation = Some(action);
            None
        } else {
            Some(action.into_outcome())
        }
    }

    fn handle_scroll_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Up | KeyCode::Char('k' | 'K') => {
                self.scroll_offset = self.scroll_offset.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j' | 'J') => {
                let max = self.max_scroll_offset();
                self.scroll_offset = self.scroll_offset.saturating_add(1).min(max);
            }
            KeyCode::PageUp => {
                self.scroll_offset = self.scroll_offset.saturating_sub(PAGE_SCROLL_STEP);
            }
            KeyCode::PageDown => {
                let max = self.max_scroll_offset();
                self.scroll_offset = self.scroll_offset.saturating_add(PAGE_SCROLL_STEP).min(max);
            }
            KeyCode::Home => {
                self.scroll_offset = 0;
            }
            KeyCode::End => {
                self.scroll_offset = self.max_scroll_offset();
            }
            _ => {}
        }
    }

    fn max_scroll_offset(&self) -> u16 {
        u16::try_from(self.payload_lines.len().saturating_sub(1)).unwrap_or(u16::MAX)
    }
}

/// Computes the effective fail-closed prompt timeout from an [`ApprovalRequest`] and
/// [`TtyApprovalConfig`].
pub(crate) fn effective_timeout(request: &ApprovalRequest, config: &TtyApprovalConfig) -> Duration {
    if config.timeout.is_zero() {
        Duration::ZERO
    } else if request.timeout_seconds == 0 {
        config.timeout
    } else {
        config
            .timeout
            .min(Duration::from_secs(request.timeout_seconds))
    }
}

const fn ceil_seconds(duration: Duration) -> u64 {
    if duration.is_zero() {
        0
    } else {
        duration
            .as_secs()
            .saturating_add(if duration.subsec_nanos() > 0 { 1 } else { 0 })
    }
}

fn redact_and_sanitize(
    raw: &str,
    max_bytes: usize,
    strip_escapes: bool,
    inline: bool,
    redactor: Option<&Redactor>,
) -> SanitizedPreview {
    let pass1 = match redactor {
        Some(r) => match r.redact_str(raw) {
            Ok(res) => res.redacted,
            Err(_) => REDACTOR_FAIL_CLOSED_PLACEHOLDER.to_owned(),
        },
        None => raw.to_owned(),
    };

    let mut sanitized = if inline {
        sanitize_inline_text(&pass1, max_bytes, strip_escapes)
    } else {
        sanitize_terminal_text(&pass1, max_bytes, strip_escapes)
    };

    // Defense-in-depth second pass when escapes/invisibles were stripped so an attacker
    // cannot split a secret token with ANSI CSI or zero-width characters to dodge pass 1.
    if sanitized.stripped_sequences > 0 {
        if let Some(r) = redactor {
            match r.redact_str(&sanitized.text) {
                Ok(res) => {
                    sanitized.text = res.redacted;
                }
                Err(_) => {
                    REDACTOR_FAIL_CLOSED_PLACEHOLDER.clone_into(&mut sanitized.text);
                }
            }
        }
    }

    sanitized
}

/// Renders the interactive approval modal cleanly into `frame` without panicking at any
/// terminal dimensions (from `10x5` or smaller up to `200x60`+).
pub fn render_approval_ui(frame: &mut Frame<'_>, state: &ApprovalPromptState) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }

    if area.height < 10 || area.width < 24 {
        render_compact_ui(frame, area, state);
        return;
    }

    let has_warning = state.stripped_escape_count > 0;
    let has_confirm = state.pending_confirmation.is_some();
    let bordered_meta = area.height >= 15;
    let footer_lines: u16 = if area.width < 78 { 2 } else { 1 };

    let mut constraints = Vec::with_capacity(6);
    constraints.push(Constraint::Length(1)); // Header bar
    if has_warning {
        constraints.push(Constraint::Length(1)); // Escape-stripped security warning bar
    }
    constraints.push(Constraint::Length(if bordered_meta { 7 } else { 4 })); // Metadata block
    if has_confirm {
        let confirm_height = if area.height >= 16 && area.width >= 48 {
            3
        } else {
            2
        };
        constraints.push(Constraint::Length(confirm_height));
    }
    constraints.push(Constraint::Min(2)); // Scrollable payload preview
    constraints.push(Constraint::Length(footer_lines)); // Bottom keybinding bar

    let chunks = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints(constraints)
        .split(area);

    let mut idx = 0usize;
    render_header(frame, chunks[idx], state);
    idx += 1;

    if has_warning {
        render_escape_warning(frame, chunks[idx], state.stripped_escape_count);
        idx += 1;
    }

    render_metadata(frame, chunks[idx], state, bordered_meta);
    idx += 1;

    if let Some(pending) = state.pending_confirmation {
        render_confirmation_banner(frame, chunks[idx], pending, chunks[idx].height >= 3);
        idx += 1;
    }

    render_payload_preview(frame, chunks[idx], state);
    idx += 1;

    render_footer(frame, chunks[idx], state);
}

fn render_compact_ui(frame: &mut Frame<'_>, area: Rect, state: &ApprovalPromptState) {
    let chunks = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(area);

    let sev_label = severity_badge(state.severity);
    let sev_style = severity_style(state.severity);

    let header = Line::from(vec![
        Span::styled(
            "AGENTWALL ",
            Style::default()
                .fg(Color::White)
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!("[{sev_label}]"), sev_style),
        Span::styled(
            format!(" {}s", state.remaining_secs),
            Style::default()
                .fg(Color::Yellow)
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        ),
    ]);
    frame.render_widget(
        Paragraph::new(header).style(Style::default().bg(Color::DarkGray)),
        chunks[0],
    );

    if chunks.len() > 1 && chunks[1].height > 0 {
        let mut body_lines = Vec::new();
        if let Some(pending) = state.pending_confirmation {
            body_lines.push(Line::from(Span::styled(
                format!(
                    "HIGH-RISK CONFIRMATION: [Y]/Enter {} | [N]/Esc | [D]",
                    pending.label()
                ),
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )));
        } else {
            if state.stripped_escape_count > 0 {
                body_lines.push(Line::from(Span::styled(
                    format!(
                        "⚠ {} escape sequences stripped",
                        state.stripped_escape_count
                    ),
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                )));
            }
            body_lines.push(Line::from(format!(
                "{} | {}",
                state.action.as_str(),
                state.rule_id
            )));
            if !state.payload_preview.is_empty() {
                body_lines.push(Line::from(state.payload_preview.clone()));
            }
        }
        frame.render_widget(
            Paragraph::new(body_lines)
                .wrap(Wrap { trim: false })
                .scroll((state.scroll_offset, 0)),
            chunks[1],
        );
    }

    if chunks.len() > 2 && chunks[2].height > 0 {
        let footer_text = if state.pending_confirmation.is_some() {
            "[Y]Confirm [N]Cancel [D]Deny"
        } else if state.allow_session_remember {
            "[A]Once [S]Sess [R]Red [D]Deny"
        } else {
            "[A]Once [R]Red [D]Deny"
        };
        frame.render_widget(
            Paragraph::new(footer_text).style(
                Style::default()
                    .fg(Color::White)
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD),
            ),
            chunks[2],
        );
    }
}

fn render_header(frame: &mut Frame<'_>, area: Rect, state: &ApprovalPromptState) {
    let header_bg = if matches!(state.severity, AuditSeverity::Critical) {
        Color::Red
    } else {
        Color::DarkGray
    };
    let bar_style = Style::default().fg(Color::White).bg(header_bg);

    let title = if area.width >= 54 {
        " AGENTWALL // APPROVAL REQUIRED "
    } else {
        " AGENTWALL "
    };

    let mut spans = vec![
        Span::styled(title, bar_style.add_modifier(Modifier::BOLD)),
        Span::styled(
            format!(" {} ", severity_badge(state.severity)),
            severity_style(state.severity),
        ),
        Span::styled(
            format!("  ⏱ {}s", state.remaining_secs),
            Style::default()
                .fg(Color::Yellow)
                .bg(header_bg)
                .add_modifier(Modifier::BOLD),
        ),
    ];

    if state.pending_queue_depth > 0 {
        spans.push(Span::styled(
            format!("  +{} queued", state.pending_queue_depth),
            Style::default()
                .fg(Color::Cyan)
                .bg(header_bg)
                .add_modifier(Modifier::BOLD),
        ));
    }

    frame.render_widget(Paragraph::new(Line::from(spans)).style(bar_style), area);
}

fn render_escape_warning(frame: &mut Frame<'_>, area: Rect, count: usize) {
    let label = if count == 1 {
        " ⚠ 1 escape sequence stripped (terminal spoofing defense active) ".to_owned()
    } else {
        format!(" ⚠ {count} escape sequences stripped (terminal spoofing defense active) ")
    };
    let style = Style::default()
        .fg(Color::Black)
        .bg(Color::Yellow)
        .add_modifier(Modifier::BOLD);
    frame.render_widget(Paragraph::new(label).style(style), area);
}

fn render_metadata(frame: &mut Frame<'_>, area: Rect, state: &ApprovalPromptState, bordered: bool) {
    let label_style = Style::default()
        .fg(Color::Cyan)
        .add_modifier(Modifier::BOLD);
    let value_style = Style::default().fg(Color::White);

    let action_desc = match state.action.mcp_method() {
        Some(method) => format!("{} ({method}) [{}]", state.action.as_str(), state.direction),
        None => format!("{} [{}]", state.action.as_str(), state.direction),
    };

    let lines = if bordered {
        vec![
            Line::from(vec![
                Span::styled("Action : ", label_style),
                Span::styled(action_desc, value_style),
            ]),
            Line::from(vec![
                Span::styled("Server : ", label_style),
                Span::styled(state.server.as_str(), value_style),
            ]),
            Line::from(vec![
                Span::styled("Target : ", label_style),
                Span::styled(state.target_summary.as_str(), value_style),
            ]),
            Line::from(vec![
                Span::styled("Rule ID: ", label_style),
                Span::styled(state.rule_id.as_str(), value_style),
            ]),
            Line::from(vec![
                Span::styled("Reason : ", label_style),
                Span::styled(state.reason.as_str(), value_style),
            ]),
        ]
    } else {
        vec![
            Line::from(vec![
                Span::styled("Action: ", label_style),
                Span::styled(action_desc, value_style),
                Span::styled(" | Server: ", label_style),
                Span::styled(state.server.as_str(), value_style),
            ]),
            Line::from(vec![
                Span::styled("Target: ", label_style),
                Span::styled(state.target_summary.as_str(), value_style),
            ]),
            Line::from(vec![
                Span::styled("Rule  : ", label_style),
                Span::styled(state.rule_id.as_str(), value_style),
            ]),
            Line::from(vec![
                Span::styled("Reason: ", label_style),
                Span::styled(state.reason.as_str(), value_style),
            ]),
        ]
    };

    let widget = if bordered {
        Paragraph::new(lines).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray))
                .title(Span::styled(
                    " Request Metadata ",
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                )),
        )
    } else {
        Paragraph::new(lines)
    };

    frame.render_widget(widget, area);
}

fn render_confirmation_banner(
    frame: &mut Frame<'_>,
    area: Rect,
    pending: PendingConfirmation,
    bordered: bool,
) {
    let text = format!(
        "HIGH-RISK CONFIRMATION: Press [Y]/Enter to confirm {}, [N]/Esc to cancel, [D] to deny",
        pending.label()
    );
    let banner_style = Style::default()
        .fg(Color::Black)
        .bg(Color::Yellow)
        .add_modifier(Modifier::BOLD);

    let paragraph = Paragraph::new(text)
        .style(banner_style)
        .wrap(Wrap { trim: true });

    let widget = if bordered {
        paragraph.block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Red).add_modifier(Modifier::BOLD))
                .title(Span::styled(
                    " High-Risk Confirmation Required ",
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                )),
        )
    } else {
        paragraph
    };

    frame.render_widget(widget, area);
}

fn render_payload_preview(frame: &mut Frame<'_>, area: Rect, state: &ApprovalPromptState) {
    let total_lines = state.payload_lines.len();
    let mut title = String::from(" Payload / Arguments Preview ");
    if state.redact_required_by_policy {
        title.push_str("[REDACT POLICY] ");
    }
    if total_lines > 0 {
        let current = usize::from(state.scroll_offset)
            .saturating_add(1)
            .min(total_lines);
        let _ = write!(title, "[line {current}/{total_lines}] ");
    }

    let show_line_numbers = area.width >= 28;
    let lines: Vec<Line<'_>> = if state.payload_lines.is_empty() {
        vec![Line::from(Span::styled(
            "<empty payload>",
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        state
            .payload_lines
            .iter()
            .enumerate()
            .map(|(idx, line)| {
                if show_line_numbers {
                    Line::from(vec![
                        Span::styled(
                            format!("{:>4} | ", idx + 1),
                            Style::default().fg(Color::DarkGray),
                        ),
                        Span::styled(line.as_str(), Style::default().fg(Color::White)),
                    ])
                } else {
                    Line::from(Span::styled(
                        line.as_str(),
                        Style::default().fg(Color::White),
                    ))
                }
            })
            .collect()
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(Span::styled(
            title,
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ));

    let paragraph = Paragraph::new(lines)
        .block(block)
        .scroll((state.scroll_offset, 0));

    frame.render_widget(paragraph, area);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, state: &ApprovalPromptState) {
    let key_style = Style::default()
        .fg(Color::Black)
        .bg(Color::Cyan)
        .add_modifier(Modifier::BOLD);
    let deny_key_style = Style::default()
        .fg(Color::White)
        .bg(Color::Red)
        .add_modifier(Modifier::BOLD);
    let label_style = Style::default().fg(Color::White).bg(Color::DarkGray);

    let mut spans = vec![
        Span::styled(" [A] ", key_style),
        Span::styled(" Allow once  ", label_style),
    ];

    if state.allow_session_remember {
        spans.push(Span::styled(" [S] ", key_style));
        spans.push(Span::styled(" Session allow  ", label_style));
    }

    spans.push(Span::styled(" [R] ", key_style));
    spans.push(Span::styled(" Redact & allow  ", label_style));
    spans.push(Span::styled(" [D] ", deny_key_style));
    spans.push(Span::styled(" Deny  ", label_style));
    spans.push(Span::styled(" [↑/↓] ", key_style));
    spans.push(Span::styled(" Scroll ", label_style));

    let footer = Paragraph::new(Line::from(spans))
        .style(label_style)
        .wrap(Wrap { trim: false });

    frame.render_widget(footer, area);
}

const fn severity_badge(severity: AuditSeverity) -> &'static str {
    match severity {
        AuditSeverity::Info => "INFO",
        AuditSeverity::Low => "LOW",
        AuditSeverity::Medium => "MEDIUM",
        AuditSeverity::High => "HIGH",
        AuditSeverity::Critical => "CRITICAL",
    }
}

fn severity_style(severity: AuditSeverity) -> Style {
    match severity {
        AuditSeverity::Info => Style::default()
            .fg(Color::Black)
            .bg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
        AuditSeverity::Low => Style::default()
            .fg(Color::Black)
            .bg(Color::Green)
            .add_modifier(Modifier::BOLD),
        AuditSeverity::Medium => Style::default()
            .fg(Color::Black)
            .bg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
        AuditSeverity::High => Style::default()
            .fg(Color::White)
            .bg(Color::Magenta)
            .add_modifier(Modifier::BOLD),
        AuditSeverity::Critical => Style::default()
            .fg(Color::White)
            .bg(Color::Red)
            .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
    }
}
