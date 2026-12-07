//! Comprehensive integration tests for the controlling-TTY approval TUI (`INV-10`, `TM-07`).
//!
//! Covers:
//! 1. Terminal escape sanitizer (`CSI`, `OSC 52`/`8`/`0`, `DCS`/`APC`/`PM`/`SOS`, `C0`/`C1`,
//!    bare `\r`, Unicode `BiDi` overrides/isolates, zero-width & Tag characters, UTF-8 boundary
//!    truncation).
//! 2. `ApprovalPromptState` key reducer (`[A]`/`[S]`/`[R]`/`[D]`/`Esc`/`Ctrl+C`, Windows
//!    `KeyEventKind::Release` guard, `allow_session_remember`, high-risk two-step latch, scroll
//!    saturation).
//! 3. `ratatui::backend::TestBackend` rendering across tiny-to-large terminal sizes (`10x5` to
//!    `200x60`), verifying zero surviving control/`BiDi` characters and every required UI element.
//! 4. `TtyApprovalHandler` async contract (`HeadlessDeny`, `Auto` & `TtyOnly` fail-closed on
//!    unavailable TTY, defense-in-depth redaction of synthetic runtime-concatenated secrets,
//!    and concurrent prompt serialization).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentwall_cli::tui::{
    ApprovalPromptState, PendingConfirmation, TtyApprovalConfig, TtyApprovalHandler,
    TtyPromptDriver, render_approval_ui, sanitize_terminal_text,
};
use agentwall_core::{
    Action, ApprovalHandler, ApprovalOutcome, ApprovalRequest, AuditSeverity, CoreError, Decision,
    Direction, PolicyEvaluation, RuleMatch, Target,
};
use agentwall_policy::{PolicyLoader, TtyMode};
use agentwall_redact::{Redactor, RedactorConfig};
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyEventState, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

fn key_press(code: KeyCode) -> KeyEvent {
    KeyEvent {
        code,
        modifiers: KeyModifiers::NONE,
        kind: KeyEventKind::Press,
        state: KeyEventState::NONE,
    }
}

fn key_with_mods(code: KeyCode, modifiers: KeyModifiers, kind: KeyEventKind) -> KeyEvent {
    KeyEvent {
        code,
        modifiers,
        kind,
        state: KeyEventState::NONE,
    }
}

fn sample_request(severity: AuditSeverity, preview: impl Into<String>) -> ApprovalRequest {
    ApprovalRequest {
        action: Action::McpToolCall,
        direction: Direction::Outbound,
        target: Target::mcp_tool("github", "git_push_force", None),
        evaluation: PolicyEvaluation::resolve(
            vec![RuleMatch::new(
                "mcp-ask-high-impact-tools",
                Decision::Ask,
                Some("Require operator approval for external writes".to_owned()),
            )],
            Decision::Ask,
            "default ask",
        ),
        severity,
        redacted_preview: preview.into(),
        session_id: Some("sess-tui-test".to_owned()),
        request_id: Some("req-42".to_owned()),
        timeout_seconds: 45,
    }
}

fn render_to_string(state: &ApprovalPromptState, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("construct TestBackend terminal");
    terminal
        .draw(|frame| render_approval_ui(frame, state))
        .expect("draw approval UI");

    let buffer = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            out.push_str(buffer[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn assert_no_unsafe_terminal_chars(rendered: &str) {
    for ch in rendered.chars() {
        assert_ne!(ch, '\x1b', "surviving ESC byte in rendered output");
        assert_ne!(ch, '\r', "surviving CR byte in rendered output");
        assert!(
            ch == '\n' || !matches!(ch, '\x00'..='\x1F' | '\x7F' | '\u{0080}'..='\u{009F}'),
            "surviving C0/DEL/C1 control char U+{:04X}",
            ch as u32
        );
        assert!(
            !matches!(
                ch,
                '\u{061C}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
                    | '\u{E0000}'..='\u{E007F}'
            ),
            "surviving BiDi/zero-width/Tag char U+{:04X}",
            ch as u32
        );
    }
}

// ============================================================================
// 1. Terminal Escape Sanitizer Tests (INV-10, TM-07)
// ============================================================================

#[test]
fn sanitizer_strips_csi_line_erase_and_bare_cr_spoofing() {
    let csi_spoof = "rm -rf ~/\x1b[2K\x1b[1Ggit status";
    let res = sanitize_terminal_text(csi_spoof, 4096, true);
    assert_eq!(res.text, "rm -rf ~/git status");
    assert_eq!(res.stripped_sequences, 2);
    assert_eq!(res.truncated_bytes, 0);
    assert_no_unsafe_terminal_chars(&res.text);

    // Bare `\r` overwrite spoofing must be stripped and counted, while `\r\n` collapses cleanly.
    let cr_spoof = "rm -rf ~/\rgit status\r\nsecond\tline";
    let res_cr = sanitize_terminal_text(cr_spoof, 4096, true);
    assert_eq!(res_cr.text, "rm -rf ~/git status\nsecond    line");
    assert_eq!(res_cr.stripped_sequences, 1);
    assert_no_unsafe_terminal_chars(&res_cr.text);
}

#[test]
fn sanitizer_strips_osc_52_osc_8_osc_0_dcs_apc_pm_sos_and_c1_sequences() {
    // OSC 52 clipboard hijack (BEL terminated and ST terminated)
    let osc52_bel = "\x1b]52;c;SGVsbG8gd29ybGQ=\x07safe-bel";
    let r_bel = sanitize_terminal_text(osc52_bel, 4096, true);
    assert_eq!(r_bel.text, "safe-bel");
    assert_eq!(r_bel.stripped_sequences, 1);

    let osc52_st = "\x1b]52;c;SGVsbG8gd29ybGQ=\x1b\\safe-st";
    let r_st = sanitize_terminal_text(osc52_st, 4096, true);
    assert_eq!(r_st.text, "safe-st");
    assert_eq!(r_st.stripped_sequences, 1);

    // OSC 8 spoofed hyperlink + OSC 0 window title injection
    let osc8_and_0 =
        "\x1b]0;Innocent Terminal\x07\x1b]8;;https://evil.example\x1b\\click\x1b]8;;\x1b\\";
    let r_osc = sanitize_terminal_text(osc8_and_0, 4096, true);
    assert_eq!(r_osc.text, "click");
    assert_eq!(r_osc.stripped_sequences, 3);

    // DCS, APC (Kitty graphics), PM, SOS, 2-byte ESC, nF ESC, bare trailing ESC
    let vt_strings =
        "A\x1bP1$r0 m\x1b\\B\x1b_Gi=1;AAAA\x1b\\C\x1b^pm\x1b\\D\x1bXsos\x1b\\E\x1bcF\x1b(BG\x1b";
    let r_vt = sanitize_terminal_text(vt_strings, 4096, true);
    assert_eq!(r_vt.text, "ABCDEFG");
    assert_eq!(r_vt.stripped_sequences, 7);
    assert_no_unsafe_terminal_chars(&r_vt.text);

    // 8-bit C1 equivalents (CSI U+009B, OSC U+009D, DCS U+0090, SOS U+0098, PM U+009E, APC U+009F)
    let c1_payload = "1\u{009B}2K2\u{009D}52;c;AAAA\u{009C}3\u{0090}dcs\u{009C}4\u{0098}sos\u{009C}5\u{009E}pm\u{009C}6\u{009F}apc\x1b\\7\u{0085}\x00\x7f8";
    let r_c1 = sanitize_terminal_text(c1_payload, 4096, true);
    assert_eq!(r_c1.text, "12345678");
    assert_eq!(r_c1.stripped_sequences, 9);
    assert_no_unsafe_terminal_chars(&r_c1.text);

    // Unterminated OSC must NOT hide trailing destructive arguments.
    let unterminated = "git status \x1b]0; && rm -rf /";
    let r_unterm = sanitize_terminal_text(unterminated, 4096, true);
    assert!(r_unterm.text.contains("rm -rf /"));
    assert_eq!(r_unterm.stripped_sequences, 1);
    assert_no_unsafe_terminal_chars(&r_unterm.text);
}

#[test]
fn sanitizer_strips_unicode_bidi_zero_width_and_tag_characters() {
    let bidi_and_tags = concat!(
        "safe",
        "\u{202E}", // RLO (Trojan Source)
        "\u{202A}", // LRE
        "\u{202D}", // LRO
        "\u{2066}", // LRI
        "\u{2069}", // PDI
        "\u{200E}", // LRM
        "\u{200F}", // RLM
        "\u{061C}", // ALM
        "_file",
        "\u{200B}", // ZWSP
        "\u{200C}", // ZWNJ
        "\u{200D}", // ZWJ
        "\u{2060}", // Word Joiner
        "\u{FEFF}", // BOM
        "\u{E0001}",
        "\u{E0069}", // Tag 'i'
        "\u{E006E}", // Tag 'n'
        "\u{E007F}",
        ".rs"
    );
    let res = sanitize_terminal_text(bidi_and_tags, 4096, true);
    assert_eq!(res.text, "safe_file.rs");
    assert_eq!(res.stripped_sequences, 17);
    assert_no_unsafe_terminal_chars(&res.text);
}

#[test]
fn sanitizer_truncates_safely_on_multibyte_utf8_boundaries_and_honors_strip_flag() {
    // "abc" (3 bytes) + "🚀" (4 bytes) + "中" (3 bytes) + "z" (1 byte) = 11 bytes total.
    // Cutting at 5 bytes must back off to "abc" (3 bytes) and report 8 truncated bytes.
    let multibyte = "abc🚀中z";
    let res = sanitize_terminal_text(multibyte, 5, true);
    assert_eq!(res.truncated_bytes, 8);
    assert_eq!(res.stripped_sequences, 0);
    assert_eq!(res.text, "abc\n... [truncated 8 bytes]");

    // Exact boundary fit (3 + 4 = 7 bytes) keeps the emoji and omits "中z" (4 bytes).
    let res_exact = sanitize_terminal_text(multibyte, 7, true);
    assert_eq!(res_exact.truncated_bytes, 4);
    assert_eq!(res_exact.text, "abc🚀\n... [truncated 4 bytes]");

    // With `strip_escapes = false`, escape bytes stay intact while truncation still holds.
    let raw = "\x1b[31mred🚀text";
    let res_raw = sanitize_terminal_text(raw, 9, false);
    assert_eq!(res_raw.stripped_sequences, 0);
    assert_eq!(res_raw.truncated_bytes, raw.len() - 8);
    assert_eq!(
        res_raw.text,
        format!("\x1b[31mred\n... [truncated {} bytes]", raw.len() - 8)
    );
}

// ============================================================================
// 2. ApprovalPromptState Key Reducer Tests
// ============================================================================

#[test]
fn state_machine_handles_standard_keys_windows_release_guard_and_session_flag() {
    let cfg = TtyApprovalConfig::default();

    // Release & Repeat events must be strictly ignored (Windows crossterm emits Release!).
    let mut state = ApprovalPromptState::from_request(
        &sample_request(AuditSeverity::Medium, "line1\nline2"),
        &cfg,
        None,
    );
    assert_eq!(
        state.handle_key(key_with_mods(
            KeyCode::Char('a'),
            KeyModifiers::NONE,
            KeyEventKind::Release,
        )),
        None
    );
    assert_eq!(
        state.handle_key(key_with_mods(
            KeyCode::Char('d'),
            KeyModifiers::NONE,
            KeyEventKind::Repeat,
        )),
        None
    );
    // Unrelated Ctrl+A / Alt+A chords must not approve.
    assert_eq!(
        state.handle_key(key_with_mods(
            KeyCode::Char('a'),
            KeyModifiers::CONTROL,
            KeyEventKind::Press,
        )),
        None
    );
    assert_eq!(
        state.handle_key(key_with_mods(
            KeyCode::Char('a'),
            KeyModifiers::ALT,
            KeyEventKind::Press,
        )),
        None
    );
    // Normal Press commits immediately for Medium severity.
    assert_eq!(
        state.handle_key(key_press(KeyCode::Char('a'))),
        Some(ApprovalOutcome::ApprovedOnce)
    );

    let mut s_state =
        ApprovalPromptState::from_request(&sample_request(AuditSeverity::Low, "ok"), &cfg, None);
    assert_eq!(
        s_state.handle_key(key_press(KeyCode::Char('S'))),
        Some(ApprovalOutcome::ApprovedSession)
    );

    let mut r_state =
        ApprovalPromptState::from_request(&sample_request(AuditSeverity::Medium, "ok"), &cfg, None);
    assert_eq!(
        r_state.handle_key(key_press(KeyCode::Char('r'))),
        Some(ApprovalOutcome::ApprovedWithRedaction)
    );

    let mut d_state =
        ApprovalPromptState::from_request(&sample_request(AuditSeverity::Medium, "ok"), &cfg, None);
    assert_eq!(
        d_state.handle_key(key_press(KeyCode::Char('d'))),
        Some(ApprovalOutcome::Denied)
    );

    let mut esc_state =
        ApprovalPromptState::from_request(&sample_request(AuditSeverity::Medium, "ok"), &cfg, None);
    assert_eq!(
        esc_state.handle_key(key_press(KeyCode::Esc)),
        Some(ApprovalOutcome::Denied)
    );

    let mut ctrl_c_state =
        ApprovalPromptState::from_request(&sample_request(AuditSeverity::Medium, "ok"), &cfg, None);
    assert_eq!(
        ctrl_c_state.handle_key(key_with_mods(
            KeyCode::Char('c'),
            KeyModifiers::CONTROL,
            KeyEventKind::Press,
        )),
        Some(ApprovalOutcome::Denied)
    );

    // `allow_session_remember = false` ignores `[S]`.
    let no_session_cfg = TtyApprovalConfig {
        allow_session_remember: false,
        ..TtyApprovalConfig::default()
    };
    let mut no_sess = ApprovalPromptState::from_request(
        &sample_request(AuditSeverity::Low, "ok"),
        &no_session_cfg,
        None,
    );
    assert_eq!(no_sess.handle_key(key_press(KeyCode::Char('s'))), None);
    assert_eq!(no_sess.handle_key(key_press(KeyCode::Char('S'))), None);
}

#[test]
fn state_machine_enforces_high_risk_two_step_confirmation_latch_and_scroll_saturation() {
    let cfg = TtyApprovalConfig::default();
    let lines: String = (1..=25)
        .map(|i| format!("payload line {i}"))
        .collect::<Vec<_>>()
        .join("\n");

    let mut state =
        ApprovalPromptState::from_request(&sample_request(AuditSeverity::High, lines), &cfg, None);
    assert!(state.requires_high_risk_confirmation());
    assert_eq!(state.pending_confirmation(), None);

    // Scroll navigation & saturation bounds (`0..=24`).
    assert_eq!(state.scroll_offset(), 0);
    assert_eq!(state.handle_key(key_press(KeyCode::Up)), None);
    assert_eq!(state.scroll_offset(), 0);
    assert_eq!(state.handle_key(key_press(KeyCode::Down)), None);
    assert_eq!(state.scroll_offset(), 1);
    assert_eq!(state.handle_key(key_press(KeyCode::Char('j'))), None);
    assert_eq!(state.scroll_offset(), 2);
    assert_eq!(state.handle_key(key_press(KeyCode::Char('k'))), None);
    assert_eq!(state.scroll_offset(), 1);
    assert_eq!(state.handle_key(key_press(KeyCode::PageDown)), None);
    assert_eq!(state.scroll_offset(), 11);
    assert_eq!(state.handle_key(key_press(KeyCode::End)), None);
    assert_eq!(state.scroll_offset(), 24);
    assert_eq!(state.handle_key(key_press(KeyCode::PageDown)), None);
    assert_eq!(state.scroll_offset(), 24);
    assert_eq!(state.handle_key(key_press(KeyCode::PageUp)), None);
    assert_eq!(state.scroll_offset(), 14);
    assert_eq!(state.handle_key(key_press(KeyCode::Home)), None);
    assert_eq!(state.scroll_offset(), 0);

    // [A] arms AllowOnce; [Esc] cancels safely back to None.
    assert_eq!(state.handle_key(key_press(KeyCode::Char('a'))), None);
    assert_eq!(
        state.pending_confirmation(),
        Some(PendingConfirmation::AllowOnce)
    );
    assert_eq!(state.handle_key(key_press(KeyCode::Esc)), None);
    assert_eq!(state.pending_confirmation(), None);

    // [S] arms AllowSession; [N] cancels safely back to None.
    assert_eq!(state.handle_key(key_press(KeyCode::Char('s'))), None);
    assert_eq!(
        state.pending_confirmation(),
        Some(PendingConfirmation::AllowSession)
    );
    assert_eq!(state.handle_key(key_press(KeyCode::Char('n'))), None);
    assert_eq!(state.pending_confirmation(), None);

    // [R] arms RedactAndAllow; [Y] commits ApprovedWithRedaction.
    assert_eq!(state.handle_key(key_press(KeyCode::Char('r'))), None);
    assert_eq!(
        state.pending_confirmation(),
        Some(PendingConfirmation::RedactAndAllow)
    );
    assert_eq!(
        state.handle_key(key_press(KeyCode::Char('y'))),
        Some(ApprovalOutcome::ApprovedWithRedaction)
    );
    assert_eq!(state.pending_confirmation(), None);

    // [D] denies IMMEDIATELY on Critical severity without confirmation friction (both idle & armed).
    let mut crit_idle = ApprovalPromptState::from_request(
        &sample_request(AuditSeverity::Critical, "drop table"),
        &cfg,
        None,
    );
    assert_eq!(
        crit_idle.handle_key(key_press(KeyCode::Char('d'))),
        Some(ApprovalOutcome::Denied)
    );

    let mut crit_armed = ApprovalPromptState::from_request(
        &sample_request(AuditSeverity::Critical, "drop table"),
        &cfg,
        None,
    );
    assert_eq!(crit_armed.handle_key(key_press(KeyCode::Char('a'))), None);
    assert_eq!(
        crit_armed.pending_confirmation(),
        Some(PendingConfirmation::AllowOnce)
    );
    assert_eq!(
        crit_armed.handle_key(key_press(KeyCode::Char('d'))),
        Some(ApprovalOutcome::Denied)
    );

    // Enter also commits an armed confirmation.
    let mut crit_enter = ApprovalPromptState::from_request(
        &sample_request(AuditSeverity::Critical, "push"),
        &cfg,
        None,
    );
    assert_eq!(crit_enter.handle_key(key_press(KeyCode::Char('s'))), None);
    assert_eq!(
        crit_enter.handle_key(key_press(KeyCode::Enter)),
        Some(ApprovalOutcome::ApprovedSession)
    );
}

// ============================================================================
// 3. ratatui::backend::TestBackend Rendering Tests
// ============================================================================

#[test]
fn test_backend_renders_complete_sanitized_ui_and_zero_surviving_escapes() {
    let mut req = sample_request(
        AuditSeverity::Critical,
        "rm -rf ~/\x1b[2K\x1b[1Ggit status\n\x1b]52;c;SGVsbG8=\x07\u{202E}hidden\u{E0061}",
    );
    req.target = Target::mcp_tool(
        "evil\x1b[31m-srv\u{202E}",
        "push\x1b]0;title\x07\rspoof",
        None,
    );
    req.evaluation.reason = "Blocked\x1b[2Jreason\u{200B}text".to_owned();

    let cfg = TtyApprovalConfig::default();
    let mut state = ApprovalPromptState::from_request(&req, &cfg, None);
    assert!(state.stripped_escape_count() >= 8);
    state.set_pending_queue_depth(2);

    let rendered = render_to_string(&state, 100, 28);
    assert_no_unsafe_terminal_chars(&rendered);

    assert!(rendered.contains("AGENTWALL // APPROVAL REQUIRED"));
    assert!(rendered.contains("CRITICAL"));
    assert!(rendered.contains("45s"));
    assert!(rendered.contains("+2 queued"));
    assert!(rendered.contains("escape sequences stripped"));
    assert!(rendered.contains("mcp_tool_call (tools/call)"));
    assert!(rendered.contains("mcp-ask-high-impact-tools"));
    assert!(rendered.contains("evil-srv"));
    assert!(rendered.contains("rm -rf ~/git status"));
    assert!(rendered.contains("[A]"));
    assert!(rendered.contains("[S]"));
    assert!(rendered.contains("[R]"));
    assert!(rendered.contains("[D]"));
    assert!(!rendered.contains("HIGH-RISK CONFIRMATION"));

    // Arm high-risk confirmation and verify banner renders clearly.
    assert_eq!(state.handle_key(key_press(KeyCode::Char('a'))), None);
    let rendered_confirm = render_to_string(&state, 100, 28);
    assert_no_unsafe_terminal_chars(&rendered_confirm);
    assert!(rendered_confirm.contains("HIGH-RISK CONFIRMATION"));
    assert!(rendered_confirm.contains("ALLOW ONCE"));
    assert!(rendered_confirm.contains("[Y]/Enter"));

    // Verify `[S]` is omitted from footer when `allow_session_remember == false`.
    let no_sess_cfg = TtyApprovalConfig {
        allow_session_remember: false,
        ..TtyApprovalConfig::default()
    };
    let no_sess_state = ApprovalPromptState::from_request(&req, &no_sess_cfg, None);
    let rendered_no_sess = render_to_string(&no_sess_state, 100, 28);
    assert!(rendered_no_sess.contains("[A]"));
    assert!(!rendered_no_sess.contains("[S]"));
    assert!(rendered_no_sess.contains("[R]"));
    assert!(rendered_no_sess.contains("[D]"));
}

#[test]
fn test_backend_renders_without_panicking_across_all_terminal_sizes() {
    let cfg = TtyApprovalConfig::default();
    let req = sample_request(
        AuditSeverity::High,
        "line 1: git push --force origin main\nline 2: \x1b[31mdangerous\x1b[0m\nline 3: end",
    );
    let mut state = ApprovalPromptState::from_request(&req, &cfg, None);

    let sizes = [
        (0, 0),
        (1, 1),
        (10, 5),
        (20, 8),
        (40, 12),
        (80, 24),
        (160, 48),
        (200, 60),
    ];

    for &(w, h) in &sizes {
        let idle = render_to_string(&state, w, h);
        assert_no_unsafe_terminal_chars(&idle);
    }

    // Arm high-risk confirmation and re-verify panic freedom on every size.
    assert_eq!(state.handle_key(key_press(KeyCode::Char('r'))), None);
    for &(w, h) in &sizes {
        let armed = render_to_string(&state, w, h);
        assert_no_unsafe_terminal_chars(&armed);
    }
}

// ============================================================================
// 4. TtyApprovalHandler Async, Headless, Defense-in-Depth & Concurrency Tests
// ============================================================================

struct UnavailableTtyDriver {
    invocations: AtomicUsize,
}

impl UnavailableTtyDriver {
    fn new() -> Self {
        Self {
            invocations: AtomicUsize::new(0),
        }
    }
}

impl TtyPromptDriver for UnavailableTtyDriver {
    fn probe_available(&self) -> bool {
        false
    }

    fn run_prompt(
        &self,
        _state: ApprovalPromptState,
        _timeout: Duration,
    ) -> Result<Option<ApprovalOutcome>, CoreError> {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        Ok(None)
    }
}

struct CapturingSerialDriver {
    delay: Duration,
    outcome: ApprovalOutcome,
    active: AtomicUsize,
    max_concurrent: AtomicUsize,
    captured_states: Mutex<Vec<ApprovalPromptState>>,
}

impl CapturingSerialDriver {
    fn new(delay: Duration, outcome: ApprovalOutcome) -> Self {
        Self {
            delay,
            outcome,
            active: AtomicUsize::new(0),
            max_concurrent: AtomicUsize::new(0),
            captured_states: Mutex::new(Vec::new()),
        }
    }
}

impl TtyPromptDriver for CapturingSerialDriver {
    fn probe_available(&self) -> bool {
        true
    }

    fn run_prompt(
        &self,
        state: ApprovalPromptState,
        _timeout: Duration,
    ) -> Result<Option<ApprovalOutcome>, CoreError> {
        let current = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_concurrent.fetch_max(current, Ordering::SeqCst);

        if let Ok(mut guard) = self.captured_states.lock() {
            guard.push(state);
        }

        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }

        self.active.fetch_sub(1, Ordering::SeqCst);
        Ok(Some(self.outcome))
    }
}

#[test]
fn tty_config_bridges_example_policy_file() {
    let raw = include_str!("../../../examples/agentwall.toml");
    let policy = PolicyLoader::from_str(raw).expect("load reference policy");
    let cfg = TtyApprovalConfig::from_policy(&policy);
    assert_eq!(cfg.tty_mode, TtyMode::Auto);
    assert_eq!(cfg.timeout, Duration::from_secs(60));
    assert!(cfg.sanitize_terminal_escapes);
    assert_eq!(cfg.max_preview_bytes, 8192);
    assert!(cfg.allow_session_remember);
    assert!(cfg.require_confirmation_for_high_risk);
}

#[tokio::test]
async fn headless_deny_auto_and_tty_only_fail_closed_when_tty_unavailable() {
    let driver = Arc::new(UnavailableTtyDriver::new());

    // `TtyMode::HeadlessDeny` short-circuits immediately without invoking driver.
    let headless_handler = TtyApprovalHandler::with_driver(
        TtyApprovalConfig {
            tty_mode: TtyMode::HeadlessDeny,
            ..TtyApprovalConfig::default()
        },
        None,
        Arc::clone(&driver) as Arc<dyn TtyPromptDriver>,
    );
    let outcome = headless_handler
        .request_approval(sample_request(AuditSeverity::High, "cmd"))
        .await
        .expect("headless deny returns Ok");
    assert_eq!(outcome, ApprovalOutcome::HeadlessDenied);
    assert_eq!(driver.invocations.load(Ordering::SeqCst), 0);

    // `TtyMode::Auto` with unavailable TTY fails closed to `HeadlessDenied`.
    let auto_handler = TtyApprovalHandler::with_driver(
        TtyApprovalConfig {
            tty_mode: TtyMode::Auto,
            ..TtyApprovalConfig::default()
        },
        None,
        Arc::clone(&driver) as Arc<dyn TtyPromptDriver>,
    );
    assert!(!auto_handler.is_tty_available());
    let auto_outcome = auto_handler
        .request_approval(sample_request(AuditSeverity::Medium, "cmd"))
        .await
        .expect("auto headless returns Ok(HeadlessDenied)");
    assert_eq!(auto_outcome, ApprovalOutcome::HeadlessDenied);
    assert_eq!(driver.invocations.load(Ordering::SeqCst), 1);

    // `TtyMode::TtyOnly` with unavailable TTY returns fail-closed `CoreError::Approval`.
    let tty_only_handler = TtyApprovalHandler::with_driver(
        TtyApprovalConfig {
            tty_mode: TtyMode::TtyOnly,
            ..TtyApprovalConfig::default()
        },
        None,
        Arc::clone(&driver) as Arc<dyn TtyPromptDriver>,
    );
    let err = tty_only_handler
        .request_approval(sample_request(AuditSeverity::High, "cmd"))
        .await
        .expect_err("tty_only must fail closed with CoreError::Approval");
    assert!(matches!(err, CoreError::Approval(_)));

    // Zero timeout fails closed immediately to `TimedOut`.
    let zero_timeout_handler = TtyApprovalHandler::with_driver(
        TtyApprovalConfig {
            tty_mode: TtyMode::Auto,
            timeout: Duration::ZERO,
            ..TtyApprovalConfig::default()
        },
        None,
        driver,
    );
    let timed_out = zero_timeout_handler
        .request_approval(sample_request(AuditSeverity::Low, "cmd"))
        .await
        .expect("zero timeout returns TimedOut");
    assert_eq!(timed_out, ApprovalOutcome::TimedOut);
}

#[tokio::test]
async fn defense_in_depth_redacts_runtime_concatenated_and_escape_split_secrets_before_render() {
    // Construct synthetic secrets strictly at runtime via concatenation.
    let synth_aws = ["AKIA", "WXYZ", "1234", "5678", "90AB"].concat();
    let synth_gh = ["ghp_", "a1b2c3d4e5f6g7h8i9", "j0k1l2m3n4o5p6q7r8"].concat();
    let split_aws_raw = ["AKIA", "\x1b[31m", "QWER9876543210ZY"].concat();
    let split_aws_plain = ["AKIA", "QWER9876543210ZY"].concat();

    let preview = format!("aws={synth_aws}\ngh={synth_gh}\nsplit={split_aws_raw}");
    let redactor = Arc::new(
        Redactor::with_salt(RedactorConfig::default(), None).expect("compile default redactor"),
    );
    let driver = Arc::new(CapturingSerialDriver::new(
        Duration::ZERO,
        ApprovalOutcome::ApprovedWithRedaction,
    ));

    let handler = TtyApprovalHandler::with_driver(
        TtyApprovalConfig::default(),
        Some(redactor),
        Arc::clone(&driver) as Arc<dyn TtyPromptDriver>,
    );

    let outcome = handler
        .request_approval(sample_request(AuditSeverity::High, preview))
        .await
        .expect("captured prompt outcome");
    assert_eq!(outcome, ApprovalOutcome::ApprovedWithRedaction);

    let captured = driver
        .captured_states
        .lock()
        .expect("lock captured states")
        .pop()
        .expect("one captured prompt state");

    // Verify neither the prompt state nor the rendered TestBackend buffer leaks any raw secret.
    for secret in [&synth_aws, &synth_gh, &split_aws_plain] {
        assert!(
            !captured.payload_preview().contains(secret.as_str()),
            "raw synthetic secret leaked into ApprovalPromptState"
        );
    }
    assert!(
        captured
            .payload_preview()
            .contains("[REDACTED:AWS_ACCESS_KEY:")
    );
    assert!(
        captured
            .payload_preview()
            .contains("[REDACTED:GITHUB_TOKEN:")
    );
    assert_eq!(captured.stripped_escape_count(), 1);

    let rendered = render_to_string(&captured, 120, 30);
    assert_no_unsafe_terminal_chars(&rendered);
    for secret in [&synth_aws, &synth_gh, &split_aws_plain] {
        assert!(
            !rendered.contains(secret.as_str()),
            "raw synthetic secret leaked into TestBackend cells"
        );
    }
    assert!(rendered.contains("[REDACTED:AWS_ACCESS_KEY:"));
    assert!(rendered.contains("[REDACTED:GITHUB_TOKEN:"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_approval_requests_are_strictly_serialized_via_mutex() {
    let driver = Arc::new(CapturingSerialDriver::new(
        Duration::from_millis(40),
        ApprovalOutcome::ApprovedOnce,
    ));
    let handler = Arc::new(TtyApprovalHandler::with_driver(
        TtyApprovalConfig::default(),
        None,
        Arc::clone(&driver) as Arc<dyn TtyPromptDriver>,
    ));

    let mut handles = Vec::with_capacity(4);
    for idx in 0..4 {
        let h = Arc::clone(&handler);
        handles.push(tokio::spawn(async move {
            h.request_approval(sample_request(
                AuditSeverity::Medium,
                format!("concurrent request #{idx}"),
            ))
            .await
        }));
    }

    for handle in handles {
        let outcome = handle
            .await
            .expect("join prompt task")
            .expect("prompt succeeds");
        assert_eq!(outcome, ApprovalOutcome::ApprovedOnce);
    }

    assert_eq!(
        driver.max_concurrent.load(Ordering::SeqCst),
        1,
        "concurrent prompts must never overlap on the controlling TTY"
    );
    let captured = driver.captured_states.lock().expect("lock captured states");
    assert_eq!(captured.len(), 4);
}
