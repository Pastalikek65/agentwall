//! Pre-execution shell AST tokenizer, smuggling detector, and recursive command evaluator (`TM-04`).
//!
//! `ShellGuard` parses shell command lines and `argv` vectors into a bounded structured AST
//! ([`ShellAst`]), detects shell smuggling and parser-differential evasion vectors
//! ([`SmugglingKind`]), lexically normalizes extracted filesystem paths
//! (`agentwall_core::normalize_path`), recursively inspects nested shell interpreters and
//! substitutions up to [`MAX_NESTING_DEPTH`], and evaluates every extracted command segment
//! against [`PolicyEngine`] under strict fail-closed Deny-overrides semantics (`INV-01`, `INV-02`).

use std::fmt;
use std::sync::Arc;

use agentwall_core::{
    Action, Decision, Direction, PolicyEvaluation, RequestContext, RuleMatch, Target,
    normalize_command_name, normalize_file_uri, normalize_path,
};
use agentwall_policy::PolicyEngine;
use serde::{Deserialize, Serialize};

use crate::error::SandboxError;

/// Maximum recursion depth for nested shell invocations (`sh -c`, `cmd /c`, `powershell -Command`),
/// command substitutions (`$(...)`, backticks), process substitutions (`<(...)`, `>(...)`),
/// `eval` payloads, and subshell parentheses.
pub const MAX_NESTING_DEPTH: usize = 4;

/// Hard upper bound on total command segments collected per inspection (`INV-03`).
const MAX_PARSED_COMMANDS: usize = 1024;

/// Synthetic rule ID emitted when high-risk shell smuggling fails closed to `Deny`.
pub const SMUGGLING_RULE_ID: &str = "shell-guard-smuggling";

/// Synthetic rule ID emitted when an empty command line fails closed to `Deny`.
const EMPTY_COMMAND_RULE_ID: &str = "shell-guard-empty-command";

/// Shell and script interpreters considered dangerous as downstream pipeline targets (`pipe_to_shell`).
const PIPE_TO_SHELL_EXECUTABLES: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ash",
    "ksh",
    "mksh",
    "csh",
    "tcsh",
    "fish",
    "cmd",
    "powershell",
    "pwsh",
    "iex",
    "invoke-expression",
    "eval",
    "python",
    "python2",
    "python3",
    "perl",
    "ruby",
    "node",
    "nodejs",
];

/// POSIX shells supporting `-c` / `-lc` nested command strings.
const POSIX_SHELL_EXECUTABLES: &[&str] =
    &["sh", "bash", "zsh", "dash", "ash", "ksh", "mksh", "fish"];

/// PowerShell executables supporting `-Command` / `-EncodedCommand`.
const POWERSHELL_EXECUTABLES: &[&str] = &["powershell", "pwsh"];

/// Script interpreters supporting inline code flags (`-c` / `-e`).
const SCRIPT_INTERPRETER_EXECUTABLES: &[&str] = &[
    "python", "python2", "python3", "perl", "ruby", "node", "nodejs",
];

/// Transparent command wrappers whose wrapped target command must also be inspected.
const WRAPPER_EXECUTABLES: &[&str] = &[
    "sudo", "doas", "env", "command", "nohup", "nice", "timeout", "stdbuf", "time", "exec", "xargs",
];

/// Shell control-flow keywords that may precede a command in command position.
const SHELL_LEADING_KEYWORDS: &[&str] = &[
    "!", "{", "if", "then", "elif", "else", "do", "while", "until", "coproc",
];

/// Categories of shell smuggling, obfuscation, and evasion constructs detected by [`ShellGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmugglingKind {
    /// Obfuscated command or argument constructed via split/mixed quotes or backslash escapes
    /// (e.g., `r'm' -rf /`, `'r''m'`, `\rm`).
    QuoteSplitting,
    /// Inline command substitution (`$(...)` or backticks `` `...` ``).
    CommandSubstitution,
    /// Shell process substitution (`<(...)` or `>(...)`).
    ProcessSubstitution,
    /// Encoded payload handed to an interpreter (e.g., `powershell -EncodedCommand`,
    /// `base64 -d | sh`, or encoded inline script execution).
    EncodedInterpreterPayload,
    /// Pipeline streaming output directly into a shell or script interpreter (e.g., `curl | sh`).
    PipeToShell,
    /// Nested shell or script interpreter indirection (`sh -c`, `bash -lc`, `cmd /c`,
    /// `powershell -Command`, `python -c`).
    InterpreterIndirection,
    /// Dynamic variable expansion in executable/command position (`$CMD`, `${CMD}`, `%COMSPEC%`).
    VariableCommandExpansion,
    /// Dynamic evaluation builtin (`eval`, `iex`, `Invoke-Expression`).
    EvalInvocation,
    /// Lexical parent-directory path traversal (`..` path component).
    PathTraversal,
    /// Nested shells, substitutions, or subshells exceeded [`MAX_NESTING_DEPTH`].
    ExcessiveNesting,
}

impl SmugglingKind {
    /// Returns the canonical `snake_case` identifier for this finding kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QuoteSplitting => "quote_splitting",
            Self::CommandSubstitution => "command_substitution",
            Self::ProcessSubstitution => "process_substitution",
            Self::EncodedInterpreterPayload => "encoded_interpreter_payload",
            Self::PipeToShell => "pipe_to_shell",
            Self::InterpreterIndirection => "interpreter_indirection",
            Self::VariableCommandExpansion => "variable_command_expansion",
            Self::EvalInvocation => "eval_invocation",
            Self::PathTraversal => "path_traversal",
            Self::ExcessiveNesting => "excessive_nesting",
        }
    }

    /// Returns `true` when this smuggling kind triggers fail-closed [`Decision::Deny`] escalation
    /// whenever `[shell].block_shell_smuggling = true`.
    pub const fn is_high_risk(self) -> bool {
        matches!(
            self,
            Self::QuoteSplitting
                | Self::CommandSubstitution
                | Self::ProcessSubstitution
                | Self::EncodedInterpreterPayload
                | Self::VariableCommandExpansion
                | Self::EvalInvocation
                | Self::ExcessiveNesting
        )
    }
}

impl fmt::Display for SmugglingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single shell smuggling or evasion finding observed during AST extraction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmugglingFinding {
    /// Category of smuggling construct detected.
    pub kind: SmugglingKind,
    /// Concise human-readable description of the observed token or construct.
    pub detail: String,
}

impl SmugglingFinding {
    fn new(kind: SmugglingKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}

/// Structured representation of a single command segment within a [`ShellAst`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedCommand {
    /// Canonical lowercase executable basename (`agentwall_core::normalize_command_name`).
    pub executable: String,
    /// Raw executable token prior to quote/path normalization.
    pub raw_executable: String,
    /// Unquoted argument vector (`argv[0]` followed by arguments).
    pub argv: Vec<String>,
    /// Raw command segment text as parsed from the command line or `argv`.
    pub raw_segment: String,
    /// Redirection target strings extracted from this command segment.
    pub redirects: Vec<String>,
    /// Lexically normalized filesystem path candidates extracted from arguments and redirections.
    pub extracted_paths: Vec<String>,
}

/// Structured AST extracted from a shell command line or `argv` invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellAst {
    /// All command segments extracted across pipelines, chains, wrappers, and nested shells.
    pub commands: Vec<ParsedCommand>,
    /// `true` when any pipeline streams output directly into a shell or script interpreter.
    pub pipe_to_shell: bool,
    /// All smuggling, obfuscation, and traversal findings collected during parsing.
    pub smuggling: Vec<SmugglingFinding>,
    /// Original unparsed command line string.
    pub original_line: String,
}

/// Complete outcome of pre-execution shell inspection: merged policy verdict plus parsed AST.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellGuardOutcome {
    /// Merged fail-closed policy evaluation across all command segments and smuggling checks.
    pub evaluation: PolicyEvaluation,
    /// Structured shell AST produced during inspection.
    pub ast: ShellAst,
}

/// Pre-execution shell AST tokenizer, smuggling detector, and recursive policy evaluator (`TM-04`).
#[derive(Debug, Clone)]
pub struct ShellGuard {
    engine: Arc<PolicyEngine>,
}

impl ShellGuard {
    /// Creates a new [`ShellGuard`] backed by a shared compiled [`PolicyEngine`].
    pub const fn new(engine: Arc<PolicyEngine>) -> Self {
        Self { engine }
    }

    /// Returns a reference to the underlying [`PolicyEngine`].
    pub const fn engine(&self) -> &Arc<PolicyEngine> {
        &self.engine
    }

    /// Parses a process `program` and `args` slice into a [`ShellAst`], enforcing
    /// `[shell].max_command_bytes` fail-closed before allocation.
    pub fn parse_argv(&self, program: &str, args: &[String]) -> Result<ShellAst, SandboxError> {
        let max_bytes = self.max_command_bytes();
        let actual_bytes = argv_total_bytes(program, args);
        if actual_bytes > max_bytes {
            return Err(SandboxError::CommandTooLong {
                actual_bytes,
                max_bytes,
            });
        }

        // If the caller supplied an entire shell command line in `program` with empty `args`,
        // delegate directly to the lexical command-line parser (unless `program` is a bare
        // Windows path with spaces like `C:\Program Files\Git\git.exe`).
        if args.is_empty() && should_parse_program_as_command_line(program) {
            return self.parse_command_line(program);
        }

        let original_line = join_program_and_args(program, args);
        let mut state = ParseState::new(max_bytes, self.normalize_paths_enabled());
        state.parse_argv_tokens(program, args, 0)?;

        Ok(state.into_ast(original_line))
    }

    /// Parses a raw shell command line string into a [`ShellAst`], enforcing
    /// `[shell].max_command_bytes` fail-closed before allocation.
    pub fn parse_command_line(&self, line: &str) -> Result<ShellAst, SandboxError> {
        let max_bytes = self.max_command_bytes();
        if line.len() > max_bytes {
            return Err(SandboxError::CommandTooLong {
                actual_bytes: line.len(),
                max_bytes,
            });
        }

        let mut state = ParseState::new(max_bytes, self.normalize_paths_enabled());
        state.parse_line(line, 0)?;

        Ok(state.into_ast(line.to_owned()))
    }

    /// Parses and evaluates a `(program, args)` invocation against [`PolicyEngine`] and
    /// `[shell].block_shell_smuggling`, merging all segment verdicts under fail-closed
    /// `Allow < Redact < Ask < Deny`.
    pub fn inspect_argv(
        &self,
        program: &str,
        args: &[String],
        cwd: Option<&str>,
    ) -> Result<ShellGuardOutcome, SandboxError> {
        let max_bytes = self.max_command_bytes();
        let actual_bytes = argv_total_bytes(program, args);
        if actual_bytes > max_bytes {
            return Err(SandboxError::CommandTooLong {
                actual_bytes,
                max_bytes,
            });
        }

        if args.is_empty() && should_parse_program_as_command_line(program) {
            return self.inspect_command_line(program, cwd);
        }

        let original_line = join_program_and_args(program, args);
        let mut state = ParseState::new(max_bytes, self.normalize_paths_enabled());
        state.parse_argv_tokens(program, args, 0)?;

        Ok(self.evaluate_state(state, original_line, cwd))
    }

    /// Parses and evaluates a raw shell command line against [`PolicyEngine`] and
    /// `[shell].block_shell_smuggling`.
    pub fn inspect_command_line(
        &self,
        line: &str,
        cwd: Option<&str>,
    ) -> Result<ShellGuardOutcome, SandboxError> {
        let max_bytes = self.max_command_bytes();
        if line.len() > max_bytes {
            return Err(SandboxError::CommandTooLong {
                actual_bytes: line.len(),
                max_bytes,
            });
        }

        let mut state = ParseState::new(max_bytes, self.normalize_paths_enabled());
        state.parse_line(line, 0)?;

        Ok(self.evaluate_state(state, line.to_owned(), cwd))
    }

    fn max_command_bytes(&self) -> usize {
        self.engine.compiled().config().shell.max_command_bytes
    }

    fn normalize_paths_enabled(&self) -> bool {
        self.engine.compiled().config().shell.normalize_paths
    }

    fn evaluate_state(
        &self,
        state: ParseState,
        original_line: String,
        cwd: Option<&str>,
    ) -> ShellGuardOutcome {
        let shell_cfg = &self.engine.compiled().config().shell;
        let segment_meta = state.segment_meta;
        let ast = ShellAst {
            commands: state.commands,
            pipe_to_shell: state.pipe_to_shell,
            smuggling: state.smuggling,
            original_line,
        };

        // If shell execution is disabled in policy, delegate immediately so the engine emits
        // its canonical `shell.disabled` Deny verdict.
        if !shell_cfg.enabled {
            let mut ctx = RequestContext::new(
                Action::ShellCommand,
                Direction::Outbound,
                Target::shell(Vec::new()),
            );
            if let Some(dir) = cwd {
                ctx = ctx.with_cwd(dir);
            }
            let evaluation = self.engine.evaluate(&ctx);
            return ShellGuardOutcome { evaluation, ast };
        }

        let mut evaluations: Vec<PolicyEvaluation> = Vec::with_capacity(ast.commands.len() + 1);

        for (idx, cmd) in ast.commands.iter().enumerate() {
            let meta = segment_meta.get(idx);
            let mut target = Target::shell(cmd.argv.clone());
            target.executable = if cmd.executable.is_empty() {
                None
            } else {
                Some(cmd.executable.clone())
            };
            target.command_line = Some(build_eval_command_line(cmd, meta));
            target.pipe_to_shell = meta.is_some_and(|m| m.pipe_to_shell);
            target.paths.clone_from(&cmd.extracted_paths);

            let mut ctx = RequestContext::new(Action::ShellCommand, Direction::Outbound, target);
            if let Some(dir) = cwd {
                ctx = ctx.with_cwd(dir);
            }
            evaluations.push(self.engine.evaluate(&ctx));
        }

        // Also evaluate full-line context for multi-command / pipeline regex rules (e.g.,
        // `shell-deny-pipe-to-shell-pattern`), folding in ONLY explicit non-Allow matches
        // so cross-pipe Deny/Ask/Redact rules still fire without ever letting a default or
        // Allow rule distort per-segment verdicts.
        let mut extra_explicit_rules: Vec<RuleMatch> = Vec::new();
        if !ast.original_line.trim().is_empty() && (ast.commands.len() > 1 || ast.pipe_to_shell) {
            let mut full_target = Target {
                command_line: Some(ast.original_line.clone()),
                pipe_to_shell: ast.pipe_to_shell,
                ..Target::default()
            };
            for cmd in &ast.commands {
                for p in &cmd.extracted_paths {
                    push_unique(&mut full_target.paths, p.clone());
                }
            }
            let mut full_ctx =
                RequestContext::new(Action::ShellCommand, Direction::Outbound, full_target);
            if let Some(dir) = cwd {
                full_ctx = full_ctx.with_cwd(dir);
            }
            let full_eval = self.engine.evaluate(&full_ctx);
            if !full_eval.default_applied {
                for rm in full_eval.matched_rules {
                    if rm.decision > Decision::Allow {
                        extra_explicit_rules.push(rm);
                    }
                }
            }
        }

        let mut evaluation = merge_segment_evaluations(&evaluations, extra_explicit_rules);

        // Enforce fail-closed smuggling upgrade when configured.
        if shell_cfg.block_shell_smuggling {
            let high_risk: Vec<&SmugglingFinding> = ast
                .smuggling
                .iter()
                .filter(|f| f.kind.is_high_risk())
                .collect();
            if !high_risk.is_empty() && evaluation.decision != Decision::Deny {
                let summary = format_smuggling_summary(&high_risk);
                let smuggling_match = RuleMatch::new(
                    SMUGGLING_RULE_ID,
                    Decision::Deny,
                    Some(format!(
                        "blocked shell smuggling construct ({summary}) under [shell].block_shell_smuggling = true"
                    )),
                );
                let reason = format!(
                    "matched rule '{SMUGGLING_RULE_ID}': blocked shell smuggling construct ({summary}) under [shell].block_shell_smuggling = true"
                );
                evaluation.matched_rules.push(smuggling_match);
                evaluation.decision = Decision::Deny;
                evaluation.redact_payload = false;
                evaluation.winning_rule_id = Some(SMUGGLING_RULE_ID.to_owned());
                evaluation.reason = reason;
                evaluation.default_applied = false;
            }
        }

        ShellGuardOutcome { evaluation, ast }
    }
}

/// Internal per-segment metadata aligned 1:1 with [`ParseState::commands`].
#[derive(Debug, Clone, Default)]
struct SegmentMeta {
    pipe_to_shell: bool,
    env_assignments: Vec<String>,
}

/// Mutable bounded parser accumulator.
struct ParseState {
    max_bytes: usize,
    normalize_paths: bool,
    commands: Vec<ParsedCommand>,
    segment_meta: Vec<SegmentMeta>,
    pipe_to_shell: bool,
    smuggling: Vec<SmugglingFinding>,
}

impl ParseState {
    const fn new(max_bytes: usize, normalize_paths: bool) -> Self {
        Self {
            max_bytes,
            normalize_paths,
            commands: Vec::new(),
            segment_meta: Vec::new(),
            pipe_to_shell: false,
            smuggling: Vec::new(),
        }
    }

    fn into_ast(self, original_line: String) -> ShellAst {
        ShellAst {
            commands: self.commands,
            pipe_to_shell: self.pipe_to_shell,
            smuggling: self.smuggling,
            original_line,
        }
    }

    fn record_smuggling(&mut self, kind: SmugglingKind, detail: impl Into<String>) {
        let finding = SmugglingFinding::new(kind, detail);
        if !self.smuggling.contains(&finding) {
            self.smuggling.push(finding);
        }
    }

    fn parse_argv_tokens(
        &mut self,
        program: &str,
        args: &[String],
        depth: usize,
    ) -> Result<(), SandboxError> {
        if program.trim().is_empty() && args.is_empty() {
            return Ok(());
        }

        // Convert pre-split OS argv elements into lexical tokens, splitting on standalone
        // shell chain/pipe operators (`&&`, `||`, `|`, `|&`, `;`) if present.
        let mut tokens: Vec<LexToken> = Vec::with_capacity(1 + args.len());
        tokens.push(LexToken::Word(lex_single_argv_element(program)));

        for arg in args {
            match arg.as_str() {
                "|" | "|&" => tokens.push(LexToken::Pipe),
                "&&" | "||" | ";" => tokens.push(LexToken::Chain),
                _ => tokens.push(LexToken::Word(lex_single_argv_element(arg))),
            }
        }

        self.process_tokens(&tokens, depth)
    }

    fn parse_line(&mut self, line: &str, depth: usize) -> Result<(), SandboxError> {
        if depth > MAX_NESTING_DEPTH {
            self.record_smuggling(
                SmugglingKind::ExcessiveNesting,
                format!("shell nesting depth exceeded maximum bound ({MAX_NESTING_DEPTH})"),
            );
            return Ok(());
        }

        if line.len() > self.max_bytes {
            return Err(SandboxError::CommandTooLong {
                actual_bytes: line.len(),
                max_bytes: self.max_bytes,
            });
        }

        let lexed = tokenize_command_line(line, depth);
        for finding in lexed.smuggling {
            self.record_smuggling(finding.kind, finding.detail);
        }

        self.process_tokens(&lexed.tokens, depth)?;

        for nested in lexed.nested_lines {
            let next_depth = depth.saturating_add(1);
            if next_depth > MAX_NESTING_DEPTH {
                self.record_smuggling(
                    SmugglingKind::ExcessiveNesting,
                    format!(
                        "{} nesting exceeded maximum depth ({MAX_NESTING_DEPTH})",
                        nested.origin
                    ),
                );
            } else {
                self.parse_line(&nested.payload, next_depth)?;
            }
        }

        Ok(())
    }

    fn process_tokens(&mut self, tokens: &[LexToken], depth: usize) -> Result<(), SandboxError> {
        // Split token stream into chains separated by `Chain` (`&&`, `||`, `;`, `&`, `\n`),
        // and each chain into pipeline stages separated by `Pipe` (`|`, `|&`).
        for chain_slice in split_chains(tokens) {
            let stages = split_pipes(chain_slice);
            if stages.is_empty() {
                continue;
            }

            let mut parsed_stages: Vec<StageBuild> = Vec::with_capacity(stages.len());
            for stage_tokens in stages {
                if let Some(built) = self.build_stage(stage_tokens) {
                    parsed_stages.push(built);
                }
            }

            if parsed_stages.is_empty() {
                continue;
            }

            // Detect `pipe_to_shell` across pipeline stages (any stage receiving stdin at idx >= 1).
            let mut pipeline_is_pipe_to_shell = false;
            if parsed_stages.len() >= 2 {
                for stage in parsed_stages.iter().skip(1) {
                    if let Some(shell_target) = detect_pipe_shell_target(&stage.cmd) {
                        pipeline_is_pipe_to_shell = true;
                        self.pipe_to_shell = true;
                        self.record_smuggling(
                            SmugglingKind::PipeToShell,
                            format!(
                                "pipeline streams output into shell/interpreter '{shell_target}'"
                            ),
                        );
                    }
                }

                // Detect encoded decode stage feeding into a shell (`base64 -d | sh`, `xxd -r | bash`).
                if pipeline_is_pipe_to_shell
                    && parsed_stages
                        .iter()
                        .take(parsed_stages.len() - 1)
                        .any(|s| is_decoder_stage(&s.cmd))
                {
                    self.record_smuggling(
                        SmugglingKind::EncodedInterpreterPayload,
                        "pipeline decodes encoded payload directly into a shell interpreter",
                    );
                }
            }

            for mut stage in parsed_stages {
                if self.commands.len() >= MAX_PARSED_COMMANDS {
                    self.record_smuggling(
                        SmugglingKind::ExcessiveNesting,
                        format!(
                            "command segment count exceeded safety cap ({MAX_PARSED_COMMANDS})"
                        ),
                    );
                    break;
                }

                // Record stage-level smuggling findings (quote splitting, var expansion, path traversal).
                for finding in stage.smuggling {
                    self.record_smuggling(finding.kind, finding.detail);
                }

                let cmd_clone = stage.cmd.clone();
                let outer_idx = self.commands.len();
                stage.meta.pipe_to_shell = pipeline_is_pipe_to_shell;
                self.commands.push(stage.cmd);
                self.segment_meta.push(stage.meta);

                // Inspect wrappers (`sudo`, `env`, `xargs`, ...), `eval`, PowerShell encoded
                // payloads, and nested interpreters (`sh -c`, `bash -lc`, `cmd /c`, `pwsh -c`).
                self.inspect_command_semantics(&cmd_clone, pipeline_is_pipe_to_shell, depth)?;

                // Propagate nested `pipe_to_shell` back up to the enclosing interpreter/wrapper
                // segment so `pipe_to_shell = true` rules evaluate in policy declaration order.
                if self
                    .segment_meta
                    .iter()
                    .skip(outer_idx.saturating_add(1))
                    .any(|m| m.pipe_to_shell)
                {
                    if let Some(meta) = self.segment_meta.get_mut(outer_idx) {
                        meta.pipe_to_shell = true;
                    }
                }
            }
        }

        Ok(())
    }

    fn build_stage(&self, tokens: &[LexToken]) -> Option<StageBuild> {
        let mut raw_parts: Vec<String> = Vec::new();
        let mut word_tokens: Vec<&WordToken> = Vec::new();
        let mut redirects: Vec<String> = Vec::new();
        let mut redirect_paths: Vec<String> = Vec::new();
        let mut smuggling: Vec<SmugglingFinding> = Vec::new();

        let mut idx = 0;
        while idx < tokens.len() {
            match &tokens[idx] {
                LexToken::Word(w) => {
                    raw_parts.push(w.raw.clone());
                    word_tokens.push(w);
                    idx += 1;
                }
                LexToken::Redirect(redir) => {
                    raw_parts.push(redir.raw.clone());
                    if let Some(target) = &redir.inline_target {
                        redirects.push(target.clone());
                        if redir.is_file_target {
                            redirect_paths.push(target.clone());
                        }
                        idx += 1;
                    } else if redir.expects_target {
                        if let Some(LexToken::Word(target_word)) = tokens.get(idx + 1) {
                            raw_parts.push(target_word.raw.clone());
                            redirects.push(target_word.value.clone());
                            if redir.is_file_target {
                                redirect_paths.push(target_word.value.clone());
                                if target_word.quote_split_arg {
                                    smuggling.push(SmugglingFinding::new(
                                        SmugglingKind::QuoteSplitting,
                                        format!(
                                            "quote-split redirection target '{}'",
                                            target_word.raw
                                        ),
                                    ));
                                }
                            }
                            idx += 2;
                        } else {
                            redirects.push(redir.raw.clone());
                            idx += 1;
                        }
                    } else {
                        redirects.push(redir.raw.clone());
                        idx += 1;
                    }
                }
                LexToken::Pipe | LexToken::Chain => {
                    idx += 1;
                }
            }
        }

        // Strip trailing `}` or `fi`/`done`/`esac` delimiters that don't start commands.
        while word_tokens.last().is_some_and(|w| {
            !w.was_quoted && matches!(w.value.as_str(), "}" | "fi" | "done" | "esac")
        }) {
            word_tokens.pop();
        }

        // Strip leading shell control keywords (`!`, `{`, `if`, `then`, `do`, `else`, ...).
        let mut start = 0;
        while start < word_tokens.len()
            && !word_tokens[start].was_quoted
            && SHELL_LEADING_KEYWORDS.contains(&word_tokens[start].value.as_str())
        {
            start += 1;
        }

        // Strip leading `NAME=VALUE` environment variable assignments preceding the executable.
        let mut env_assignments: Vec<String> = Vec::new();
        while start < word_tokens.len() && is_env_assignment_word(word_tokens[start]) {
            env_assignments.push(word_tokens[start].value.clone());
            // Check assignment RHS for path traversal / credential path hints too.
            if let Some((_, rhs)) = word_tokens[start].value.split_once('=') {
                if has_path_traversal(rhs) {
                    smuggling.push(SmugglingFinding::new(
                        SmugglingKind::PathTraversal,
                        format!("path traversal in assignment '{}'", word_tokens[start].raw),
                    ));
                }
            }
            start += 1;
        }

        let cmd_words = &word_tokens[start..];
        if cmd_words.is_empty() && redirects.is_empty() {
            return None;
        }

        let (raw_executable, executable, argv) = if let Some(first) = cmd_words.first() {
            if first.quote_split_exec {
                smuggling.push(SmugglingFinding::new(
                    SmugglingKind::QuoteSplitting,
                    format!(
                        "quote-split or backslash-obfuscated executable '{}'",
                        first.raw
                    ),
                ));
            }
            if first.has_var_expansion || has_windows_env_var_expansion(&first.value) {
                smuggling.push(SmugglingFinding::new(
                    SmugglingKind::VariableCommandExpansion,
                    format!("variable expansion in command position '{}'", first.raw),
                ));
            }

            let resolved_exe = normalize_command_name(&first.value);
            let mut argv_vec = Vec::with_capacity(cmd_words.len());
            for (pos, w) in cmd_words.iter().enumerate() {
                if pos > 0 && w.quote_split_arg {
                    smuggling.push(SmugglingFinding::new(
                        SmugglingKind::QuoteSplitting,
                        format!("quote-split argument '{}'", w.raw),
                    ));
                }
                argv_vec.push(w.value.clone());
            }
            (first.raw.clone(), resolved_exe, argv_vec)
        } else {
            (String::new(), String::new(), Vec::new())
        };

        let mut extracted_paths: Vec<String> = Vec::new();
        for (pos, arg) in argv.iter().enumerate() {
            collect_paths_from_arg(
                arg,
                pos == 0,
                self.normalize_paths,
                &mut extracted_paths,
                &mut smuggling,
            );
        }
        for redir_target in &redirect_paths {
            collect_path_candidate(
                redir_target,
                true,
                self.normalize_paths,
                &mut extracted_paths,
                &mut smuggling,
            );
        }

        let raw_segment = raw_parts.join(" ");

        Some(StageBuild {
            cmd: ParsedCommand {
                executable,
                raw_executable,
                argv,
                raw_segment,
                redirects,
                extracted_paths,
            },
            meta: SegmentMeta {
                pipe_to_shell: false,
                env_assignments,
            },
            smuggling,
        })
    }

    fn inspect_command_semantics(
        &mut self,
        cmd: &ParsedCommand,
        parent_pipe_to_shell: bool,
        depth: usize,
    ) -> Result<(), SandboxError> {
        let exe = cmd.executable.as_str();
        let args = if cmd.argv.len() > 1 {
            &cmd.argv[1..]
        } else {
            &[]
        };

        // 1. `eval` / `iex` / `Invoke-Expression`
        if matches!(exe, "eval" | "iex" | "invoke-expression") {
            self.record_smuggling(
                SmugglingKind::EvalInvocation,
                format!("dynamic evaluation invocation via '{exe}'"),
            );
            if !args.is_empty() {
                let joined = args.join(" ");
                if !joined.trim().is_empty() {
                    self.recurse_nested(&joined, exe, depth)?;
                }
            }
            return Ok(());
        }

        // 2. POSIX shells: `sh -c`, `bash -lc`, `zsh -c`, `dash -c`, `ash -c`, `ksh -c`, `fish -c`
        if POSIX_SHELL_EXECUTABLES.contains(&exe) {
            if let Some(script) = extract_posix_shell_c_payload(args) {
                self.record_smuggling(
                    SmugglingKind::InterpreterIndirection,
                    format!("nested shell invocation via '{exe} -c'"),
                );
                self.recurse_nested(&script, exe, depth)?;
            }
            return Ok(());
        }

        // 3. Windows `cmd` / `cmd.exe`: `cmd /c ...`, `cmd /k ...`
        if exe == "cmd" {
            if let Some(script) = extract_cmd_c_payload(args) {
                self.record_smuggling(
                    SmugglingKind::InterpreterIndirection,
                    "nested Windows shell invocation via 'cmd /c'",
                );
                self.recurse_nested(&script, exe, depth)?;
            }
            return Ok(());
        }

        // 4. PowerShell: `powershell` / `pwsh` (`-EncodedCommand`, `-enc`, `-e`, `-Command`, `-c`)
        if POWERSHELL_EXECUTABLES.contains(&exe) {
            if let Some(encoded_payload) = extract_powershell_encoded_payload(args) {
                self.record_smuggling(
                    SmugglingKind::EncodedInterpreterPayload,
                    format!("encoded PowerShell payload passed to '{exe}'"),
                );
                if let Some(decoded) =
                    decode_powershell_encoded_command(&encoded_payload, self.max_bytes)
                {
                    self.recurse_nested(&decoded, exe, depth)?;
                }
            } else if has_powershell_encoded_flag(args) {
                self.record_smuggling(
                    SmugglingKind::EncodedInterpreterPayload,
                    format!("encoded PowerShell flag passed to '{exe}'"),
                );
            }

            if let Some(script) = extract_powershell_command_payload(args) {
                self.record_smuggling(
                    SmugglingKind::InterpreterIndirection,
                    format!("nested PowerShell command invocation via '{exe}'"),
                );
                self.recurse_nested(&script, exe, depth)?;
            }
            return Ok(());
        }

        // 5. Script interpreters (`python -c`, `perl -e`, `ruby -e`, `node -e`)
        if SCRIPT_INTERPRETER_EXECUTABLES.contains(&exe) {
            if let Some(code) = extract_script_inline_payload(exe, args) {
                self.record_smuggling(
                    SmugglingKind::InterpreterIndirection,
                    format!("inline script execution via '{exe}'"),
                );
                if looks_like_encoded_script_payload(&code) {
                    self.record_smuggling(
                        SmugglingKind::EncodedInterpreterPayload,
                        format!("encoded/obfuscated inline payload passed to '{exe}'"),
                    );
                }
            }
            return Ok(());
        }

        // 6. Command wrappers (`sudo`, `env`, `xargs`, `command`, `nohup`, `timeout`, ...)
        if WRAPPER_EXECUTABLES.contains(&exe) {
            if let Some((wrapped_prog, wrapped_args)) = unwrap_wrapper_command(exe, args) {
                let next_depth = depth.saturating_add(1);
                if next_depth > MAX_NESTING_DEPTH {
                    self.record_smuggling(
                        SmugglingKind::ExcessiveNesting,
                        format!(
                            "wrapper nesting via '{exe}' exceeded maximum depth ({MAX_NESTING_DEPTH})"
                        ),
                    );
                } else {
                    let prev_len = self.commands.len();
                    self.parse_argv_tokens(wrapped_prog, wrapped_args, next_depth)?;
                    if parent_pipe_to_shell {
                        for meta in self.segment_meta.iter_mut().skip(prev_len) {
                            meta.pipe_to_shell = true;
                        }
                    }
                }
            }
        }

        Ok(())
    }

    fn recurse_nested(
        &mut self,
        payload: &str,
        origin: &str,
        depth: usize,
    ) -> Result<(), SandboxError> {
        let next_depth = depth.saturating_add(1);
        if next_depth > MAX_NESTING_DEPTH {
            self.record_smuggling(
                SmugglingKind::ExcessiveNesting,
                format!("nested '{origin}' recursion exceeded maximum depth ({MAX_NESTING_DEPTH})"),
            );
            return Ok(());
        }
        self.parse_line(payload, next_depth)
    }
}

struct StageBuild {
    cmd: ParsedCommand,
    meta: SegmentMeta,
    smuggling: Vec<SmugglingFinding>,
}

#[derive(Debug, Clone)]
enum LexToken {
    Word(WordToken),
    Pipe,
    Chain,
    Redirect(RedirectToken),
}

#[derive(Debug, Clone)]
struct WordToken {
    raw: String,
    value: String,
    was_quoted: bool,
    quote_split_exec: bool,
    quote_split_arg: bool,
    has_var_expansion: bool,
}

#[derive(Debug, Clone)]
struct RedirectToken {
    raw: String,
    inline_target: Option<String>,
    expects_target: bool,
    is_file_target: bool,
}

#[derive(Debug, Clone)]
struct NestedLine {
    origin: &'static str,
    payload: String,
}

struct LexOutput {
    tokens: Vec<LexToken>,
    smuggling: Vec<SmugglingFinding>,
    nested_lines: Vec<NestedLine>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PieceKind {
    Unquoted,
    SingleQuoted,
    DoubleQuoted,
}

fn tokenize_command_line(line: &str, depth: usize) -> LexOutput {
    let mut tokens = Vec::new();
    let mut smuggling = Vec::new();
    let mut nested_lines = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut subshell_depth = depth;

    while i < bytes.len() {
        let b = bytes[i];

        // Horizontal whitespace separates tokens.
        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            continue;
        }

        // Newline separates commands.
        if b == b'\n' {
            tokens.push(LexToken::Chain);
            i += 1;
            continue;
        }

        // Comment outside quotes runs until newline.
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Subshell grouping `(` and `)`.
        if b == b'(' {
            subshell_depth = subshell_depth.saturating_add(1);
            if subshell_depth > MAX_NESTING_DEPTH {
                smuggling.push(SmugglingFinding::new(
                    SmugglingKind::ExcessiveNesting,
                    format!(
                        "subshell parenthesis nesting exceeded maximum depth ({MAX_NESTING_DEPTH})"
                    ),
                ));
            }
            tokens.push(LexToken::Chain);
            i += 1;
            continue;
        }
        if b == b')' {
            subshell_depth = subshell_depth.saturating_sub(1);
            tokens.push(LexToken::Chain);
            i += 1;
            continue;
        }

        // `;`
        if b == b';' {
            if bytes.get(i + 1) == Some(&b';') {
                i += 2;
            } else {
                i += 1;
            }
            tokens.push(LexToken::Chain);
            continue;
        }

        // `||`, `|&`, `|`
        if b == b'|' {
            if bytes.get(i + 1) == Some(&b'|') {
                tokens.push(LexToken::Chain);
                i += 2;
            } else if bytes.get(i + 1) == Some(&b'&') {
                tokens.push(LexToken::Pipe);
                i += 2;
            } else {
                tokens.push(LexToken::Pipe);
                i += 1;
            }
            continue;
        }

        // `&&`, `&>>`, `&>`, `&`
        if b == b'&' {
            if bytes.get(i + 1) == Some(&b'&') {
                tokens.push(LexToken::Chain);
                i += 2;
            } else if bytes.get(i + 1) == Some(&b'>') {
                let start = i;
                i += 2;
                if bytes.get(i) == Some(&b'>') {
                    i += 1;
                }
                tokens.push(LexToken::Redirect(RedirectToken {
                    raw: line[start..i].to_owned(),
                    inline_target: None,
                    expects_target: true,
                    is_file_target: true,
                }));
            } else {
                tokens.push(LexToken::Chain);
                i += 1;
            }
            continue;
        }

        // Process substitution `<(...)` and `>(...)` outside quotes.
        if (b == b'<' || b == b'>') && bytes.get(i + 1) == Some(&b'(') {
            let start = i;
            let (inner, next_i) = scan_paren_substitution(line, i + 2);
            smuggling.push(SmugglingFinding::new(
                SmugglingKind::ProcessSubstitution,
                format!("process substitution '{}'", &line[start..next_i]),
            ));
            if !inner.trim().is_empty() {
                nested_lines.push(NestedLine {
                    origin: "process_substitution",
                    payload: inner,
                });
            }
            tokens.push(LexToken::Word(WordToken {
                raw: line[start..next_i].to_owned(),
                value: line[start..next_i].to_owned(),
                was_quoted: false,
                quote_split_exec: false,
                quote_split_arg: false,
                has_var_expansion: false,
            }));
            i = next_i;
            continue;
        }

        // Redirections (with optional leading FD number like `2>&1`, `2>>err.log`, `>file`).
        if let Some((redir, next_i)) = try_scan_redirect(line, i) {
            tokens.push(LexToken::Redirect(redir));
            i = next_i;
            continue;
        }

        // Otherwise, scan a shell word (handling quotes, escapes, `$()`, backticks, vars).
        let (word, next_i) = scan_word(line, i, &mut smuggling, &mut nested_lines);
        tokens.push(LexToken::Word(word));
        i = next_i;
    }

    LexOutput {
        tokens,
        smuggling,
        nested_lines,
    }
}

fn try_scan_redirect(line: &str, start: usize) -> Option<(RedirectToken, usize)> {
    let bytes = line.as_bytes();
    let mut i = start;

    // Optional single-or-multi-digit FD prefix immediately followed by `<` or `>`.
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i >= bytes.len() || (bytes[i] != b'<' && bytes[i] != b'>') {
        return None;
    }
    // Don't mistake `<(` or `>(` for a redirect when no digits preceded it.
    if i == start && bytes.get(i + 1) == Some(&b'(') {
        return None;
    }

    let op = bytes[i];
    i += 1;

    if op == b'>' {
        if bytes.get(i) == Some(&b'>') || bytes.get(i) == Some(&b'|') {
            i += 1;
            return Some((
                RedirectToken {
                    raw: line[start..i].to_owned(),
                    inline_target: None,
                    expects_target: true,
                    is_file_target: true,
                },
                i,
            ));
        }
        if bytes.get(i) == Some(&b'&') {
            i += 1;
            let target_start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'-') {
                i += 1;
            }
            if i > target_start {
                return Some((
                    RedirectToken {
                        raw: line[start..i].to_owned(),
                        inline_target: Some(line[start..i].to_owned()),
                        expects_target: false,
                        is_file_target: false,
                    },
                    i,
                ));
            }
            return Some((
                RedirectToken {
                    raw: line[start..i].to_owned(),
                    inline_target: None,
                    expects_target: true,
                    is_file_target: false,
                },
                i,
            ));
        }
        return Some((
            RedirectToken {
                raw: line[start..i].to_owned(),
                inline_target: None,
                expects_target: true,
                is_file_target: true,
            },
            i,
        ));
    }

    // `op == b'<'`
    if bytes.get(i) == Some(&b'<') {
        i += 1;
        if bytes.get(i) == Some(&b'<') || bytes.get(i) == Some(&b'-') {
            i += 1;
        }
        // Here-doc / here-string target is not a host filesystem path.
        return Some((
            RedirectToken {
                raw: line[start..i].to_owned(),
                inline_target: None,
                expects_target: true,
                is_file_target: false,
            },
            i,
        ));
    }
    if bytes.get(i) == Some(&b'&') {
        i += 1;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'-') {
            i += 1;
        }
        return Some((
            RedirectToken {
                raw: line[start..i].to_owned(),
                inline_target: Some(line[start..i].to_owned()),
                expects_target: false,
                is_file_target: false,
            },
            i,
        ));
    }
    if bytes.get(i) == Some(&b'>') {
        i += 1;
    }

    Some((
        RedirectToken {
            raw: line[start..i].to_owned(),
            inline_target: None,
            expects_target: true,
            is_file_target: true,
        },
        i,
    ))
}

fn scan_word(
    line: &str,
    start: usize,
    smuggling: &mut Vec<SmugglingFinding>,
    nested_lines: &mut Vec<NestedLine>,
) -> (WordToken, usize) {
    let bytes = line.as_bytes();
    let mut i = start;
    let mut value = String::new();
    let mut pieces: Vec<(PieceKind, String)> = Vec::new();
    let mut has_unquoted_escape = false;
    let mut has_var_expansion = false;

    // Detect whether the unquoted prefix starts with a Windows path root (`C:\`, `\\`, `.\`, `..\`, `~\`)
    // so Windows path backslashes are preserved intact rather than eaten as POSIX escapes.
    let preserve_windows_backslashes = starts_with_windows_path_prefix(&line[start..]);

    while i < bytes.len() {
        let b = bytes[i];
        if is_unquoted_word_delimiter(b) {
            break;
        }

        if b == b'\'' {
            i += 1;
            let mut seg = String::new();
            while i < bytes.len() && bytes[i] != b'\'' {
                let ch = next_char(line, i);
                seg.push(ch);
                i += ch.len_utf8();
            }
            if i < bytes.len() && bytes[i] == b'\'' {
                i += 1;
            }
            value.push_str(&seg);
            pieces.push((PieceKind::SingleQuoted, seg));
            continue;
        }

        if b == b'"' {
            i += 1;
            let mut seg = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                let db = bytes[i];
                if db == b'\\' {
                    if let Some(&next_b) = bytes.get(i + 1) {
                        if matches!(next_b, b'"' | b'\\' | b'$' | b'`' | b'\n') {
                            let ch = next_char(line, i + 1);
                            seg.push(ch);
                            i += 1 + ch.len_utf8();
                            continue;
                        }
                    }
                    seg.push('\\');
                    i += 1;
                    continue;
                }
                if db == b'$' {
                    if bytes.get(i + 1) == Some(&b'(') {
                        let sub_start = i;
                        let next_i =
                            handle_dollar_paren(line, sub_start, &mut seg, smuggling, nested_lines);
                        i = next_i;
                        continue;
                    }
                    if is_var_expansion_start(bytes, i) {
                        has_var_expansion = true;
                    }
                    seg.push('$');
                    i += 1;
                    continue;
                }
                if db == b'`' {
                    let sub_start = i;
                    let (inner, next_i) = scan_backtick_substitution(line, i + 1);
                    smuggling.push(SmugglingFinding::new(
                        SmugglingKind::CommandSubstitution,
                        format!(
                            "backtick command substitution '{}'",
                            &line[sub_start..next_i]
                        ),
                    ));
                    if !inner.trim().is_empty() {
                        nested_lines.push(NestedLine {
                            origin: "command_substitution",
                            payload: inner,
                        });
                    }
                    seg.push_str(&line[sub_start..next_i]);
                    i = next_i;
                    continue;
                }
                let ch = next_char(line, i);
                seg.push(ch);
                i += ch.len_utf8();
            }
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
            value.push_str(&seg);
            pieces.push((PieceKind::DoubleQuoted, seg));
            continue;
        }

        // Unquoted run until delimiter or quote.
        let mut seg = String::new();
        while i < bytes.len() {
            let ub = bytes[i];
            if is_unquoted_word_delimiter(ub) || ub == b'\'' || ub == b'"' {
                break;
            }
            if ub == b'\\' {
                if preserve_windows_backslashes {
                    seg.push('\\');
                    i += 1;
                    continue;
                }
                if i + 1 < bytes.len() {
                    let ch = next_char(line, i + 1);
                    if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
                        has_unquoted_escape = true;
                    }
                    seg.push(ch);
                    i += 1 + ch.len_utf8();
                    continue;
                }
                seg.push('\\');
                i += 1;
                continue;
            }
            if ub == b'$' {
                if bytes.get(i + 1) == Some(&b'(') {
                    let sub_start = i;
                    let next_i =
                        handle_dollar_paren(line, sub_start, &mut seg, smuggling, nested_lines);
                    i = next_i;
                    continue;
                }
                if is_var_expansion_start(bytes, i) {
                    has_var_expansion = true;
                }
                seg.push('$');
                i += 1;
                continue;
            }
            if ub == b'`' {
                let sub_start = i;
                let (inner, next_i) = scan_backtick_substitution(line, i + 1);
                smuggling.push(SmugglingFinding::new(
                    SmugglingKind::CommandSubstitution,
                    format!(
                        "backtick command substitution '{}'",
                        &line[sub_start..next_i]
                    ),
                ));
                if !inner.trim().is_empty() {
                    nested_lines.push(NestedLine {
                        origin: "command_substitution",
                        payload: inner,
                    });
                }
                seg.push_str(&line[sub_start..next_i]);
                i = next_i;
                continue;
            }
            let ch = next_char(line, i);
            seg.push(ch);
            i += ch.len_utf8();
        }
        value.push_str(&seg);
        pieces.push((PieceKind::Unquoted, seg));
    }

    let raw = line[start..i].to_owned();
    let (was_quoted, quote_split_exec, quote_split_arg) =
        classify_word_quoting(&pieces, has_unquoted_escape);

    (
        WordToken {
            raw,
            value,
            was_quoted,
            quote_split_exec,
            quote_split_arg,
            has_var_expansion,
        },
        i,
    )
}

/// Inspects a single pre-split OS `argv` element for quote splitting and variable expansion
/// without splitting it on whitespace or stripping Windows path backslashes.
fn lex_single_argv_element(raw_arg: &str) -> WordToken {
    let bytes = raw_arg.as_bytes();
    let mut i = 0;
    let mut value = String::new();
    let mut pieces: Vec<(PieceKind, String)> = Vec::new();
    let mut has_unquoted_escape = false;
    let mut has_var_expansion = false;

    let preserve_windows_backslashes = starts_with_windows_path_prefix(raw_arg);
    let has_quotes = raw_arg.contains('\'') || raw_arg.contains('"');

    if !has_quotes {
        // Fast path for plain OS argv elements (e.g., `rm`, `-rf`, `C:\Users\dev\.aws\credentials`,
        // `DROP TABLE users;`, `$CMD`). Check for backslash-escaped executable obfuscation (`r\m`, `\rm`)
        // only when not a Windows path and containing no whitespace.
        if !preserve_windows_backslashes
            && !raw_arg.contains(char::is_whitespace)
            && raw_arg.contains('\\')
        {
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    let ch = next_char(raw_arg, i + 1);
                    if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
                        has_unquoted_escape = true;
                    }
                    value.push(ch);
                    i += 1 + ch.len_utf8();
                } else {
                    let ch = next_char(raw_arg, i);
                    value.push(ch);
                    i += ch.len_utf8();
                }
            }
        } else {
            raw_arg.clone_into(&mut value);
        }
        has_var_expansion = contains_dollar_var_expansion(raw_arg);
        return WordToken {
            raw: raw_arg.to_owned(),
            value,
            was_quoted: false,
            quote_split_exec: has_unquoted_escape,
            quote_split_arg: false,
            has_var_expansion,
        };
    }

    // Parse quoting structure inside the single argv element (e.g., `r'm'` passed as `program`).
    // If the element contains whitespace outside quotes (like a SQL string `SELECT 'a'`),
    // preserve it verbatim so legitimate quoted data args aren't mangled.
    if raw_arg.contains(char::is_whitespace) {
        return WordToken {
            raw: raw_arg.to_owned(),
            value: raw_arg.to_owned(),
            was_quoted: false,
            quote_split_exec: false,
            quote_split_arg: false,
            has_var_expansion: contains_dollar_var_expansion(raw_arg),
        };
    }

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' {
            i += 1;
            let mut seg = String::new();
            while i < bytes.len() && bytes[i] != b'\'' {
                let ch = next_char(raw_arg, i);
                seg.push(ch);
                i += ch.len_utf8();
            }
            if i < bytes.len() && bytes[i] == b'\'' {
                i += 1;
            }
            value.push_str(&seg);
            pieces.push((PieceKind::SingleQuoted, seg));
            continue;
        }
        if b == b'"' {
            i += 1;
            let mut seg = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' {
                    if let Some(&nb) = bytes.get(i + 1) {
                        if matches!(nb, b'"' | b'\\' | b'$' | b'`') {
                            let ch = next_char(raw_arg, i + 1);
                            seg.push(ch);
                            i += 1 + ch.len_utf8();
                            continue;
                        }
                    }
                }
                if bytes[i] == b'$' && is_var_expansion_start(bytes, i) {
                    has_var_expansion = true;
                }
                let ch = next_char(raw_arg, i);
                seg.push(ch);
                i += ch.len_utf8();
            }
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
            value.push_str(&seg);
            pieces.push((PieceKind::DoubleQuoted, seg));
            continue;
        }
        let mut seg = String::new();
        while i < bytes.len() && bytes[i] != b'\'' && bytes[i] != b'"' {
            if bytes[i] == b'\\' && !preserve_windows_backslashes && i + 1 < bytes.len() {
                let ch = next_char(raw_arg, i + 1);
                if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
                    has_unquoted_escape = true;
                }
                seg.push(ch);
                i += 1 + ch.len_utf8();
                continue;
            }
            if bytes[i] == b'$' && is_var_expansion_start(bytes, i) {
                has_var_expansion = true;
            }
            let ch = next_char(raw_arg, i);
            seg.push(ch);
            i += ch.len_utf8();
        }
        value.push_str(&seg);
        pieces.push((PieceKind::Unquoted, seg));
    }

    let (was_quoted, quote_split_exec, quote_split_arg) =
        classify_word_quoting(&pieces, has_unquoted_escape);

    WordToken {
        raw: raw_arg.to_owned(),
        value,
        was_quoted,
        quote_split_exec,
        quote_split_arg,
        has_var_expansion,
    }
}

fn classify_word_quoting(
    pieces: &[(PieceKind, String)],
    has_unquoted_escape: bool,
) -> (bool, bool, bool) {
    let quoted_count = pieces
        .iter()
        .filter(|(k, _)| *k != PieceKind::Unquoted)
        .count();
    let was_quoted = quoted_count > 0;

    // Executable position: any mixed quote/unquoted boundary, multiple adjacent quoted spans,
    // or backslash-escaped characters in the executable name counts as quote-splitting.
    let quote_split_exec =
        has_unquoted_escape || quoted_count >= 2 || (quoted_count == 1 && pieces.len() >= 2);

    // Argument position: allow benign `--flag="value"` or `KEY='value'` (one unquoted prefix
    // ending with `=` followed by a single quoted span), while flagging all other mixed/split
    // quoting patterns like `-r'f'`, `~/.s's'h/id_rsa`, or `'.''s''s''h'`.
    let quote_split_arg = if quoted_count >= 2 {
        true
    } else if quoted_count == 1 && pieces.len() >= 2 {
        let is_benign_kv = pieces.len() == 2
            && pieces[0].0 == PieceKind::Unquoted
            && pieces[0].1.ends_with('=')
            && pieces[1].0 != PieceKind::Unquoted;
        !is_benign_kv
    } else {
        false
    };

    (was_quoted, quote_split_exec, quote_split_arg)
}

fn handle_dollar_paren(
    line: &str,
    sub_start: usize,
    seg: &mut String,
    smuggling: &mut Vec<SmugglingFinding>,
    nested_lines: &mut Vec<NestedLine>,
) -> usize {
    let bytes = line.as_bytes();
    // Arithmetic expansion `$(( ... ))`: scan until matching `))`, still inspecting for nested `$(` or `` ` ``.
    if bytes.get(sub_start + 2) == Some(&b'(') {
        let (inner, next_i) = scan_arith_expansion(line, sub_start + 3);
        if inner.contains("$(") || inner.contains('`') {
            smuggling.push(SmugglingFinding::new(
                SmugglingKind::CommandSubstitution,
                format!(
                    "command substitution inside arithmetic expansion '{}'",
                    &line[sub_start..next_i]
                ),
            ));
            nested_lines.push(NestedLine {
                origin: "command_substitution",
                payload: inner,
            });
        }
        seg.push_str(&line[sub_start..next_i]);
        return next_i;
    }

    let (inner, next_i) = scan_paren_substitution(line, sub_start + 2);
    smuggling.push(SmugglingFinding::new(
        SmugglingKind::CommandSubstitution,
        format!("command substitution '{}'", &line[sub_start..next_i]),
    ));
    if !inner.trim().is_empty() {
        nested_lines.push(NestedLine {
            origin: "command_substitution",
            payload: inner,
        });
    }
    seg.push_str(&line[sub_start..next_i]);
    next_i
}

fn scan_paren_substitution(line: &str, content_start: usize) -> (String, usize) {
    let bytes = line.as_bytes();
    let mut i = content_start;
    let mut paren_depth: usize = 1;
    let mut in_single = false;
    let mut in_double = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
                i += 1;
            } else {
                i += next_char(line, i).len_utf8();
            }
            continue;
        }
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                let escaped = next_char(line, i + 1);
                i += 1 + escaped.len_utf8();
                continue;
            }
            if b == b'"' {
                in_double = false;
                i += 1;
            } else {
                i += next_char(line, i).len_utf8();
            }
            continue;
        }
        match b {
            b'\\' if i + 1 < bytes.len() => {
                let escaped = next_char(line, i + 1);
                i += 1 + escaped.len_utf8();
            }
            b'\'' => {
                in_single = true;
                i += 1;
            }
            b'"' => {
                in_double = true;
                i += 1;
            }
            b'(' => {
                paren_depth = paren_depth.saturating_add(1);
                i += 1;
            }
            b')' => {
                paren_depth = paren_depth.saturating_sub(1);
                if paren_depth == 0 {
                    return (line[content_start..i].to_owned(), i + 1);
                }
                i += 1;
            }
            _ => {
                i += next_char(line, i).len_utf8();
            }
        }
    }

    (line[content_start..].to_owned(), bytes.len())
}

fn scan_arith_expansion(line: &str, content_start: usize) -> (String, usize) {
    let bytes = line.as_bytes();
    let mut i = content_start;
    let mut depth: usize = 2;

    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                depth = depth.saturating_add(1);
                i += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let inner_end = if i > content_start && bytes[i - 1] == b')' {
                        i - 1
                    } else {
                        i
                    };
                    return (line[content_start..inner_end].to_owned(), i + 1);
                }
                i += 1;
            }
            _ => {
                i += next_char(line, i).len_utf8();
            }
        }
    }

    (line[content_start..].to_owned(), bytes.len())
}

fn scan_backtick_substitution(line: &str, content_start: usize) -> (String, usize) {
    let bytes = line.as_bytes();
    let mut i = content_start;
    let mut inner = String::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            if let Some(&next_b) = bytes.get(i + 1) {
                if matches!(next_b, b'$' | b'`' | b'\\') {
                    inner.push(char::from(next_b));
                    i += 2;
                    continue;
                }
            }
            inner.push('\\');
            i += 1;
            continue;
        }
        if b == b'`' {
            return (inner, i + 1);
        }
        let ch = next_char(line, i);
        inner.push(ch);
        i += ch.len_utf8();
    }

    (inner, bytes.len())
}

fn split_chains(tokens: &[LexToken]) -> Vec<&[LexToken]> {
    let mut out = Vec::new();
    let mut start = 0;
    for (idx, tok) in tokens.iter().enumerate() {
        if matches!(tok, LexToken::Chain) {
            if start < idx {
                out.push(&tokens[start..idx]);
            }
            start = idx + 1;
        }
    }
    if start < tokens.len() {
        out.push(&tokens[start..]);
    }
    out
}

fn split_pipes(tokens: &[LexToken]) -> Vec<&[LexToken]> {
    let mut out = Vec::new();
    let mut start = 0;
    for (idx, tok) in tokens.iter().enumerate() {
        if matches!(tok, LexToken::Pipe) {
            if start < idx {
                out.push(&tokens[start..idx]);
            }
            start = idx + 1;
        }
    }
    if start < tokens.len() {
        out.push(&tokens[start..]);
    }
    out
}

fn detect_pipe_shell_target(cmd: &ParsedCommand) -> Option<String> {
    let exe = cmd.executable.as_str();
    if PIPE_TO_SHELL_EXECUTABLES.contains(&exe) {
        return Some(exe.to_owned());
    }
    if WRAPPER_EXECUTABLES.contains(&exe) && cmd.argv.len() > 1 {
        if let Some((wrapped, _)) = unwrap_wrapper_command(exe, &cmd.argv[1..]) {
            let norm = normalize_command_name(wrapped);
            if PIPE_TO_SHELL_EXECUTABLES.contains(&norm.as_str()) {
                return Some(norm);
            }
        }
    }
    None
}

fn is_decoder_stage(cmd: &ParsedCommand) -> bool {
    match cmd.executable.as_str() {
        "base64" => cmd
            .argv
            .iter()
            .skip(1)
            .any(|a| matches!(a.as_str(), "-d" | "-D" | "--decode")),
        "xxd" => cmd.argv.iter().skip(1).any(|a| a == "-r" || a == "-revert"),
        "openssl" => cmd
            .argv
            .iter()
            .skip(1)
            .any(|a| a == "-d" || a == "-decrypt"),
        _ => false,
    }
}

fn extract_posix_shell_c_payload(args: &[String]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            return None;
        }
        if arg == "-o" || arg == "+o" {
            i += 2;
            continue;
        }
        if arg == "--command" {
            return args.get(i + 1).cloned();
        }
        if let Some(rest) = arg.strip_prefix("--command=") {
            return Some(rest.to_owned());
        }
        if let Some(flags) = arg.strip_prefix('-') {
            if !flags.is_empty() && !flags.starts_with('-') {
                if flags == "c" {
                    return args.get(i + 1).cloned();
                }
                if flags.chars().all(|c| c.is_ascii_alphabetic()) && flags.contains('c') {
                    return args.get(i + 1).cloned();
                }
                if let Some(attached) = flags.strip_prefix('c') {
                    if !attached.is_empty() {
                        return Some(attached.to_owned());
                    }
                }
                i += 1;
                continue;
            }
            if flags.starts_with('-') {
                i += 1;
                continue;
            }
        }
        // First non-flag positional argument is a script path, not `-c`.
        break;
    }
    None
}

fn extract_cmd_c_payload(args: &[String]) -> Option<String> {
    for (idx, arg) in args.iter().enumerate() {
        if arg.eq_ignore_ascii_case("/c")
            || arg.eq_ignore_ascii_case("/k")
            || arg.eq_ignore_ascii_case("-c")
        {
            let rest = &args[idx + 1..];
            if !rest.is_empty() {
                return Some(rest.join(" "));
            }
        }
    }
    None
}

fn is_powershell_encoded_flag(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    let stripped = lower
        .strip_prefix("--")
        .or_else(|| lower.strip_prefix('-'))
        .or_else(|| lower.strip_prefix('/'));
    let Some(name) = stripped else {
        return false;
    };
    name == "e" || name == "ec" || (name.len() >= 2 && "encodedcommand".starts_with(name))
}

fn has_powershell_encoded_flag(args: &[String]) -> bool {
    args.iter().any(|arg| is_powershell_encoded_flag(arg))
}

fn extract_powershell_encoded_payload(args: &[String]) -> Option<String> {
    for (idx, arg) in args.iter().enumerate() {
        if is_powershell_encoded_flag(arg) {
            return args.get(idx + 1).cloned();
        }
    }
    None
}

fn is_powershell_command_flag(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    let stripped = lower
        .strip_prefix("--")
        .or_else(|| lower.strip_prefix('-'))
        .or_else(|| lower.strip_prefix('/'));
    let Some(name) = stripped else {
        return false;
    };
    !name.is_empty() && ("command".starts_with(name) || name == "cmd")
}

fn extract_powershell_command_payload(args: &[String]) -> Option<String> {
    for (idx, arg) in args.iter().enumerate() {
        if is_powershell_command_flag(arg) {
            let rest = &args[idx + 1..];
            if !rest.is_empty() {
                return Some(rest.join(" "));
            }
        }
    }
    None
}

fn extract_script_inline_payload(exe: &str, args: &[String]) -> Option<String> {
    let flag = match exe {
        "python" | "python2" | "python3" => "-c",
        "perl" | "ruby" | "node" | "nodejs" => "-e",
        _ => return None,
    };
    for (idx, arg) in args.iter().enumerate() {
        if arg == flag {
            return args.get(idx + 1).cloned();
        }
        if arg == "--eval" && matches!(exe, "node" | "nodejs") {
            return args.get(idx + 1).cloned();
        }
    }
    None
}

fn looks_like_encoded_script_payload(code: &str) -> bool {
    let lower = code.to_ascii_lowercase();
    lower.contains("b64decode")
        || lower.contains("base64")
        || lower.contains("fromhex")
        || lower.contains("atob(")
        || lower.contains("buffer.from")
}

fn unwrap_wrapper_command<'a>(exe: &str, args: &'a [String]) -> Option<(&'a str, &'a [String])> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        // Skip `KEY=VALUE` assignments for `env` / `sudo`.
        if matches!(exe, "env" | "sudo") && is_plain_env_assignment(arg) {
            i += 1;
            continue;
        }
        // Skip wrapper flags (and option values for flags known to take an argument).
        if arg.starts_with('-') && arg.len() > 1 {
            let consumes_next = match exe {
                "sudo" => matches!(
                    arg,
                    "-u" | "-g" | "-C" | "-h" | "-p" | "-r" | "-t" | "-T" | "-U"
                ),
                "env" => matches!(arg, "-u" | "-C" | "-S"),
                "timeout" => matches!(arg, "-k" | "-s" | "--kill-after" | "--signal"),
                "xargs" => matches!(arg, "-I" | "-L" | "-n" | "-P" | "-d" | "-E" | "-s" | "-a"),
                "nice" => arg == "-n",
                "stdbuf" => matches!(arg, "-i" | "-o" | "-e"),
                "doas" => arg == "-u",
                _ => false,
            };
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        // `timeout <duration> <cmd...>` skips the positional duration argument.
        if exe == "timeout" && is_duration_token(arg) {
            i += 1;
            continue;
        }
        break;
    }

    let prog = args.get(i)?.as_str();
    if prog.is_empty() {
        return None;
    }
    Some((prog, &args[i + 1..]))
}

fn is_duration_token(s: &str) -> bool {
    let trimmed = s.trim_end_matches(['s', 'm', 'h', 'd', 'S', 'M', 'H', 'D']);
    !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

fn decode_powershell_encoded_command(b64: &str, max_bytes: usize) -> Option<String> {
    let raw = decode_base64_bounded(b64, max_bytes)?;
    if raw.is_empty() || raw.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    let decoded = String::from_utf16(&units).ok()?;
    if decoded.len() > max_bytes || decoded.trim().is_empty() {
        return None;
    }
    Some(decoded)
}

fn decode_base64_bounded(input: &str, max_output_bytes: usize) -> Option<Vec<u8>> {
    let filtered: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if filtered.is_empty() || filtered.len() % 4 != 0 {
        return None;
    }
    let estimated_len = (filtered.len() / 4).saturating_mul(3);
    if estimated_len > max_output_bytes.saturating_add(3) {
        return None;
    }

    let mut out = Vec::with_capacity(estimated_len);
    for chunk in filtered.chunks_exact(4) {
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = b64_val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = b64_val(chunk[3])?;
                out.push((c << 6) | d);
            }
        } else if chunk[3] != b'=' {
            return None;
        }
        if out.len() > max_output_bytes {
            return None;
        }
    }
    Some(out)
}

const fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn collect_paths_from_arg(
    arg: &str,
    is_executable: bool,
    should_normalize: bool,
    out: &mut Vec<String>,
    smuggling: &mut Vec<SmugglingFinding>,
) {
    if arg.is_empty() {
        return;
    }

    if is_executable {
        if arg.contains('/')
            || arg.contains('\\')
            || has_windows_drive_prefix(arg)
            || arg.starts_with('~')
        {
            collect_path_candidate(arg, true, should_normalize, out, smuggling);
        }
        return;
    }

    // Handle `--key=value` / `of=path` / `if=path`.
    if let Some((_, rhs)) = arg.split_once('=') {
        if !rhs.is_empty() {
            collect_path_candidate(rhs, false, should_normalize, out, smuggling);
        }
        return;
    }

    // Handle attached short flags like `-i~/.ssh/id_rsa` or `-f/etc/shadow`.
    if arg.starts_with('-')
        && arg.len() > 2
        && !arg.starts_with("--")
        && arg.as_bytes()[1].is_ascii_alphanumeric()
        && arg.is_char_boundary(2)
    {
        let tail = &arg[2..];
        if looks_path_like(tail) {
            collect_path_candidate(tail, false, should_normalize, out, smuggling);
        }
        return;
    }

    if !arg.starts_with('-') {
        collect_path_candidate(arg, false, should_normalize, out, smuggling);
    }
}

fn collect_path_candidate(
    raw: &str,
    force_include: bool,
    should_normalize: bool,
    out: &mut Vec<String>,
    smuggling: &mut Vec<SmugglingFinding>,
) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_non_file_url(trimmed) {
        return;
    }

    if !force_include && !looks_path_like(trimmed) {
        return;
    }

    if has_path_traversal(trimmed) {
        let finding = SmugglingFinding::new(
            SmugglingKind::PathTraversal,
            format!("path traversal segment '..' in '{trimmed}'"),
        );
        if !smuggling.contains(&finding) {
            smuggling.push(finding);
        }
    }

    let final_path = if should_normalize {
        if has_file_uri_prefix(trimmed) {
            normalize_file_uri(trimmed)
        } else {
            normalize_path(trimmed)
        }
    } else {
        trimmed.to_owned()
    };

    if !final_path.is_empty() {
        push_unique(out, final_path);
    }
}

fn looks_path_like(s: &str) -> bool {
    s.contains('/')
        || s.contains('\\')
        || s.starts_with('.')
        || s.starts_with('~')
        || has_windows_drive_prefix(s)
        || has_file_uri_prefix(s)
}

fn has_path_traversal(raw: &str) -> bool {
    let candidate = strip_file_uri_prefix(raw);
    candidate.split(['/', '\\']).any(|seg| seg == "..")
}

fn strip_file_uri_prefix(s: &str) -> &str {
    let prefix = "file://";
    if s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        &s[prefix.len()..]
    } else {
        s
    }
}

fn has_file_uri_prefix(s: &str) -> bool {
    let prefix = "file://";
    s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn is_non_file_url(s: &str) -> bool {
    let Some((scheme, rest)) = s.split_once("://") else {
        return false;
    };
    !rest.is_empty()
        && !scheme.eq_ignore_ascii_case("file")
        && !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn starts_with_windows_path_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        return true;
    }
    s.starts_with("\\\\") || s.starts_with(".\\") || s.starts_with("..\\") || s.starts_with("~\\")
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn is_env_assignment_word(w: &WordToken) -> bool {
    // Only unquoted leading `NAME=...` identifiers act as shell env assignments.
    if w.raw.starts_with('\'') || w.raw.starts_with('"') {
        return false;
    }
    is_plain_env_assignment(&w.value)
}

fn is_plain_env_assignment(s: &str) -> bool {
    let Some((name, _)) = s.split_once('=') else {
        return false;
    };
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn is_var_expansion_start(bytes: &[u8], dollar_idx: usize) -> bool {
    match bytes.get(dollar_idx + 1) {
        Some(&b) => {
            b == b'{'
                || b.is_ascii_alphabetic()
                || b == b'_'
                || b.is_ascii_digit()
                || matches!(b, b'@' | b'*' | b'?' | b'#' | b'$' | b'!')
        }
        None => false,
    }
}

fn contains_dollar_var_expansion(s: &str) -> bool {
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'$' && is_var_expansion_start(bytes, i) {
            return true;
        }
    }
    false
}

fn has_windows_env_var_expansion(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j] != b'%' {
                j += 1;
            }
            if j < bytes.len() && j > start {
                let inner = &bytes[start..j];
                if (inner[0].is_ascii_alphabetic() || inner[0] == b'_')
                    && inner[1..]
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
                {
                    return true;
                }
            }
            i = j.saturating_add(1);
        } else {
            i += 1;
        }
    }
    false
}

const fn is_unquoted_word_delimiter(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'\r' | b'\n' | b'|' | b'&' | b';' | b'<' | b'>' | b'(' | b')'
    )
}

fn next_char(s: &str, byte_idx: usize) -> char {
    s[byte_idx..].chars().next().unwrap_or('\u{FFFD}')
}

fn argv_total_bytes(program: &str, args: &[String]) -> usize {
    let mut total = program.len();
    for arg in args {
        total = total.saturating_add(1).saturating_add(arg.len());
    }
    total
}

fn join_program_and_args(program: &str, args: &[String]) -> String {
    if args.is_empty() {
        return program.to_owned();
    }
    let mut out = String::with_capacity(argv_total_bytes(program, args));
    out.push_str(program);
    for arg in args {
        out.push(' ');
        out.push_str(arg);
    }
    out
}

fn should_parse_program_as_command_line(program: &str) -> bool {
    if program.is_empty() {
        return false;
    }
    let has_shell_meta =
        program.contains(['|', '&', ';', '\n', '`', '<', '>', '\'', '"']) || program.contains("$(");
    if has_shell_meta {
        return true;
    }
    program.contains(char::is_whitespace) && !starts_with_windows_path_prefix(program)
}

fn build_eval_command_line(cmd: &ParsedCommand, meta: Option<&SegmentMeta>) -> String {
    let joined_argv = cmd.argv.join(" ");
    match meta {
        Some(m) if !m.env_assignments.is_empty() => {
            let prefix = m.env_assignments.join(" ");
            if joined_argv.is_empty() {
                prefix
            } else {
                format!("{prefix} {joined_argv}")
            }
        }
        _ => {
            if joined_argv.is_empty() {
                cmd.raw_segment.clone()
            } else {
                joined_argv
            }
        }
    }
}

fn merge_segment_evaluations(
    evaluations: &[PolicyEvaluation],
    extra_explicit_rules: Vec<RuleMatch>,
) -> PolicyEvaluation {
    if evaluations.is_empty() {
        return PolicyEvaluation::resolve(
            vec![RuleMatch::new(
                EMPTY_COMMAND_RULE_ID,
                Decision::Deny,
                Some("fail-closed deny: empty or unparseable shell command".to_owned()),
            )],
            Decision::Deny,
            "fail-closed deny: empty shell command",
        );
    }

    let mut winning_decision = Decision::Allow;
    let mut all_matched_rules: Vec<RuleMatch> = Vec::new();
    let mut any_redact = false;

    for eval in evaluations {
        if eval.decision > winning_decision {
            winning_decision = eval.decision;
        }
        if eval.redact_payload {
            any_redact = true;
        }
        for rule in &eval.matched_rules {
            if rule.decision == Decision::Redact {
                any_redact = true;
            }
            push_unique_rule(&mut all_matched_rules, rule.clone());
        }
    }

    for rule in extra_explicit_rules {
        if rule.decision > winning_decision {
            winning_decision = rule.decision;
        }
        if rule.decision == Decision::Redact {
            any_redact = true;
        }
        push_unique_rule(&mut all_matched_rules, rule);
    }

    let redact_payload = match winning_decision {
        Decision::Deny | Decision::Allow => false,
        Decision::Redact => true,
        Decision::Ask => any_redact,
    };

    if let Some(winning_rule) = all_matched_rules
        .iter()
        .find(|r| r.decision == winning_decision)
    {
        let base_reason = match &winning_rule.description {
            Some(desc) if !desc.is_empty() => {
                format!("matched rule '{}': {desc}", winning_rule.rule_id)
            }
            _ => format!("matched rule '{}'", winning_rule.rule_id),
        };
        let reason = if winning_decision == Decision::Ask && redact_payload {
            format!("{base_reason} (with mandatory payload redaction)")
        } else {
            base_reason
        };
        PolicyEvaluation {
            decision: winning_decision,
            redact_payload,
            winning_rule_id: Some(winning_rule.rule_id.clone()),
            matched_rules: all_matched_rules,
            reason,
            default_applied: false,
        }
    } else {
        // Winning decision originated from a segment that fell back to `[defaults].shell_action`.
        let fallback_reason = evaluations
            .iter()
            .find(|e| e.decision == winning_decision && e.default_applied)
            .map_or_else(
                || format!("applied fail-closed shell fallback \"{winning_decision}\""),
                |e| e.reason.clone(),
            );
        PolicyEvaluation {
            decision: winning_decision,
            redact_payload,
            matched_rules: all_matched_rules,
            winning_rule_id: None,
            reason: fallback_reason,
            default_applied: true,
        }
    }
}

fn format_smuggling_summary(findings: &[&SmugglingFinding]) -> String {
    let mut labels: Vec<&'static str> = Vec::new();
    for finding in findings {
        let label = finding.kind.as_str();
        if !labels.contains(&label) {
            labels.push(label);
        }
    }
    labels.join(", ")
}

fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.contains(&item) {
        list.push(item);
    }
}

fn push_unique_rule(list: &mut Vec<RuleMatch>, item: RuleMatch) {
    if !list
        .iter()
        .any(|existing| existing.rule_id == item.rule_id && existing.decision == item.decision)
    {
        list.push(item);
    }
}
