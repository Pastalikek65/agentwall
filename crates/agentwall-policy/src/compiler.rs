use std::collections::HashSet;
use std::path::Path;

use agentwall_core::{Decision, Direction};

use crate::error::PolicyError;
use crate::loader::PolicyLoader;
use crate::matcher::{ExactMatcher, GlobMatcher, PathGlobMatcher, RegexMatcher, UriGlobMatcher};
use crate::schema::{McpRule, PolicyConfig, ShellRule};
use crate::validate::{ValidationReport, validate_config};

/// Pre-compiled MCP rule containing linear-time matchers in declaration order.
#[derive(Debug, Clone)]
pub(crate) struct CompiledMcpRule {
    pub(crate) id: String,
    pub(crate) description: Option<String>,
    pub(crate) action: Decision,
    pub(crate) direction: Direction,
    pub(crate) methods: Option<ExactMatcher>,
    pub(crate) servers: Option<GlobMatcher>,
    pub(crate) tools: Option<GlobMatcher>,
    pub(crate) prompts: Option<GlobMatcher>,
    pub(crate) resource_uri_globs: Option<UriGlobMatcher>,
    pub(crate) arg_keys: Option<GlobMatcher>,
    pub(crate) arg_path_globs: Option<PathGlobMatcher>,
    pub(crate) arg_regexes: Option<RegexMatcher>,
}

/// Pre-compiled shell rule containing linear-time matchers in declaration order.
#[derive(Debug, Clone)]
pub(crate) struct CompiledShellRule {
    pub(crate) id: String,
    pub(crate) description: Option<String>,
    pub(crate) action: Decision,
    pub(crate) executables: Option<GlobMatcher>,
    pub(crate) command_regexes: Option<RegexMatcher>,
    pub(crate) path_globs: Option<PathGlobMatcher>,
    pub(crate) pipe_to_shell: bool,
}

/// Validated, pre-compiled policy artifact ready for immutable sharing via `Arc<CompiledPolicy>`.
///
/// All regexes and globs are compiled exactly once during [`CompiledPolicy::compile`] under strict
/// finite-automata memory bounds (`INV-03`).
#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    config: PolicyConfig,
    validation_report: ValidationReport,
    mcp_allowed_servers: HashSet<String>,
    mcp_denied_servers: HashSet<String>,
    mcp_rules: Vec<CompiledMcpRule>,
    shell_rules: Vec<CompiledShellRule>,
}

impl CompiledPolicy {
    /// Validates `config` and pre-compiles all MCP and shell rule matchers.
    pub fn compile(config: PolicyConfig) -> Result<Self, PolicyError> {
        let validation_report = validate_config(&config)?;
        let regex_budget = config.redaction.max_regex_size_bytes;

        let mcp_allowed_servers: HashSet<String> =
            config.mcp.allowed_servers.iter().cloned().collect();
        let mcp_denied_servers: HashSet<String> =
            config.mcp.denied_servers.iter().cloned().collect();

        let mut mcp_rules = Vec::with_capacity(config.mcp.rules.len());
        for (idx, rule) in config.mcp.rules.iter().enumerate() {
            mcp_rules.push(compile_mcp_rule(rule, idx, regex_budget)?);
        }

        let normalize_shell_paths = config.shell.normalize_paths;
        let mut shell_rules = Vec::with_capacity(config.shell.rules.len());
        for (idx, rule) in config.shell.rules.iter().enumerate() {
            shell_rules.push(compile_shell_rule(
                rule,
                idx,
                regex_budget,
                normalize_shell_paths,
            )?);
        }

        Ok(Self {
            config,
            validation_report,
            mcp_allowed_servers,
            mcp_denied_servers,
            mcp_rules,
            shell_rules,
        })
    }

    /// Parses, validates, and compiles a policy directly from a TOML string.
    pub fn from_toml_str(toml_str: &str) -> Result<Self, PolicyError> {
        let config = PolicyLoader::from_str(toml_str)?;
        Self::compile(config)
    }

    /// Reads, parses, validates, and compiles a policy directly from disk.
    pub fn from_path(path: &Path) -> Result<Self, PolicyError> {
        let config = PolicyLoader::from_path(path)?;
        Self::compile(config)
    }

    /// Returns the validated [`PolicyConfig`] backing this compiled policy.
    pub const fn config(&self) -> &PolicyConfig {
        &self.config
    }

    /// Returns the [`ValidationReport`] produced during compilation.
    pub const fn validation_report(&self) -> &ValidationReport {
        &self.validation_report
    }

    /// Returns the number of compiled `[[mcp.rules]]` entries.
    pub fn mcp_rule_count(&self) -> usize {
        self.mcp_rules.len()
    }

    /// Returns the number of compiled `[[shell.rules]]` entries.
    pub fn shell_rule_count(&self) -> usize {
        self.shell_rules.len()
    }

    pub(crate) fn mcp_allowed_servers(&self) -> &HashSet<String> {
        &self.mcp_allowed_servers
    }

    pub(crate) fn mcp_denied_servers(&self) -> &HashSet<String> {
        &self.mcp_denied_servers
    }

    pub(crate) fn mcp_rules(&self) -> &[CompiledMcpRule] {
        &self.mcp_rules
    }

    pub(crate) fn shell_rules(&self) -> &[CompiledShellRule] {
        &self.shell_rules
    }
}

fn compile_mcp_rule(
    rule: &McpRule,
    idx: usize,
    regex_budget: usize,
) -> Result<CompiledMcpRule, PolicyError> {
    let base = format!("mcp.rules[{idx}]");

    let methods = if rule.methods.is_empty() {
        None
    } else {
        Some(ExactMatcher::new(rule.methods.clone()))
    };
    let servers = compile_opt_glob(&rule.servers, &format!("{base}.servers"), &rule.id)?;
    let tools = compile_opt_glob(&rule.tools, &format!("{base}.tools"), &rule.id)?;
    let prompts = compile_opt_glob(&rule.prompts, &format!("{base}.prompts"), &rule.id)?;
    let resource_uri_globs = if rule.resource_uri_globs.is_empty() {
        None
    } else {
        Some(UriGlobMatcher::compile(
            &rule.resource_uri_globs,
            &format!("{base}.resource_uri_globs"),
            &rule.id,
        )?)
    };
    let arg_keys = compile_opt_glob(&rule.arg_keys, &format!("{base}.arg_keys"), &rule.id)?;
    let arg_path_globs = if rule.arg_path_globs.is_empty() {
        None
    } else {
        Some(PathGlobMatcher::compile(
            &rule.arg_path_globs,
            true,
            &format!("{base}.arg_path_globs"),
            &rule.id,
        )?)
    };
    let arg_regexes = compile_opt_regex(
        &rule.arg_regexes,
        regex_budget,
        &format!("{base}.arg_regexes"),
        &rule.id,
    )?;

    Ok(CompiledMcpRule {
        id: rule.id.clone(),
        description: rule.description.clone(),
        action: rule.action,
        direction: rule.direction.to_core_direction(),
        methods,
        servers,
        tools,
        prompts,
        resource_uri_globs,
        arg_keys,
        arg_path_globs,
        arg_regexes,
    })
}

fn compile_shell_rule(
    rule: &ShellRule,
    idx: usize,
    regex_budget: usize,
    normalize_paths: bool,
) -> Result<CompiledShellRule, PolicyError> {
    let base = format!("shell.rules[{idx}]");

    let executables = if rule.executables.is_empty() {
        None
    } else {
        Some(GlobMatcher::compile_ascii_lowercase(
            &rule.executables,
            &format!("{base}.executables"),
            &rule.id,
        )?)
    };
    let command_regexes = compile_opt_regex(
        &rule.command_regexes,
        regex_budget,
        &format!("{base}.command_regexes"),
        &rule.id,
    )?;
    let path_globs = if rule.path_globs.is_empty() {
        None
    } else {
        Some(PathGlobMatcher::compile(
            &rule.path_globs,
            normalize_paths,
            &format!("{base}.path_globs"),
            &rule.id,
        )?)
    };

    Ok(CompiledShellRule {
        id: rule.id.clone(),
        description: rule.description.clone(),
        action: rule.action,
        executables,
        command_regexes,
        path_globs,
        pipe_to_shell: rule.pipe_to_shell,
    })
}

fn compile_opt_glob(
    patterns: &[String],
    field: &str,
    rule_id: &str,
) -> Result<Option<GlobMatcher>, PolicyError> {
    if patterns.is_empty() {
        Ok(None)
    } else {
        GlobMatcher::compile(patterns, field, rule_id).map(Some)
    }
}

fn compile_opt_regex(
    patterns: &[String],
    regex_budget: usize,
    field: &str,
    rule_id: &str,
) -> Result<Option<RegexMatcher>, PolicyError> {
    if patterns.is_empty() {
        Ok(None)
    } else {
        RegexMatcher::compile(patterns, regex_budget, field, rule_id).map(Some)
    }
}
