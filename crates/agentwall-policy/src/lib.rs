#![forbid(unsafe_code)]

//! Declarative `agentwall.toml` (`version = 1`) loader, semantic validator,
//! linear-time matcher compiler, and deterministic fail-closed policy engine.

/// Pre-compiled linear-time policy representation (`CompiledPolicy`).
pub mod compiler;
/// Deterministic fail-closed policy evaluation engine (`PolicyEngine`).
pub mod engine;
/// Policy loading, validation, and compilation error types.
pub mod error;
/// Strict TOML configuration loader (`from_str`, `from_path`).
pub mod loader;
/// Linear-time exact, prefix, glob, regex, normalized-path, and URI matchers.
pub mod matcher;
/// Serde schema definitions mapping 1:1 to `examples/agentwall.toml` (`version = 1`).
pub mod schema;
/// Semantic v1 invariant validation and warning report types.
pub mod validate;

pub use compiler::CompiledPolicy;
pub use engine::{EvaluationContext, PolicyEngine};
pub use error::{MAX_POLICY_FILE_BYTES, PolicyError};
pub use loader::PolicyLoader;
pub use matcher::{
    ExactMatcher, GlobMatcher, PathGlobMatcher, PrefixMatcher, RegexMatcher, RuleMatcher,
    UriGlobMatcher,
};
pub use schema::{
    ApprovalConfig, AuditConfig, CANONICAL_TOKEN_FORMAT, CustomRedactionRule,
    DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_REGEX_SIZE_BYTES, DEFAULT_MAX_SCAN_BYTES, DefaultsConfig,
    InjectionGuardConfig, InjectionGuardMode, InjectionSensitivity, LinuxSandboxBackend,
    LinuxSandboxConfig, MIN_SIZE_BOUND_BYTES, MacOsSandboxBackend, MacOsSandboxConfig, McpConfig,
    McpHttpConfig, McpRule, McpRuleDirection, POLICY_SCHEMA_VERSION, PolicyConfig,
    RedactionAllowlistConfig, RedactionConfig, RedactionDetectorsConfig, RedactionEntropyConfig,
    SandboxConfig, ShellConfig, ShellParseMode, ShellRule, ToolPinMismatchAction, ToolPinningMode,
    TtyMode, WindowsSandboxBackend, WindowsSandboxConfig,
};
pub use validate::{ValidationReport, ValidationWarning, validate_config};
