use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::normalize::{normalize_command_name, normalize_path};

/// Security-relevant operation mediated by `agentwall`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// MCP `tools/call` invocation.
    McpToolCall,
    /// MCP `resources/read` invocation.
    McpResourceRead,
    /// MCP `prompts/get` invocation.
    McpPromptGet,
    /// MCP `tools/list` discovery and schema pinning.
    McpToolsList,
    /// Local shell command mediated by `agentwall run`.
    ShellCommand,
    /// Direct filesystem read action.
    FileRead,
    /// Direct filesystem write action.
    FileWrite,
    /// Outbound network connection action.
    NetworkConnect,
}

impl Action {
    /// Returns the canonical lowercase `snake_case` identifier for this action.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::McpToolCall => "mcp_tool_call",
            Self::McpResourceRead => "mcp_resource_read",
            Self::McpPromptGet => "mcp_prompt_get",
            Self::McpToolsList => "mcp_tools_list",
            Self::ShellCommand => "shell_command",
            Self::FileRead => "file_read",
            Self::FileWrite => "file_write",
            Self::NetworkConnect => "network_connect",
        }
    }

    /// Returns the JSON-RPC 2.0 MCP method name if this is an MCP action.
    pub const fn mcp_method(self) -> Option<&'static str> {
        match self {
            Self::McpToolCall => Some("tools/call"),
            Self::McpResourceRead => Some("resources/read"),
            Self::McpPromptGet => Some("prompts/get"),
            Self::McpToolsList => Some("tools/list"),
            Self::ShellCommand | Self::FileRead | Self::FileWrite | Self::NetworkConnect => None,
        }
    }

    /// Returns `true` if this action belongs to the MCP domain.
    pub const fn is_mcp(self) -> bool {
        self.mcp_method().is_some()
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Traffic flow direction relative to the local AI agent.
///
/// - `Outbound`: agent -> external tool / MCP server (corresponds to MCP `request`).
/// - `Inbound`: external tool / MCP server -> agent (corresponds to MCP `response`).
/// - `Both`: applies to both directions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Outbound,
    Inbound,
    Both,
}

impl Direction {
    /// Returns the canonical lowercase `snake_case` string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Outbound => "outbound",
            Self::Inbound => "inbound",
            Self::Both => "both",
        }
    }

    /// Returns `true` if a rule or scanner configured with `self` applies to traffic in `traffic`.
    pub const fn applies_to(self, traffic: Self) -> bool {
        matches!(
            (self, traffic),
            (Self::Both, _)
                | (_, Self::Both)
                | (Self::Outbound, Self::Outbound)
                | (Self::Inbound, Self::Inbound)
        )
    }
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured target metadata inspected by policy evaluation, redaction, and auditing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    /// MCP server identifier (if applicable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// MCP tool name (for `tools/call`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// MCP resource URI (for `resources/read`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_uri: Option<String>,
    /// MCP prompt name (for `prompts/get`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    /// Normalized executable name for shell actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    /// Full shell argument vector (`argv[0]` followed by arguments).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub argv: Vec<String>,
    /// Raw shell command line string (for command-line regex matching).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_line: Option<String>,
    /// `true` when shell parsing detected a pipeline streaming into a shell interpreter.
    #[serde(default)]
    pub pipe_to_shell: bool,
    /// Primary normalized filesystem path (if applicable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Additional paths associated with the target (e.g., extracted command or argument paths).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Network destination (e.g., `host:port` or URL) for `NetworkConnect`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_target: Option<String>,
    /// Structured JSON arguments (e.g., MCP `tools/call` `arguments` object).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<serde_json::Value>,
}

impl Target {
    /// Constructs a target for an MCP `tools/call` action.
    pub fn mcp_tool(
        server: impl Into<String>,
        tool: impl Into<String>,
        arguments: Option<serde_json::Value>,
    ) -> Self {
        Self {
            server: Some(server.into()),
            tool: Some(tool.into()),
            arguments,
            ..Self::default()
        }
    }

    /// Constructs a target for an MCP `resources/read` action.
    pub fn mcp_resource(server: impl Into<String>, resource_uri: impl Into<String>) -> Self {
        Self {
            server: Some(server.into()),
            resource_uri: Some(resource_uri.into()),
            ..Self::default()
        }
    }

    /// Constructs a target for an MCP `prompts/get` action.
    pub fn mcp_prompt(
        server: impl Into<String>,
        prompt: impl Into<String>,
        arguments: Option<serde_json::Value>,
    ) -> Self {
        Self {
            server: Some(server.into()),
            prompt: Some(prompt.into()),
            arguments,
            ..Self::default()
        }
    }

    /// Constructs a target for a shell command from an `argv` vector.
    ///
    /// Automatically populates `executable` (via [`normalize_command_name`]) and
    /// `command_line` from `argv`.
    pub fn shell(argv: Vec<String>) -> Self {
        let executable = argv
            .first()
            .map(|cmd| normalize_command_name(cmd))
            .filter(|name| !name.is_empty());
        let command_line = if argv.is_empty() {
            None
        } else {
            Some(argv.join(" "))
        };
        Self {
            executable,
            argv,
            command_line,
            ..Self::default()
        }
    }

    /// Constructs a target for a filesystem path normalized lexically via [`normalize_path`].
    pub fn file_path(path: impl AsRef<str>) -> Self {
        Self {
            path: Some(normalize_path(path.as_ref())),
            ..Self::default()
        }
    }

    /// Returns all path references attached to this target (`path` followed by `paths`).
    pub fn all_paths(&self) -> Vec<&str> {
        let mut out = Vec::with_capacity(usize::from(self.path.is_some()) + self.paths.len());
        if let Some(primary) = &self.path {
            out.push(primary.as_str());
        }
        for p in &self.paths {
            out.push(p.as_str());
        }
        out
    }

    /// Returns a concise human-readable summary of the primary target identifier.
    pub fn display_summary(&self) -> String {
        if let Some(tool) = &self.tool {
            return match &self.server {
                Some(server) => format!("{server}:{tool}"),
                None => tool.clone(),
            };
        }
        if let Some(uri) = &self.resource_uri {
            return match &self.server {
                Some(server) => format!("{server}:{uri}"),
                None => uri.clone(),
            };
        }
        if let Some(prompt) = &self.prompt {
            return match &self.server {
                Some(server) => format!("{server}:{prompt}"),
                None => prompt.clone(),
            };
        }
        if let Some(cmd) = &self.command_line {
            return cmd.clone();
        }
        if let Some(exe) = &self.executable {
            return exe.clone();
        }
        if let Some(path) = &self.path {
            return path.clone();
        }
        if let Some(net) = &self.network_target {
            return net.clone();
        }
        if let Some(server) = &self.server {
            return server.clone();
        }
        "<unspecified>".to_owned()
    }
}

/// Complete request context passed into policy evaluation, approval, and audit pipelines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestContext {
    /// Security-relevant action being mediated.
    pub action: Action,
    /// Traffic direction (`Outbound`, `Inbound`, or `Both`).
    pub direction: Direction,
    /// Structured target metadata.
    pub target: Target,
    /// Optional session identifier for correlating events within a run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Optional JSON-RPC or trace request identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Optional normalized working directory for relative path resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Deterministic key-value metadata attached to the request.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

impl RequestContext {
    /// Creates a new `RequestContext` with no optional correlation fields.
    pub fn new(action: Action, direction: Direction, target: Target) -> Self {
        Self {
            action,
            direction,
            target,
            session_id: None,
            request_id: None,
            cwd: None,
            metadata: BTreeMap::new(),
        }
    }

    /// Attaches a session identifier.
    #[must_use]
    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = Some(session_id.into());
        self
    }

    /// Attaches a request identifier.
    #[must_use]
    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        self.request_id = Some(request_id.into());
        self
    }

    /// Attaches a lexically normalized working directory.
    #[must_use]
    pub fn with_cwd(mut self, cwd: impl AsRef<str>) -> Self {
        self.cwd = Some(normalize_path(cwd.as_ref()));
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_mcp_methods_and_serde() {
        assert_eq!(Action::McpToolCall.mcp_method(), Some("tools/call"));
        assert_eq!(Action::McpResourceRead.mcp_method(), Some("resources/read"));
        assert_eq!(Action::McpPromptGet.mcp_method(), Some("prompts/get"));
        assert_eq!(Action::McpToolsList.mcp_method(), Some("tools/list"));
        assert_eq!(Action::ShellCommand.mcp_method(), None);
        assert!(Action::McpToolCall.is_mcp());
        assert!(!Action::FileWrite.is_mcp());

        let json = serde_json::to_string(&Action::McpResourceRead).expect("serialize action");
        assert_eq!(json, "\"mcp_resource_read\"");
        let parsed: Action = serde_json::from_str(&json).expect("deserialize action");
        assert_eq!(parsed, Action::McpResourceRead);
    }

    #[test]
    fn direction_matching() {
        assert!(Direction::Both.applies_to(Direction::Outbound));
        assert!(Direction::Both.applies_to(Direction::Inbound));
        assert!(Direction::Outbound.applies_to(Direction::Outbound));
        assert!(Direction::Outbound.applies_to(Direction::Both));
        assert!(!Direction::Outbound.applies_to(Direction::Inbound));
        assert!(!Direction::Inbound.applies_to(Direction::Outbound));
    }

    #[test]
    fn target_constructors_and_summaries() {
        let tool = Target::mcp_tool(
            "github",
            "create_pull_request",
            Some(serde_json::json!({"title": "fix"})),
        );
        assert_eq!(tool.display_summary(), "github:create_pull_request");

        let shell = Target::shell(vec!["/usr/bin/git".into(), "status".into()]);
        assert_eq!(shell.executable.as_deref(), Some("git"));
        assert_eq!(shell.command_line.as_deref(), Some("/usr/bin/git status"));

        let file = Target::file_path("C:\\Users\\dev\\..\\secret\\.env");
        assert_eq!(file.path.as_deref(), Some("C:/Users/secret/.env"));
        assert_eq!(file.all_paths(), vec!["C:/Users/secret/.env"]);
    }

    #[test]
    fn request_context_builder() {
        let ctx = RequestContext::new(
            Action::ShellCommand,
            Direction::Outbound,
            Target::shell(vec!["cargo".into(), "test".into()]),
        )
        .with_session_id("sess-1")
        .with_request_id("req-42")
        .with_cwd("C:\\repo\\sub\\..");

        assert_eq!(ctx.session_id.as_deref(), Some("sess-1"));
        assert_eq!(ctx.request_id.as_deref(), Some("req-42"));
        assert_eq!(ctx.cwd.as_deref(), Some("C:/repo"));
    }
}
