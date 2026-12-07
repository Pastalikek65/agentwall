//! Stdio NDJSON MCP security proxy transport (`agentwall mcp -- <server_cmd> [args...]`).
//!
//! Phase 2 Stage 2 implementation target: spawns the upstream MCP server child process,
//! pumps bounded NDJSON frames in both directions through the shared transport-agnostic
//! `McpInspector`, forwards child `stderr` to `agentwall`'s own `stderr` only, and never
//! writes non-protocol bytes to `stdout` (`ADR-0002`, `INV-05`, `INV-06`, `INV-10`).
