//! Streamable HTTP and legacy HTTP+SSE MCP security proxy transport (`agentwall mcp --http`).
//!
//! Phase 2 Stage 2 implementation target: loopback-bound reverse proxy with `Origin` / `Host`
//! DNS-rebinding defenses, bounded request/response bodies, incremental per-event SSE
//! inspection, and `Mcp-Session-Id` / `MCP-Protocol-Version` header preservation, all routed
//! through the shared transport-agnostic `McpInspector` (`ADR-0002`, `TM-05`).
