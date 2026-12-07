//! Implementation of `agentwall mcp` (transparent Stdio & Streamable HTTP/SSE proxy).
//!
//! Strictly upholds `INV-10` (stdio isolation): every diagnostic, startup banner, and error
//! message is written exclusively to `stderr` so `stdout` carries solely MCP JSON-RPC frames.

use std::env::VarError;
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agentwall_core::{ApprovalHandler, AuditSink, normalize_command_name};
use agentwall_mcp::{HttpProxy, HttpProxyConfig, McpInspector, ProxyConfig, StdioProxy};
use agentwall_policy::{CompiledPolicy, PolicyEngine, PolicyError, TtyMode};
use agentwall_redact::{InjectionAnalyzer, InjectionGuardConfig, Redactor, RedactorConfig};
use url::Url;

use crate::audit::{AuditStoreConfig, SqliteAuditStore};
use crate::cli::McpArgs;
use crate::exit_codes::{EXIT_CHECK_FAILED, EXIT_OK, EXIT_RUNTIME_ERROR};
use crate::tui::{TtyApprovalConfig, TtyApprovalHandler};

/// Default local configuration file name checked when `--config` is omitted.
const DEFAULT_POLICY_FILENAME: &str = "agentwall.toml";

enum TransportMode {
    Stdio {
        program: String,
        args: Vec<String>,
    },
    Http {
        listen_override: Option<SocketAddr>,
        upstream_url: Url,
    },
}

/// Runs `agentwall mcp` in Stdio or Streamable HTTP/SSE mode and returns a deterministic exit code.
pub fn run(args: &McpArgs) -> u8 {
    let mode = match parse_transport_mode(args) {
        Ok(mode) => mode,
        Err((code, msg)) => {
            write_stderr_line(&format!("error: {msg}"));
            return code;
        }
    };

    let config_path = match resolve_config_path(args.config.as_deref()) {
        Ok(path) => path,
        Err((code, msg)) => {
            write_stderr_line(&format!("error: {msg}"));
            return code;
        }
    };

    let compiled = match CompiledPolicy::from_path(&config_path) {
        Ok(policy) => Arc::new(policy),
        Err(err) => {
            let code = match &err {
                PolicyError::Io { .. } => EXIT_RUNTIME_ERROR,
                _ => EXIT_CHECK_FAILED,
            };
            write_stderr_line(&format!(
                "error: failed to load MCP policy '{}': {err}",
                config_path.display()
            ));
            return code;
        }
    };

    let server_name = resolve_server_name(args.server.as_deref(), &mode);

    let BuiltInspector {
        inspector,
        audit_store,
    } = match build_inspector(Arc::clone(&compiled), &server_name, args.pins.as_deref()) {
        Ok(built) => built,
        Err((code, msg)) => {
            write_stderr_line(&format!("error: {msg}"));
            return code;
        }
    };
    let inspector = Arc::new(inspector);

    // Validate HTTP proxy config BEFORE constructing the Tokio runtime so bad schemes/configs
    // fail closed immediately with exit code 2.
    let http_proxy = match &mode {
        TransportMode::Http {
            listen_override,
            upstream_url,
        } => {
            let http_cfg = match HttpProxyConfig::from_policy(
                compiled.config(),
                *listen_override,
                upstream_url.clone(),
            ) {
                Ok(cfg) => cfg,
                Err(err) => {
                    write_stderr_line(&format!("error: invalid HTTP proxy configuration: {err}"));
                    drop(inspector);
                    let _ = shutdown_audit_store(audit_store);
                    return EXIT_CHECK_FAILED;
                }
            };
            match HttpProxy::new(Arc::clone(&inspector), http_cfg) {
                Ok(proxy) => Some((proxy, sanitize_url_origin(upstream_url))),
                Err(err) => {
                    write_stderr_line(&format!("error: failed to initialize HTTP proxy: {err}"));
                    drop(inspector);
                    let _ = shutdown_audit_store(audit_store);
                    return EXIT_RUNTIME_ERROR;
                }
            }
        }
        TransportMode::Stdio { .. } => None,
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            write_stderr_line(&format!("error: failed to start async runtime: {err}"));
            drop(http_proxy);
            drop(inspector);
            let _ = shutdown_audit_store(audit_store);
            return EXIT_RUNTIME_ERROR;
        }
    };

    let exit_code = match mode {
        TransportMode::Stdio { program, args } => {
            let proxy = StdioProxy::new(inspector);
            runtime.block_on(async move {
                match proxy
                    .run_child_with_shutdown(&program, &args, shutdown_signal())
                    .await
                {
                    Ok(status) => exit_code_from_status(status),
                    Err(err) => {
                        write_stderr_line(&format!("error: stdio MCP proxy failed: {err}"));
                        EXIT_RUNTIME_ERROR
                    }
                }
            })
        }
        TransportMode::Http { .. } => {
            drop(inspector);
            let Some((proxy, sanitized_upstream)) = http_proxy else {
                write_stderr_line("error: internal HTTP proxy initialization fault");
                let _ = shutdown_audit_store(audit_store);
                return EXIT_RUNTIME_ERROR;
            };
            runtime.block_on(async move {
                let running = match proxy.spawn().await {
                    Ok(r) => r,
                    Err(err) => {
                        write_stderr_line(&format!("error: failed to bind HTTP MCP proxy: {err}"));
                        return EXIT_RUNTIME_ERROR;
                    }
                };

                write_stderr_line(&format!(
                    "agentwall mcp: listening on http://{} -> {sanitized_upstream}",
                    running.local_addr()
                ));

                shutdown_signal().await;

                match running.shutdown().await {
                    Ok(()) => EXIT_OK,
                    Err(err) => {
                        write_stderr_line(&format!("error: HTTP MCP proxy shutdown failed: {err}"));
                        EXIT_RUNTIME_ERROR
                    }
                }
            })
        }
    };

    if let Err(msg) = shutdown_audit_store(audit_store) {
        write_stderr_line(&format!("error: {msg}"));
        return EXIT_RUNTIME_ERROR;
    }

    exit_code
}

fn parse_transport_mode(args: &McpArgs) -> Result<TransportMode, (u8, String)> {
    let has_http = args.http.is_some();
    let has_upstream = args.upstream.is_some();
    let has_cmd = !args.command.is_empty();

    if has_http && has_cmd {
        return Err((
            EXIT_CHECK_FAILED,
            "cannot combine `--http` mode with a Stdio `-- <server_cmd>` command".to_owned(),
        ));
    }

    if has_http {
        let Some(raw_upstream) = args.upstream.as_deref() else {
            return Err((
                EXIT_CHECK_FAILED,
                "`--http` mode requires `--upstream <url>`".to_owned(),
            ));
        };

        let upstream_url = Url::parse(raw_upstream).map_err(|err| {
            (
                EXIT_CHECK_FAILED,
                format!("invalid `--upstream` URL '{raw_upstream}': {err}"),
            )
        })?;
        if !matches!(upstream_url.scheme(), "http" | "https") {
            return Err((
                EXIT_CHECK_FAILED,
                format!(
                    "unsupported `--upstream` URL scheme '{}' (only http and https are allowed)",
                    upstream_url.scheme()
                ),
            ));
        }

        let listen_override = match args.http.as_deref().map(str::trim) {
            Some("") | None => None,
            Some(addr_str) => {
                let parsed = addr_str.parse::<SocketAddr>().map_err(|err| {
                    (
                        EXIT_CHECK_FAILED,
                        format!("invalid `--http` listen address '{addr_str}': {err}"),
                    )
                })?;
                Some(parsed)
            }
        };

        return Ok(TransportMode::Http {
            listen_override,
            upstream_url,
        });
    }

    if has_upstream {
        return Err((
            EXIT_CHECK_FAILED,
            "`--upstream` is only valid when `--http` mode is enabled".to_owned(),
        ));
    }

    if !has_cmd {
        return Err((
            EXIT_CHECK_FAILED,
            "specify either Stdio mode (`agentwall mcp -- <server_cmd> [args...]`) or HTTP mode (`agentwall mcp --http [<listen_addr>] --upstream <url>`)".to_owned(),
        ));
    }

    let program = args.command[0].clone();
    if program.trim().is_empty() {
        return Err((
            EXIT_CHECK_FAILED,
            "upstream MCP server command must not be empty".to_owned(),
        ));
    }
    let cmd_args = args.command[1..].to_vec();

    Ok(TransportMode::Stdio {
        program,
        args: cmd_args,
    })
}

fn resolve_config_path(explicit: Option<&Path>) -> Result<PathBuf, (u8, String)> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }

    let default_path = PathBuf::from(DEFAULT_POLICY_FILENAME);
    if default_path.is_file() {
        Ok(default_path)
    } else {
        Err((
            EXIT_RUNTIME_ERROR,
            format!(
                "no policy config specified and './{DEFAULT_POLICY_FILENAME}' not found \
                 (pass `--config <path>`; fail-closed)"
            ),
        ))
    }
}

fn resolve_server_name(explicit: Option<&str>, mode: &TransportMode) -> String {
    if let Some(name) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return name.to_owned();
    }
    match mode {
        TransportMode::Stdio { program, .. } => {
            let norm = normalize_command_name(program);
            if norm.is_empty() {
                "stdio-server".to_owned()
            } else {
                norm
            }
        }
        TransportMode::Http { upstream_url, .. } => upstream_url
            .host_str()
            .filter(|h| !h.is_empty())
            .unwrap_or("http-server")
            .to_owned(),
    }
}

struct BuiltInspector {
    inspector: McpInspector,
    audit_store: Option<Arc<SqliteAuditStore>>,
}

fn build_inspector(
    compiled: Arc<CompiledPolicy>,
    server_name: &str,
    pins_override: Option<&Path>,
) -> Result<BuiltInspector, (u8, String)> {
    let policy_cfg = compiled.config();

    if policy_cfg.approval.tty_mode == TtyMode::TtyOnly
        && !TtyApprovalHandler::probe_controlling_tty()
    {
        return Err((
            EXIT_RUNTIME_ERROR,
            "controlling TTY is unavailable while [approval].tty_mode = \"tty_only\" (fail-closed)"
                .to_owned(),
        ));
    }

    let redaction_val = serde_json::to_value(&policy_cfg.redaction).map_err(|err| {
        (
            EXIT_RUNTIME_ERROR,
            format!("failed to bridge [redaction] config: {err}"),
        )
    })?;
    let redactor_cfg: RedactorConfig = serde_json::from_value(redaction_val).map_err(|err| {
        (
            EXIT_RUNTIME_ERROR,
            format!("invalid bridged [redaction] config: {err}"),
        )
    })?;
    let max_scan_bytes = redactor_cfg.max_scan_bytes;
    let max_regex_size_bytes = redactor_cfg.max_regex_size_bytes;

    let salt = resolve_salt(redactor_cfg.hash_salt_env.as_deref())
        .map_err(|msg| (EXIT_RUNTIME_ERROR, msg))?;
    let redactor = Arc::new(Redactor::with_salt(redactor_cfg, salt).map_err(|err| {
        (
            EXIT_RUNTIME_ERROR,
            format!("failed to initialize redactor: {err}"),
        )
    })?);

    let injection_val = serde_json::to_value(&policy_cfg.injection_guard).map_err(|err| {
        (
            EXIT_RUNTIME_ERROR,
            format!("failed to bridge [injection_guard] config: {err}"),
        )
    })?;
    let injection_cfg: InjectionGuardConfig =
        serde_json::from_value(injection_val).map_err(|err| {
            (
                EXIT_RUNTIME_ERROR,
                format!("invalid bridged [injection_guard] config: {err}"),
            )
        })?;
    let injection = Arc::new(
        InjectionAnalyzer::with_limits(injection_cfg, max_scan_bytes, max_regex_size_bytes)
            .map_err(|err| {
                (
                    EXIT_RUNTIME_ERROR,
                    format!("failed to initialize injection analyzer: {err}"),
                )
            })?,
    );

    let approval: Arc<dyn ApprovalHandler> = Arc::new(TtyApprovalHandler::new(
        TtyApprovalConfig::from_policy(policy_cfg),
        Some(Arc::clone(&redactor)),
    ));

    let audit_store = if policy_cfg.audit.enabled {
        let audit_cfg = AuditStoreConfig::from_policy(policy_cfg).map_err(|err| {
            (
                EXIT_RUNTIME_ERROR,
                format!("failed to configure audit store: {err}"),
            )
        })?;
        let store = SqliteAuditStore::open(audit_cfg, Arc::clone(&redactor)).map_err(|err| {
            (
                EXIT_RUNTIME_ERROR,
                format!("failed to open SQLite audit store: {err}"),
            )
        })?;
        Some(Arc::new(store))
    } else {
        None
    };

    let audit_sink: Option<Arc<dyn AuditSink>> = audit_store
        .as_ref()
        .map(|s| Arc::clone(s) as Arc<dyn AuditSink>);

    let mut proxy_cfg = ProxyConfig::from_policy(policy_cfg, server_name);
    if let Some(pin_path) = pins_override {
        proxy_cfg.pin_file_path = Some(pin_path.to_path_buf());
    }

    let inspector = McpInspector::new(
        proxy_cfg,
        Arc::new(PolicyEngine::new(compiled)),
        redactor,
        injection,
        approval,
        audit_sink,
    )
    .map_err(|err| {
        (
            EXIT_RUNTIME_ERROR,
            format!("failed to initialize MCP inspector: {err}"),
        )
    })?;

    Ok(BuiltInspector {
        inspector,
        audit_store,
    })
}

fn shutdown_audit_store(store: Option<Arc<SqliteAuditStore>>) -> Result<(), String> {
    if let Some(store) = store {
        let _ = store
            .flush_and_shutdown()
            .map_err(|err| format!("failed to flush audit store on shutdown: {err}"))?;
    }
    Ok(())
}

fn resolve_salt(hash_salt_env: Option<&str>) -> Result<Option<Vec<u8>>, String> {
    let Some(var_name) = hash_salt_env.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match std::env::var(var_name) {
        Ok(val) if val.is_empty() => Ok(None),
        Ok(val) => Ok(Some(val.into_bytes())),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(_)) => Err(format!(
            "environment variable '{var_name}' configured by [redaction].hash_salt_env \
             contains non-UTF-8 data (fail-closed)"
        )),
    }
}

/// Formats an upstream URL as `scheme://host[:port]` without query parameters, paths, or userinfo
/// so credentials or tokens embedded in upstream URLs are never printed to `stderr`.
fn sanitize_url_origin(url: &Url) -> String {
    let scheme = url.scheme();
    let host = url.host_str().unwrap_or("unknown");
    match url.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    }
}

fn exit_code_from_status(status: std::process::ExitStatus) -> u8 {
    match status.code() {
        Some(0) => EXIT_OK,
        Some(code) => u8::try_from(code).unwrap_or(EXIT_RUNTIME_ERROR),
        None => EXIT_RUNTIME_ERROR,
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        let terminate = async {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut sigterm) => {
                    let _ = sigterm.recv().await;
                }
                Err(_) => {
                    std::future::pending::<()>().await;
                }
            }
        };
        tokio::select! {
            () = ctrl_c => {}
            () = terminate => {}
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn write_stderr_line(line: &str) {
    let mut stderr = io::stderr().lock();
    let _ = writeln!(stderr, "{line}");
    let _ = stderr.flush();
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use crate::cli::{Cli, Commands};

    use super::*;

    fn parse_mcp(argv: &[&str]) -> McpArgs {
        let cli = Cli::try_parse_from(argv).expect("clap parse");
        match cli.command {
            Commands::Mcp(args) => args,
            other => panic!("expected Mcp command, got {other:?}"),
        }
    }

    #[test]
    fn parses_stdio_and_http_modes_with_and_without_listen_addr() {
        // Stdio mode with child flags passed after `--`.
        let stdio_args = parse_mcp(&[
            "agentwall",
            "mcp",
            "--config",
            "agentwall.toml",
            "--",
            "/usr/bin/my-mcp.exe",
            "--flag",
            "value",
        ]);
        let mode = parse_transport_mode(&stdio_args).expect("stdio mode");
        assert!(matches!(
            mode,
            TransportMode::Stdio { ref program, ref args }
                if program == "/usr/bin/my-mcp.exe" && args == &["--flag", "value"]
        ));
        assert_eq!(resolve_server_name(None, &mode), "my-mcp");

        // HTTP mode omitting listen_addr (uses [mcp.http].bind_address from policy).
        let http_default = parse_mcp(&[
            "agentwall",
            "mcp",
            "--http",
            "--upstream",
            "https://mcp.example.com:8443/mcp?token=topsecret",
        ]);
        let mode_default = parse_transport_mode(&http_default).expect("http default mode");
        match &mode_default {
            TransportMode::Http {
                listen_override,
                upstream_url,
            } => {
                assert!(listen_override.is_none());
                assert_eq!(
                    sanitize_url_origin(upstream_url),
                    "https://mcp.example.com:8443"
                );
            }
            TransportMode::Stdio { .. } => panic!("expected Http mode"),
        }
        assert_eq!(resolve_server_name(None, &mode_default), "mcp.example.com");

        // HTTP mode overriding listen_addr.
        let http_override = parse_mcp(&[
            "agentwall",
            "mcp",
            "--http",
            "127.0.0.1:9090",
            "--upstream",
            "http://127.0.0.1:8080/mcp",
        ]);
        let mode_override = parse_transport_mode(&http_override).expect("http override mode");
        assert!(matches!(
            mode_override,
            TransportMode::Http {
                listen_override: Some(addr),
                ..
            } if addr.to_string() == "127.0.0.1:9090"
        ));
    }

    #[test]
    fn rejects_invalid_mode_combinations_with_exit_code_2() {
        let both = parse_mcp(&[
            "agentwall",
            "mcp",
            "--http",
            "--upstream",
            "http://127.0.0.1:8080",
            "--",
            "echo",
        ]);
        assert_eq!(parse_transport_mode(&both).err().map(|(c, _)| c), Some(2));

        let bad_addr = parse_mcp(&[
            "agentwall",
            "mcp",
            "--http",
            "not-a-socket-addr",
            "--upstream",
            "http://127.0.0.1:8080",
        ]);
        assert_eq!(
            parse_transport_mode(&bad_addr).err().map(|(c, _)| c),
            Some(2)
        );

        let bad_scheme = parse_mcp(&[
            "agentwall",
            "mcp",
            "--http",
            "--upstream",
            "ftp://127.0.0.1:21/mcp",
        ]);
        assert_eq!(
            parse_transport_mode(&bad_scheme).err().map(|(c, _)| c),
            Some(2)
        );
    }
}
