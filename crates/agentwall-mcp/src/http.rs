//! Streamable HTTP and legacy HTTP+SSE MCP security proxy transport (`agentwall mcp --http`).
//!
//! Implements a hardened local reverse proxy (`ADR-0002`, `TM-05`, `INV-05`..`INV-08`) supporting:
//! - **Streamable HTTP (MCP 2025-03-26+):** `POST`, `GET`, and `DELETE` on `mcp_path` (plus an
//!   optional `/` fallback when non-conflicting), handling both buffered `application/json` and
//!   chunked `text/event-stream` responses with `Mcp-Session-Id` / `MCP-Protocol-Version` /
//!   `Last-Event-ID` preservation.
//! - **Legacy HTTP+SSE (MCP 2024-11-05):** `GET /sse` with same-origin-validated `event: endpoint`
//!   rewriting (preventing upstream SSRF) and `POST /messages` routed strictly to the configured
//!   upstream origin.
//! - **Transport Hardening (`TM-05`):** loopback `Host` / `:authority` DNS-rebinding defense,
//!   strict `Origin` allowlist checks, `Content-Type: application/json` enforcement on `POST`,
//!   incremental bounded body reads (`413 Payload Too Large`), bounded per-event SSE parsing,
//!   hop-by-hop header stripping, and zero-redirect upstream forwarding.
//!
//! Every JSON-RPC 2.0 frame flows through the shared transport-agnostic [`McpInspector`], ensuring
//! byte-exact passthrough on untouched `ALLOW` frames (`INV-05`) and uniform policy, redaction,
//! schema-pinning, and injection-guard enforcement across transports.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentwall_policy::PolicyConfig;
use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use bytes::Bytes;
use http_body_util::BodyExt as _;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use url::{Origin, Url};

use crate::error::McpError;
use crate::inspector::{InspectOutcome, McpInspector};

/// Default Streamable HTTP endpoint path (`MCP 2025-03-26+`).
pub const DEFAULT_MCP_PATH: &str = "/mcp";

/// Default legacy HTTP+SSE event stream path (`MCP 2024-11-05`).
pub const DEFAULT_LEGACY_SSE_PATH: &str = "/sse";

/// Default legacy HTTP+SSE client message endpoint path (`MCP 2024-11-05`).
pub const DEFAULT_LEGACY_MESSAGE_PATH: &str = "/messages";

/// Default maximum HTTP request/response body size in bytes (`16 MiB`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Default upstream HTTP request timeout in seconds.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 120;

/// Maximum metadata/comment/framing overhead allowed per single SSE event block (`64 KiB`).
const MAX_SSE_EVENT_META_BYTES: usize = 64 * 1024;

/// Bounded capacity of the per-stream SSE forwarding channel (enforces backpressure).
const SSE_CHANNEL_CAPACITY: usize = 64;

/// Maximum number of active legacy SSE endpoint path mappings cached in memory.
const MAX_LEGACY_ENDPOINT_ENTRIES: usize = 1024;

/// Maximum bounded size for non-JSON error text read from upstream before redacting (`64 KiB`).
const MAX_UPSTREAM_ERROR_TEXT_BYTES: usize = 64 * 1024;

/// Standard RFC 9110 §7.6.1 hop-by-hop header names stripped during proxying.
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Configuration for [`HttpProxy`], covering Streamable HTTP, legacy HTTP+SSE, and `TM-05`
/// origin/host/size hardening.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpProxyConfig {
    /// Local socket address to bind (loopback recommended by default, e.g. `127.0.0.1:8787`).
    pub listen_addr: SocketAddr,
    /// Upstream MCP server HTTP/HTTPS URL (only `http` and `https` schemes are permitted).
    pub upstream_url: Url,
    /// Streamable HTTP endpoint path served by the proxy (defaults to upstream path or `"/mcp"`).
    pub mcp_path: String,
    /// Legacy HTTP+SSE stream endpoint path served by the proxy (defaults to `"/sse"`).
    pub legacy_sse_path: String,
    /// Legacy HTTP+SSE client message `POST` path served by the proxy (defaults to `"/messages"`).
    pub legacy_message_path: String,
    /// Hard upper bound in bytes for incoming HTTP bodies and non-SSE upstream JSON responses.
    pub max_body_bytes: usize,
    /// Validate incoming `Origin` headers against [`Self::allowed_origins`] (`TM-05`).
    pub require_origin_check: bool,
    /// Normalized allowlist of permitted browser `Origin` headers.
    pub allowed_origins: Vec<String>,
    /// Timeout applied when establishing upstream HTTP calls and reading non-SSE bodies.
    pub request_timeout: Duration,
}

impl HttpProxyConfig {
    /// Constructs a validated [`HttpProxyConfig`] from a [`PolicyConfig`], optional CLI listen
    /// address override, and required upstream HTTP/HTTPS [`Url`].
    ///
    /// Rejects non-`http`/`https` upstream URLs, unparseable bind addresses, and malformed
    /// `allowed_origins` entries fail-closed (`INV-01`, `TM-05`).
    pub fn from_policy(
        policy: &PolicyConfig,
        listen_override: Option<SocketAddr>,
        upstream_url: Url,
    ) -> Result<Self, McpError> {
        validate_upstream_url(&upstream_url)?;

        let listen_addr = match listen_override {
            Some(addr) => addr,
            None => policy
                .mcp
                .http
                .bind_address
                .parse::<SocketAddr>()
                .map_err(|err| {
                    McpError::Config(format!(
                        "invalid [mcp.http].bind_address '{}': {err}",
                        policy.mcp.http.bind_address
                    ))
                })?,
        };

        let mcp_path = derive_mcp_path(&upstream_url);

        let config = Self {
            listen_addr,
            upstream_url,
            mcp_path,
            legacy_sse_path: DEFAULT_LEGACY_SSE_PATH.to_owned(),
            legacy_message_path: DEFAULT_LEGACY_MESSAGE_PATH.to_owned(),
            max_body_bytes: policy.mcp.http.max_body_bytes,
            require_origin_check: policy.mcp.http.require_origin_check,
            allowed_origins: policy.mcp.http.allowed_origins.clone(),
            request_timeout: Duration::from_secs(policy.mcp.request_timeout_seconds),
        };
        config.validate()?;
        Ok(config)
    }

    /// Validates all URL schemes, route paths, byte limits, timeouts, and origin allowlist
    /// entries fail-closed.
    pub fn validate(&self) -> Result<(), McpError> {
        validate_upstream_url(&self.upstream_url)?;

        if self.max_body_bytes == 0 {
            return Err(McpError::Config(
                "max_body_bytes must be greater than 0".to_owned(),
            ));
        }
        if self.request_timeout.is_zero() {
            return Err(McpError::Config(
                "request_timeout must be greater than 0".to_owned(),
            ));
        }

        let mcp = normalize_route_path(&self.mcp_path, "mcp_path")?;
        let sse = normalize_route_path(&self.legacy_sse_path, "legacy_sse_path")?;
        let msg = normalize_route_path(&self.legacy_message_path, "legacy_message_path")?;

        if mcp == sse || mcp == msg || sse == msg {
            return Err(McpError::Config(format!(
                "HTTP proxy route paths must be distinct (mcp='{mcp}', legacy_sse='{sse}', legacy_message='{msg}')"
            )));
        }

        for origin in &self.allowed_origins {
            let _ = parse_origin_spec(origin, true)?;
        }

        Ok(())
    }
}

/// Transparent Streamable HTTP and legacy HTTP+SSE MCP security reverse proxy (`ADR-0002`, `TM-05`).
pub struct HttpProxy {
    state: Arc<HttpProxyState>,
}

impl std::fmt::Debug for HttpProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpProxy")
            .field("listen_addr", &self.state.config.listen_addr)
            .field("upstream_url", &self.state.config.upstream_url.as_str())
            .field("mcp_path", &self.state.mcp_path)
            .field("legacy_sse_path", &self.state.legacy_sse_path)
            .field("legacy_message_path", &self.state.legacy_message_path)
            .finish_non_exhaustive()
    }
}

/// Task handle returned for the background HTTP proxy server task.
pub type HttpProxyTaskHandle = JoinHandle<Result<(), McpError>>;

/// Handle to a background [`HttpProxy`] listener spawned via [`HttpProxy::spawn`].
#[derive(Debug)]
pub struct RunningHttpProxy {
    local_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<HttpProxyTaskHandle>,
}

impl RunningHttpProxy {
    /// Returns the actual bound local [`SocketAddr`] (resolving ephemeral `:0` ports).
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Triggers graceful shutdown of the background listener without awaiting completion.
    ///
    /// Returns `true` if the signal was delivered, or `false` if shutdown was already triggered.
    pub fn trigger_shutdown(&mut self) -> bool {
        self.shutdown_tx
            .take()
            .is_some_and(|tx| tx.send(()).is_ok())
    }

    /// Triggers graceful shutdown and awaits the background HTTP server task to finish.
    pub async fn shutdown(mut self) -> Result<(), McpError> {
        let _ = self.trigger_shutdown();
        let Some(handle) = self.join_handle.take() else {
            return Ok(());
        };
        handle.await.map_err(|err| {
            McpError::Transport(format!("HTTP proxy background task failed: {err}"))
        })?
    }

    /// Consumes this handle and returns the bound socket address, shutdown trigger, and join handle.
    pub fn into_parts(
        mut self,
    ) -> (
        SocketAddr,
        Option<oneshot::Sender<()>>,
        Option<HttpProxyTaskHandle>,
    ) {
        (
            self.local_addr,
            self.shutdown_tx.take(),
            self.join_handle.take(),
        )
    }
}

impl Drop for RunningHttpProxy {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

struct HttpProxyState {
    inspector: Arc<McpInspector>,
    config: HttpProxyConfig,
    client: reqwest::Client,
    mcp_path: String,
    legacy_sse_path: String,
    legacy_message_path: String,
    enforce_loopback_host: bool,
    allowed_origins: Vec<ParsedOrigin>,
    upstream_origin: Origin,
    upstream_origin_base: Url,
    legacy_sse_upstream_url: Url,
    legacy_routes: Mutex<LegacyEndpointTable>,
    shutdown_tx: watch::Sender<bool>,
}

impl HttpProxy {
    /// Creates a new [`HttpProxy`] after validating `config` and initializing the upstream HTTP
    /// client (with redirects disabled to prevent upstream-induced SSRF).
    pub fn new(inspector: Arc<McpInspector>, config: HttpProxyConfig) -> Result<Self, McpError> {
        config.validate()?;

        let mcp_path = normalize_route_path(&config.mcp_path, "mcp_path")?;
        let legacy_sse_path = normalize_route_path(&config.legacy_sse_path, "legacy_sse_path")?;
        let legacy_message_path =
            normalize_route_path(&config.legacy_message_path, "legacy_message_path")?;

        let mut allowed_origins = Vec::with_capacity(config.allowed_origins.len());
        for raw in &config.allowed_origins {
            allowed_origins.push(parse_origin_spec(raw, true)?);
        }

        let upstream_origin = config.upstream_url.origin();
        let mut upstream_origin_base = config.upstream_url.clone();
        upstream_origin_base.set_path("/");
        upstream_origin_base.set_query(None);
        upstream_origin_base.set_fragment(None);

        let legacy_sse_upstream_url =
            resolve_legacy_sse_upstream_url(&config.upstream_url, &legacy_sse_path);

        let connect_timeout = config.request_timeout.min(Duration::from_secs(30));
        let mut client_builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect_timeout);

        if is_url_loopback(&config.upstream_url) {
            client_builder = client_builder.no_proxy();
        }

        let client = client_builder
            .build()
            .map_err(|err| McpError::Transport(format!("failed to build HTTP client: {err}")))?;

        let (shutdown_tx, _shutdown_rx) = watch::channel(false);

        let state = Arc::new(HttpProxyState {
            inspector,
            enforce_loopback_host: config.listen_addr.ip().is_loopback(),
            config,
            client,
            mcp_path,
            legacy_sse_path,
            legacy_message_path,
            allowed_origins,
            upstream_origin,
            upstream_origin_base,
            legacy_sse_upstream_url,
            legacy_routes: Mutex::new(LegacyEndpointTable::default()),
            shutdown_tx,
        });

        Ok(Self { state })
    }

    /// Returns the validated [`HttpProxyConfig`].
    pub fn config(&self) -> &HttpProxyConfig {
        &self.state.config
    }

    /// Returns the shared [`McpInspector`] backing this proxy.
    pub fn inspector(&self) -> &Arc<McpInspector> {
        &self.state.inspector
    }

    /// Builds an [`axum::Router`] configured with Streamable HTTP and legacy HTTP+SSE routes.
    pub fn router(&self) -> Router {
        let state = Arc::clone(&self.state);
        let mcp_route = post(handle_streamable_post)
            .get(handle_streamable_get)
            .delete(handle_streamable_delete);

        let mut router = Router::new()
            .route(&state.mcp_path, mcp_route)
            .route(&state.legacy_sse_path, get(handle_legacy_sse_get))
            .route(&state.legacy_message_path, post(handle_legacy_message_post));

        if state.mcp_path != "/" && state.legacy_sse_path != "/" && state.legacy_message_path != "/"
        {
            router = router.route(
                "/",
                post(handle_streamable_post)
                    .get(handle_streamable_get)
                    .delete(handle_streamable_delete),
            );
        }

        router.with_state(state)
    }

    /// Binds [`HttpProxyConfig::listen_addr`] and serves requests until `shutdown` resolves.
    pub async fn serve_with_shutdown(
        self,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), McpError> {
        let listener = TcpListener::bind(self.state.config.listen_addr).await?;
        let router = self.router();
        let shutdown_tx = self.state.shutdown_tx.clone();

        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                shutdown.await;
                let _ = shutdown_tx.send(true);
            })
            .await
            .map_err(McpError::Io)
    }

    /// Binds [`HttpProxyConfig::listen_addr`] immediately and spawns the HTTP server onto a
    /// background Tokio task, returning [`RunningHttpProxy`] with the bound [`SocketAddr`].
    pub async fn spawn(self) -> Result<RunningHttpProxy, McpError> {
        let listener = TcpListener::bind(self.state.config.listen_addr).await?;
        let local_addr = listener.local_addr()?;
        let router = self.router();
        let shutdown_tx_watch = self.state.shutdown_tx.clone();
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let join_handle = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                    let _ = shutdown_tx_watch.send(true);
                })
                .await
                .map_err(McpError::Io)
        });

        Ok(RunningHttpProxy {
            local_addr,
            shutdown_tx: Some(shutdown_tx),
            join_handle: Some(join_handle),
        })
    }
}

// -----------------------------------------------------------------------------
// Route handlers: Streamable HTTP (MCP 2025-03-26+) & Legacy SSE (MCP 2024-11-05)
// -----------------------------------------------------------------------------

async fn handle_streamable_post(
    State(state): State<Arc<HttpProxyState>>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();

    if let Err(resp) = validate_security_headers(&state, &parts.uri, &parts.headers) {
        return resp;
    }

    if !is_json_content_type(&parts.headers) {
        return plain_error_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/json",
        );
    }

    if has_unsupported_content_encoding(&parts.headers) {
        return plain_error_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Encoding is not supported on MCP requests",
        );
    }

    let raw_body =
        match read_bounded_axum_body(body, &parts.headers, state.config.max_body_bytes).await {
            Ok(bytes) => bytes,
            Err(BodyReadError::TooLarge) => {
                return plain_error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body exceeds max_body_bytes",
                );
            }
            Err(BodyReadError::Io(msg)) => {
                return plain_error_response(
                    StatusCode::BAD_REQUEST,
                    &format!("failed to read request body: {msg}"),
                );
            }
        };

    let outcome = state.inspector.inspect_client_message(&raw_body).await;
    let (forward_bytes, mutated) = match outcome {
        InspectOutcome::RejectWithError(err_bytes) => {
            return json_response(StatusCode::OK, None, err_bytes);
        }
        InspectOutcome::Drop { .. } => {
            return StatusCode::ACCEPTED.into_response();
        }
        InspectOutcome::ForwardRaw(bytes) => (bytes, false),
        InspectOutcome::ForwardMutated(bytes) => (bytes, true),
    };

    let upstream_url = build_streamable_upstream_url(&state.config.upstream_url, parts.uri.query());
    let upstream_resp = match send_upstream_request(
        &state,
        Method::POST,
        upstream_url,
        &parts.headers,
        Some((forward_bytes, mutated)),
    )
    .await
    {
        Ok(resp) => resp,
        Err(resp) => return resp,
    };

    handle_upstream_post_response(&state, upstream_resp).await
}

async fn handle_streamable_get(State(state): State<Arc<HttpProxyState>>, req: Request) -> Response {
    let (parts, _body) = req.into_parts();

    if let Err(resp) = validate_security_headers(&state, &parts.uri, &parts.headers) {
        return resp;
    }

    let upstream_url = build_streamable_upstream_url(&state.config.upstream_url, parts.uri.query());
    let upstream_resp = match send_upstream_request(
        &state,
        Method::GET,
        upstream_url,
        &parts.headers,
        None,
    )
    .await
    {
        Ok(resp) => resp,
        Err(resp) => return resp,
    };

    handle_upstream_sse_or_error(&state, upstream_resp, false).await
}

async fn handle_streamable_delete(
    State(state): State<Arc<HttpProxyState>>,
    req: Request,
) -> Response {
    let (parts, _body) = req.into_parts();

    if let Err(resp) = validate_security_headers(&state, &parts.uri, &parts.headers) {
        return resp;
    }

    let upstream_url = build_streamable_upstream_url(&state.config.upstream_url, parts.uri.query());
    let upstream_resp =
        match send_upstream_request(&state, Method::DELETE, upstream_url, &parts.headers, None)
            .await
        {
            Ok(resp) => resp,
            Err(resp) => return resp,
        };

    let status = upstream_resp.status();
    let safe_headers = copy_safe_response_headers(upstream_resp.headers());

    let body_bytes = match read_bounded_reqwest_body(
        upstream_resp,
        state
            .config
            .max_body_bytes
            .min(MAX_UPSTREAM_ERROR_TEXT_BYTES),
        state.config.request_timeout,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(UpstreamReadError::TooLarge) => {
            return plain_error_response(
                StatusCode::BAD_GATEWAY,
                "upstream DELETE response exceeded size limit",
            );
        }
        Err(UpstreamReadError::Timeout) => {
            return plain_error_response(
                StatusCode::GATEWAY_TIMEOUT,
                "upstream DELETE response timed out",
            );
        }
        Err(UpstreamReadError::Io) => {
            return plain_error_response(
                StatusCode::BAD_GATEWAY,
                "failed to read upstream DELETE response",
            );
        }
    };

    if body_bytes.is_empty() {
        return empty_response(status, safe_headers);
    }

    let redacted_text = redact_upstream_text(&state, &body_bytes);
    text_response(status, safe_headers, redacted_text)
}

async fn handle_legacy_sse_get(State(state): State<Arc<HttpProxyState>>, req: Request) -> Response {
    let (parts, _body) = req.into_parts();

    if let Err(resp) = validate_security_headers(&state, &parts.uri, &parts.headers) {
        return resp;
    }

    let upstream_url =
        build_streamable_upstream_url(&state.legacy_sse_upstream_url, parts.uri.query());
    let upstream_resp = match send_upstream_request(
        &state,
        Method::GET,
        upstream_url,
        &parts.headers,
        None,
    )
    .await
    {
        Ok(resp) => resp,
        Err(resp) => return resp,
    };

    handle_upstream_sse_or_error(&state, upstream_resp, true).await
}

async fn handle_legacy_message_post(
    State(state): State<Arc<HttpProxyState>>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();

    if let Err(resp) = validate_security_headers(&state, &parts.uri, &parts.headers) {
        return resp;
    }

    if !is_json_content_type(&parts.headers) {
        return plain_error_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/json",
        );
    }

    if has_unsupported_content_encoding(&parts.headers) {
        return plain_error_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Encoding is not supported on MCP requests",
        );
    }

    let raw_body =
        match read_bounded_axum_body(body, &parts.headers, state.config.max_body_bytes).await {
            Ok(bytes) => bytes,
            Err(BodyReadError::TooLarge) => {
                return plain_error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body exceeds max_body_bytes",
                );
            }
            Err(BodyReadError::Io(msg)) => {
                return plain_error_response(
                    StatusCode::BAD_REQUEST,
                    &format!("failed to read request body: {msg}"),
                );
            }
        };

    let outcome = state.inspector.inspect_client_message(&raw_body).await;
    let (forward_bytes, mutated) = match outcome {
        InspectOutcome::RejectWithError(err_bytes) => {
            return json_response(StatusCode::OK, None, err_bytes);
        }
        InspectOutcome::Drop { .. } => {
            return StatusCode::ACCEPTED.into_response();
        }
        InspectOutcome::ForwardRaw(bytes) => (bytes, false),
        InspectOutcome::ForwardMutated(bytes) => (bytes, true),
    };

    let upstream_url = match resolve_legacy_message_target_url(&state, parts.uri.query()) {
        Ok(url) => url,
        Err(resp) => return resp,
    };

    let upstream_resp = match send_upstream_request(
        &state,
        Method::POST,
        upstream_url,
        &parts.headers,
        Some((forward_bytes, mutated)),
    )
    .await
    {
        Ok(resp) => resp,
        Err(resp) => return resp,
    };

    handle_upstream_post_response(&state, upstream_resp).await
}

// -----------------------------------------------------------------------------
// Upstream forwarding and response handling
// -----------------------------------------------------------------------------

async fn send_upstream_request(
    state: &Arc<HttpProxyState>,
    method: Method,
    upstream_url: Url,
    incoming_headers: &HeaderMap,
    body: Option<(Vec<u8>, bool)>,
) -> Result<reqwest::Response, Response> {
    // Defense-in-depth invariant: upstream request MUST always target the configured origin.
    if upstream_url.origin() != state.upstream_origin {
        return Err(plain_error_response(
            StatusCode::BAD_GATEWAY,
            "blocked upstream request targeting mismatched origin",
        ));
    }

    let mut req_builder = state.client.request(method, upstream_url);
    let forwarded_headers = copy_safe_request_headers(incoming_headers, body.as_ref().map(|b| b.1));
    req_builder = req_builder.headers(forwarded_headers);

    if let Some((payload, _mutated)) = body {
        req_builder = req_builder.body(payload);
    }

    match tokio::time::timeout(state.config.request_timeout, req_builder.send()).await {
        Ok(Ok(resp)) => Ok(resp),
        Ok(Err(err)) => {
            let sanitized = err.without_url();
            Err(plain_error_response(
                StatusCode::BAD_GATEWAY,
                &format!("upstream MCP request failed: {sanitized}"),
            ))
        }
        Err(_) => Err(plain_error_response(
            StatusCode::GATEWAY_TIMEOUT,
            "upstream MCP request timed out",
        )),
    }
}

async fn handle_upstream_post_response(
    state: &Arc<HttpProxyState>,
    upstream_resp: reqwest::Response,
) -> Response {
    let status = upstream_resp.status();
    let raw_headers = upstream_resp.headers().clone();

    if has_unsupported_content_encoding(&raw_headers) {
        return plain_error_response(
            StatusCode::BAD_GATEWAY,
            "upstream returned unsupported Content-Encoding",
        );
    }

    let media_type = extract_media_type(&raw_headers);
    let safe_headers = copy_safe_response_headers(&raw_headers);

    if media_type.as_deref() == Some("text/event-stream") {
        if !status.is_success() {
            return read_and_redact_upstream_error(state, upstream_resp, status, safe_headers)
                .await;
        }
        return stream_upstream_sse(state, upstream_resp, status, safe_headers, false);
    }

    if status == StatusCode::NO_CONTENT {
        return empty_response(status, safe_headers);
    }

    let resp_bytes = match read_bounded_reqwest_body(
        upstream_resp,
        state.config.max_body_bytes,
        state.config.request_timeout,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(UpstreamReadError::TooLarge) => {
            return plain_error_response(
                StatusCode::BAD_GATEWAY,
                "upstream response exceeded max_body_bytes",
            );
        }
        Err(UpstreamReadError::Timeout) => {
            return plain_error_response(
                StatusCode::GATEWAY_TIMEOUT,
                "upstream response body timed out",
            );
        }
        Err(UpstreamReadError::Io) => {
            return plain_error_response(
                StatusCode::BAD_GATEWAY,
                "failed to read upstream response body",
            );
        }
    };

    if resp_bytes.is_empty() {
        return empty_response(status, safe_headers);
    }

    if media_type.as_deref() == Some("application/json") {
        if status.is_success() || looks_like_jsonrpc(&resp_bytes) {
            return apply_server_inspection_json(
                state,
                status,
                safe_headers,
                raw_headers.get(header::CONTENT_TYPE).cloned(),
                &resp_bytes,
            )
            .await;
        }
        let redacted = redact_upstream_text(state, &resp_bytes);
        return json_response(status, Some(safe_headers), redacted.into_bytes());
    }

    // Legacy `POST /messages` and Streamable HTTP notifications commonly reply `202 Accepted`
    // with a short plain-text acknowledgement such as `"Accepted"`.
    if status == StatusCode::ACCEPTED || !status.is_success() {
        let redacted = redact_upstream_text(state, &resp_bytes);
        return text_response(status, safe_headers, redacted);
    }

    plain_error_response(
        StatusCode::BAD_GATEWAY,
        "upstream returned unsupported Content-Type for MCP POST response",
    )
}

async fn handle_upstream_sse_or_error(
    state: &Arc<HttpProxyState>,
    upstream_resp: reqwest::Response,
    legacy_mode: bool,
) -> Response {
    let status = upstream_resp.status();
    let raw_headers = upstream_resp.headers().clone();

    if has_unsupported_content_encoding(&raw_headers) {
        return plain_error_response(
            StatusCode::BAD_GATEWAY,
            "upstream returned unsupported Content-Encoding",
        );
    }

    let safe_headers = copy_safe_response_headers(&raw_headers);
    let media_type = extract_media_type(&raw_headers);

    if !status.is_success() {
        return read_and_redact_upstream_error(state, upstream_resp, status, safe_headers).await;
    }

    if media_type.as_deref() != Some("text/event-stream") {
        return plain_error_response(
            StatusCode::BAD_GATEWAY,
            "upstream GET endpoint did not return text/event-stream",
        );
    }

    stream_upstream_sse(state, upstream_resp, status, safe_headers, legacy_mode)
}

async fn apply_server_inspection_json(
    state: &Arc<HttpProxyState>,
    upstream_status: StatusCode,
    mut safe_headers: HeaderMap,
    original_content_type: Option<HeaderValue>,
    resp_bytes: &[u8],
) -> Response {
    match state.inspector.inspect_server_message(resp_bytes).await {
        InspectOutcome::ForwardRaw(raw) => {
            let ct = original_content_type
                .unwrap_or_else(|| HeaderValue::from_static("application/json"));
            safe_headers.insert(header::CONTENT_TYPE, ct);
            build_response(upstream_status, safe_headers, Body::from(raw))
        }
        InspectOutcome::ForwardMutated(mutated) => {
            safe_headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            build_response(upstream_status, safe_headers, Body::from(mutated))
        }
        InspectOutcome::RejectWithError(err_bytes) => {
            safe_headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            build_response(StatusCode::OK, safe_headers, Body::from(err_bytes))
        }
        InspectOutcome::Drop { .. } => {
            safe_headers.remove(header::CONTENT_TYPE);
            empty_response(StatusCode::NO_CONTENT, safe_headers)
        }
    }
}

async fn read_and_redact_upstream_error(
    state: &Arc<HttpProxyState>,
    upstream_resp: reqwest::Response,
    status: StatusCode,
    safe_headers: HeaderMap,
) -> Response {
    let limit = state
        .config
        .max_body_bytes
        .min(MAX_UPSTREAM_ERROR_TEXT_BYTES);
    match read_bounded_reqwest_body(upstream_resp, limit, state.config.request_timeout).await {
        Ok(bytes) if bytes.is_empty() => empty_response(status, safe_headers),
        Ok(bytes) => {
            let redacted = redact_upstream_text(state, &bytes);
            text_response(status, safe_headers, redacted)
        }
        Err(_) => empty_response(status, safe_headers),
    }
}

fn stream_upstream_sse(
    state: &Arc<HttpProxyState>,
    mut upstream_resp: reqwest::Response,
    status: StatusCode,
    mut safe_headers: HeaderMap,
    legacy_mode: bool,
) -> Response {
    safe_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    safe_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(SSE_CHANNEL_CAPACITY);
    let task_state = Arc::clone(state);
    let mut shutdown_rx = state.shutdown_tx.subscribe();

    tokio::spawn(async move {
        let max_event_bytes = task_state.inspector.config().max_frame_bytes;
        let mut parser = BoundedSseParser::new(max_event_bytes, MAX_SSE_EVENT_META_BYTES);

        loop {
            let next_chunk = tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown_rx) => break,
                () = tx.closed() => break,
                chunk_res = upstream_resp.chunk() => chunk_res,
            };

            match next_chunk {
                Ok(Some(chunk)) => {
                    let mut events = Vec::new();
                    let parse_res = parser.push_chunk_into(&chunk, &mut events);
                    if !process_sse_events(&task_state, events, legacy_mode, &tx).await {
                        break;
                    }
                    if parse_res.is_err() {
                        // Oversized or malformed SSE frame: terminate stream fail-closed.
                        break;
                    }
                }
                Ok(None) => {
                    if let Ok(events) = parser.finish() {
                        let _ = process_sse_events(&task_state, events, legacy_mode, &tx).await;
                    }
                    break;
                }
                Err(_) => break,
            }
        }
    });

    let body = Body::from_stream(ReceiverStream::new(rx));
    build_response(status, safe_headers, body)
}

async fn process_sse_events(
    state: &Arc<HttpProxyState>,
    events: Vec<SseEvent>,
    legacy_mode: bool,
    tx: &mpsc::Sender<Result<Bytes, std::io::Error>>,
) -> bool {
    for event in events {
        let Some(data) = event.data.as_deref() else {
            // Comment-only keepalive or retry-only frame: forward raw bytes untouched.
            if !event.raw_block.is_empty()
                && tx.send(Ok(Bytes::from(event.raw_block))).await.is_err()
            {
                return false;
            }
            continue;
        };

        if legacy_mode && event.event_type.as_deref() == Some("endpoint") {
            match rewrite_legacy_endpoint(state, data) {
                Ok(rewritten) => {
                    let frame = format_sse_event(
                        Some("endpoint"),
                        event.id.as_deref(),
                        event.retry.as_deref(),
                        rewritten.as_bytes(),
                    );
                    if tx.send(Ok(Bytes::from(frame))).await.is_err() {
                        return false;
                    }
                }
                Err(_) => {
                    // Malicious or foreign-origin SSRF endpoint: drop and abort stream fail-closed.
                    return false;
                }
            }
            continue;
        }

        // Preserve empty-data resumability priming events (`id: ...\ndata:\n\n`) without forwarding
        // uninspected payloads.
        if data.is_empty() {
            if event.id.is_some() && tx.send(Ok(Bytes::from(event.raw_block))).await.is_err() {
                return false;
            }
            continue;
        }

        let outcome = state.inspector.inspect_server_message(data).await;
        match outcome {
            InspectOutcome::ForwardRaw(_) => {
                if tx.send(Ok(Bytes::from(event.raw_block))).await.is_err() {
                    return false;
                }
            }
            InspectOutcome::ForwardMutated(mutated) => {
                let frame = format_sse_event(
                    event.event_type.as_deref(),
                    event.id.as_deref(),
                    event.retry.as_deref(),
                    &mutated,
                );
                if tx.send(Ok(Bytes::from(frame))).await.is_err() {
                    return false;
                }
            }
            InspectOutcome::RejectWithError(err_bytes) => {
                let frame = format_sse_event(
                    event.event_type.as_deref(),
                    event.id.as_deref(),
                    event.retry.as_deref(),
                    &err_bytes,
                );
                if tx.send(Ok(Bytes::from(frame))).await.is_err() {
                    return false;
                }
            }
            InspectOutcome::Drop { .. } => {
                // Intentionally emit nothing for dropped events (e.g. unsolicited IDs).
            }
        }
    }
    true
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

// -----------------------------------------------------------------------------
// Legacy SSE endpoint rewriting & bounded table (zero SSRF)
// -----------------------------------------------------------------------------

#[derive(Default)]
struct LegacyEndpointTable {
    next_seq: u64,
    entries: HashMap<Option<String>, (String, u64)>,
    latest_path: Option<String>,
}

impl LegacyEndpointTable {
    fn record(&mut self, query: Option<String>, upstream_path: String) {
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        self.latest_path = Some(upstream_path.clone());

        if !self.entries.contains_key(&query) && self.entries.len() >= MAX_LEGACY_ENDPOINT_ENTRIES {
            let oldest_key = self
                .entries
                .iter()
                .min_by_key(|(_, (_, s))| *s)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest_key {
                self.entries.remove(&k);
            }
        }

        self.entries.insert(query, (upstream_path, seq));
    }

    fn resolve_path(&self, query: Option<&str>, default_path: &str) -> String {
        let key = query.map(str::to_owned);
        if let Some((path, _)) = self.entries.get(&key) {
            return path.clone();
        }
        if let Some(ref latest) = self.latest_path {
            return latest.clone();
        }
        default_path.to_owned()
    }
}

fn rewrite_legacy_endpoint(
    state: &HttpProxyState,
    raw_endpoint_bytes: &[u8],
) -> Result<String, McpError> {
    let raw_str = std::str::from_utf8(raw_endpoint_bytes)?;
    let trimmed = raw_str.trim();
    if trimmed.is_empty() {
        return Err(McpError::InvalidProtocol(
            "legacy SSE endpoint event contained empty URL".to_owned(),
        ));
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b == b'\\' || b == b' ')
    {
        return Err(McpError::InvalidProtocol(
            "legacy SSE endpoint URL contained forbidden control or backslash characters"
                .to_owned(),
        ));
    }
    if trimmed.starts_with("//") {
        return Err(McpError::InvalidProtocol(
            "legacy SSE endpoint URL must not be scheme-relative".to_owned(),
        ));
    }

    let resolved = if looks_like_absolute_scheme(trimmed) {
        Url::parse(trimmed).map_err(|err| {
            McpError::InvalidProtocol(format!("invalid legacy SSE endpoint URL: {err}"))
        })?
    } else {
        state.legacy_sse_upstream_url.join(trimmed).map_err(|err| {
            McpError::InvalidProtocol(format!("invalid relative legacy SSE endpoint URL: {err}"))
        })?
    };

    if !matches!(resolved.scheme(), "http" | "https") {
        return Err(McpError::InvalidProtocol(format!(
            "legacy SSE endpoint scheme '{}' is not permitted",
            resolved.scheme()
        )));
    }
    if !resolved.username().is_empty() || resolved.password().is_some() {
        return Err(McpError::InvalidProtocol(
            "legacy SSE endpoint URL must not contain userinfo".to_owned(),
        ));
    }
    if resolved.origin() != state.upstream_origin {
        return Err(McpError::InvalidProtocol(
            "legacy SSE endpoint targets a foreign origin (SSRF blocked)".to_owned(),
        ));
    }

    let upstream_path = resolved.path().to_owned();
    let query = resolved.query().map(str::to_owned);

    let mut table = state
        .legacy_routes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    table.record(query.clone(), upstream_path);
    drop(table);

    let rewritten = match query {
        Some(q) if !q.is_empty() => format!("{}?{q}", state.legacy_message_path),
        _ => state.legacy_message_path.clone(),
    };
    Ok(rewritten)
}

fn resolve_legacy_message_target_url(
    state: &HttpProxyState,
    incoming_query: Option<&str>,
) -> Result<Url, Response> {
    let upstream_path = {
        let table = state
            .legacy_routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        table.resolve_path(incoming_query, &state.legacy_message_path)
    };

    let mut target = state.upstream_origin_base.clone();
    target.set_path(&upstream_path);
    target.set_query(incoming_query);
    target.set_fragment(None);

    if target.origin() != state.upstream_origin {
        return Err(plain_error_response(
            StatusCode::BAD_GATEWAY,
            "blocked legacy message target outside configured upstream origin",
        ));
    }

    Ok(target)
}

fn looks_like_absolute_scheme(s: &str) -> bool {
    let Some(colon_pos) = s.find(':') else {
        return false;
    };
    let prefix = &s[..colon_pos];
    if prefix.is_empty() {
        return false;
    }
    let mut bytes = prefix.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

// -----------------------------------------------------------------------------
// Bounded streaming SSE parser and formatter
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct SseEvent {
    event_type: Option<String>,
    id: Option<String>,
    retry: Option<String>,
    data: Option<Vec<u8>>,
    raw_block: Vec<u8>,
}

struct BoundedSseParser {
    max_data_bytes: usize,
    max_meta_bytes: usize,
    first_line: bool,
    pending_cr: bool,
    line_buf: Vec<u8>,
    raw_block: Vec<u8>,
    event_type: Option<String>,
    id: Option<String>,
    retry: Option<String>,
    data: Option<Vec<u8>>,
    meta_bytes: usize,
    has_content: bool,
}

impl BoundedSseParser {
    fn new(max_data_bytes: usize, max_meta_bytes: usize) -> Self {
        Self {
            max_data_bytes,
            max_meta_bytes,
            first_line: true,
            pending_cr: false,
            line_buf: Vec::new(),
            raw_block: Vec::new(),
            event_type: None,
            id: None,
            retry: None,
            data: None,
            meta_bytes: 0,
            has_content: false,
        }
    }

    #[cfg(test)]
    fn push_chunk(&mut self, chunk: &[u8]) -> Result<Vec<SseEvent>, McpError> {
        let mut events = Vec::new();
        self.push_chunk_into(chunk, &mut events)?;
        Ok(events)
    }

    fn push_chunk_into(
        &mut self,
        chunk: &[u8],
        events: &mut Vec<SseEvent>,
    ) -> Result<(), McpError> {
        let max_line = self.max_data_bytes.saturating_add(self.max_meta_bytes);

        for &b in chunk {
            if self.pending_cr {
                self.pending_cr = false;
                if b == b'\n' {
                    if let Some(ev) = self.finalize_line(b"\r\n")? {
                        events.push(ev);
                    }
                    continue;
                }
                if let Some(ev) = self.finalize_line(b"\r")? {
                    events.push(ev);
                }
            }

            if b == b'\r' {
                self.pending_cr = true;
            } else if b == b'\n' {
                if let Some(ev) = self.finalize_line(b"\n")? {
                    events.push(ev);
                }
            } else {
                if self.line_buf.len() >= max_line {
                    return Err(McpError::FrameTooLarge {
                        max_bytes: self.max_data_bytes,
                    });
                }
                self.line_buf.push(b);
            }
        }

        Ok(())
    }

    fn finish(&mut self) -> Result<Vec<SseEvent>, McpError> {
        let mut events = Vec::new();
        if self.pending_cr {
            self.pending_cr = false;
            if let Some(ev) = self.finalize_line(b"\r")? {
                events.push(ev);
            }
        }
        Ok(events)
    }

    fn finalize_line(&mut self, delim: &[u8]) -> Result<Option<SseEvent>, McpError> {
        let max_raw_block = self.max_data_bytes.saturating_add(self.max_meta_bytes);

        if self.line_buf.is_empty() {
            if !self.has_content {
                self.raw_block.clear();
                return Ok(None);
            }
            if self.raw_block.len().saturating_add(delim.len()) > max_raw_block {
                return Err(McpError::FrameTooLarge {
                    max_bytes: self.max_data_bytes,
                });
            }
            self.raw_block.extend_from_slice(delim);
            let event = SseEvent {
                event_type: self.event_type.take(),
                id: self.id.take(),
                retry: self.retry.take(),
                data: self.data.take(),
                raw_block: std::mem::take(&mut self.raw_block),
            };
            self.meta_bytes = 0;
            self.has_content = false;
            return Ok(Some(event));
        }

        let needed_raw = self
            .raw_block
            .len()
            .saturating_add(self.line_buf.len())
            .saturating_add(delim.len());
        if needed_raw > max_raw_block {
            return Err(McpError::FrameTooLarge {
                max_bytes: self.max_data_bytes,
            });
        }
        self.raw_block.extend_from_slice(&self.line_buf);
        self.raw_block.extend_from_slice(delim);

        let mut line: &[u8] = &self.line_buf;
        if self.first_line {
            self.first_line = false;
            if let Some(stripped) = line.strip_prefix(b"\xEF\xBB\xBF") {
                line = stripped;
            }
        }

        self.has_content = true;

        if line.starts_with(b":") {
            add_meta_bytes(
                &mut self.meta_bytes,
                self.max_meta_bytes,
                self.max_data_bytes,
                line.len(),
            )?;
        } else {
            let (field, val) = match line.iter().position(|&c| c == b':') {
                Some(idx) => {
                    let raw_val = &line[idx + 1..];
                    let stripped = raw_val.strip_prefix(b" ").unwrap_or(raw_val);
                    (&line[..idx], stripped)
                }
                None => (line, b"".as_slice()),
            };

            match field {
                b"data" => {
                    if let Some(ref mut existing) = self.data {
                        let new_len = existing.len().saturating_add(1).saturating_add(val.len());
                        if new_len > self.max_data_bytes {
                            return Err(McpError::FrameTooLarge {
                                max_bytes: self.max_data_bytes,
                            });
                        }
                        existing.push(b'\n');
                        existing.extend_from_slice(val);
                    } else {
                        if val.len() > self.max_data_bytes {
                            return Err(McpError::FrameTooLarge {
                                max_bytes: self.max_data_bytes,
                            });
                        }
                        self.data = Some(val.to_vec());
                    }
                }
                b"event" => {
                    add_meta_bytes(
                        &mut self.meta_bytes,
                        self.max_meta_bytes,
                        self.max_data_bytes,
                        line.len(),
                    )?;
                    let s = std::str::from_utf8(val)?;
                    self.event_type = Some(s.to_owned());
                }
                b"id" => {
                    add_meta_bytes(
                        &mut self.meta_bytes,
                        self.max_meta_bytes,
                        self.max_data_bytes,
                        line.len(),
                    )?;
                    if !val.contains(&b'\0') {
                        let s = std::str::from_utf8(val)?;
                        self.id = Some(s.to_owned());
                    }
                }
                b"retry" => {
                    add_meta_bytes(
                        &mut self.meta_bytes,
                        self.max_meta_bytes,
                        self.max_data_bytes,
                        line.len(),
                    )?;
                    if !val.is_empty() && val.iter().all(u8::is_ascii_digit) {
                        let s = std::str::from_utf8(val)?;
                        self.retry = Some(s.to_owned());
                    }
                }
                _ => {
                    add_meta_bytes(
                        &mut self.meta_bytes,
                        self.max_meta_bytes,
                        self.max_data_bytes,
                        line.len(),
                    )?;
                }
            }
        }

        self.line_buf.clear();
        Ok(None)
    }
}

fn add_meta_bytes(
    meta_bytes: &mut usize,
    max_meta_bytes: usize,
    max_data_bytes: usize,
    len: usize,
) -> Result<(), McpError> {
    let next = meta_bytes.saturating_add(len);
    if next > max_meta_bytes {
        return Err(McpError::FrameTooLarge {
            max_bytes: max_data_bytes,
        });
    }
    *meta_bytes = next;
    Ok(())
}

fn format_sse_event(
    event_type: Option<&str>,
    id: Option<&str>,
    retry: Option<&str>,
    data: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().saturating_add(64));
    if let Some(ev) = event_type {
        if !ev.contains('\n') && !ev.contains('\r') {
            out.extend_from_slice(b"event: ");
            out.extend_from_slice(ev.as_bytes());
            out.push(b'\n');
        }
    }
    if let Some(id_str) = id {
        if !id_str.contains('\n') && !id_str.contains('\r') && !id_str.contains('\0') {
            out.extend_from_slice(b"id: ");
            out.extend_from_slice(id_str.as_bytes());
            out.push(b'\n');
        }
    }
    if let Some(retry_str) = retry {
        if retry_str.bytes().all(|b| b.is_ascii_digit()) && !retry_str.is_empty() {
            out.extend_from_slice(b"retry: ");
            out.extend_from_slice(retry_str.as_bytes());
            out.push(b'\n');
        }
    }

    for line in data.split(|&b| b == b'\n') {
        let clean = line.strip_suffix(b"\r").unwrap_or(line);
        out.extend_from_slice(b"data: ");
        out.extend_from_slice(clean);
        out.push(b'\n');
    }
    out.push(b'\n');
    out
}

// -----------------------------------------------------------------------------
// Security hardening: Host DNS-rebinding check, Origin allowlist, bounded body
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedOrigin {
    scheme: String,
    host: String,
    effective_port: u16,
    explicit_port: Option<u16>,
    is_loopback: bool,
}

impl ParsedOrigin {
    fn allows(&self, incoming: &Self) -> bool {
        if self.scheme != incoming.scheme || self.host != incoming.host {
            return false;
        }
        if self.explicit_port.is_some() {
            self.effective_port == incoming.effective_port
        } else if self.is_loopback {
            true
        } else {
            self.effective_port == incoming.effective_port
        }
    }
}

fn validate_security_headers(
    state: &HttpProxyState,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<(), Response> {
    if state.enforce_loopback_host {
        let mut host_values = headers.get_all(header::HOST).iter();
        if let Some(first_host) = host_values.next() {
            if host_values.next().is_some() {
                return Err(plain_error_response(
                    StatusCode::FORBIDDEN,
                    "multiple Host headers are forbidden",
                ));
            }
            let Ok(host_str) = first_host.to_str() else {
                return Err(plain_error_response(
                    StatusCode::FORBIDDEN,
                    "invalid non-ASCII Host header",
                ));
            };
            if !is_valid_loopback_host(host_str) {
                return Err(plain_error_response(
                    StatusCode::FORBIDDEN,
                    "Host header is not a permitted loopback address",
                ));
            }
        }

        if let Some(authority) = uri.authority() {
            if !is_valid_loopback_host(authority.as_str()) {
                return Err(plain_error_response(
                    StatusCode::FORBIDDEN,
                    "request authority is not a permitted loopback address",
                ));
            }
        }
    }

    if state.config.require_origin_check {
        let mut origin_values = headers.get_all(header::ORIGIN).iter();
        if let Some(first_origin) = origin_values.next() {
            if origin_values.next().is_some() {
                return Err(plain_error_response(
                    StatusCode::FORBIDDEN,
                    "multiple Origin headers are forbidden",
                ));
            }
            let Ok(origin_str) = first_origin.to_str() else {
                return Err(plain_error_response(
                    StatusCode::FORBIDDEN,
                    "invalid non-ASCII Origin header",
                ));
            };
            let Ok(parsed_origin) = parse_origin_spec(origin_str, false) else {
                return Err(plain_error_response(
                    StatusCode::FORBIDDEN,
                    "malformed or disallowed Origin header",
                ));
            };
            let permitted = state
                .allowed_origins
                .iter()
                .any(|allowed| allowed.allows(&parsed_origin));
            if !permitted {
                return Err(plain_error_response(
                    StatusCode::FORBIDDEN,
                    "Origin header is not in allowed_origins",
                ));
            }
        }
    }

    Ok(())
}

fn is_valid_loopback_host(raw: &str) -> bool {
    if raw.is_empty()
        || raw.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#')
        })
    {
        return false;
    }

    if let Some(rest) = raw.strip_prefix('[') {
        let Some(close_idx) = rest.find(']') else {
            return false;
        };
        let ipv6_str = &rest[..close_idx];
        let after = &rest[close_idx + 1..];

        let Ok(addr) = ipv6_str.parse::<Ipv6Addr>() else {
            return false;
        };
        if !addr.is_loopback() {
            return false;
        }
        return parse_optional_port_suffix(after);
    }

    let (host_part, port_suffix) = match raw.find(':') {
        Some(idx) => (&raw[..idx], &raw[idx..]),
        None => (raw, ""),
    };

    if !parse_optional_port_suffix(port_suffix) {
        return false;
    }

    host_part.eq_ignore_ascii_case("localhost") || host_part == "127.0.0.1"
}

fn parse_optional_port_suffix(suffix: &str) -> bool {
    if suffix.is_empty() {
        return true;
    }
    let Some(port_str) = suffix.strip_prefix(':') else {
        return false;
    };
    parse_nonzero_port(port_str).is_some()
}

fn parse_nonzero_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some(port)
}

fn parse_origin_spec(raw: &str, allow_trailing_slash: bool) -> Result<ParsedOrigin, McpError> {
    if raw.is_empty()
        || raw.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'\\' | b'?' | b'#' | b'@')
        })
    {
        return Err(McpError::Config(format!("invalid origin '{raw}'")));
    }

    let cleaned = if allow_trailing_slash {
        raw.strip_suffix('/').unwrap_or(raw)
    } else {
        raw
    };

    let Some(scheme_sep) = cleaned.find("://") else {
        return Err(McpError::Config(format!(
            "origin '{raw}' must include http:// or https:// scheme"
        )));
    };
    let authority = &cleaned[scheme_sep + 3..];
    if authority.is_empty() || authority.contains('/') {
        return Err(McpError::Config(format!(
            "origin '{raw}' must contain only scheme, host, and optional port"
        )));
    }

    let explicit_port = if let Some(rest) = authority.strip_prefix('[') {
        let Some(close_idx) = rest.find(']') else {
            return Err(McpError::Config(format!(
                "origin '{raw}' has unclosed IPv6 bracket"
            )));
        };
        let after = &rest[close_idx + 1..];
        if after.is_empty() {
            None
        } else {
            let Some(port_str) = after.strip_prefix(':') else {
                return Err(McpError::Config(format!(
                    "origin '{raw}' has invalid authority suffix"
                )));
            };
            let Some(p) = parse_nonzero_port(port_str) else {
                return Err(McpError::Config(format!("origin '{raw}' has invalid port")));
            };
            Some(p)
        }
    } else if let Some(colon_idx) = authority.find(':') {
        let port_str = &authority[colon_idx + 1..];
        let Some(p) = parse_nonzero_port(port_str) else {
            return Err(McpError::Config(format!("origin '{raw}' has invalid port")));
        };
        Some(p)
    } else {
        None
    };

    let url = Url::parse(cleaned)
        .map_err(|err| McpError::Config(format!("invalid origin '{raw}': {err}")))?;

    if !matches!(url.scheme(), "http" | "https") {
        return Err(McpError::Config(format!(
            "origin '{raw}' must use http or https scheme"
        )));
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(McpError::Config(format!(
            "origin '{raw}' must not include userinfo, path, query, or fragment"
        )));
    }

    let Some(host_str) = url.host_str() else {
        return Err(McpError::Config(format!("origin '{raw}' is missing host")));
    };
    let Some(effective_port) = url.port_or_known_default() else {
        return Err(McpError::Config(format!(
            "origin '{raw}' has unknown default port"
        )));
    };

    let host = host_str.to_ascii_lowercase();
    let is_loopback = host == "localhost" || host == "127.0.0.1" || host == "[::1]";

    Ok(ParsedOrigin {
        scheme: url.scheme().to_owned(),
        host,
        effective_port,
        explicit_port,
        is_loopback,
    })
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let mut iter = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(val) = iter.next() else {
        return false;
    };
    if iter.next().is_some() {
        return false;
    }
    let Ok(s) = val.to_str() else {
        return false;
    };
    let media_type = s.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
}

fn extract_media_type(headers: &HeaderMap) -> Option<String> {
    let val = headers.get(header::CONTENT_TYPE)?.to_str().ok()?;
    let media = val.split(';').next()?.trim();
    if media.is_empty() {
        return None;
    }
    Some(media.to_ascii_lowercase())
}

fn has_unsupported_content_encoding(headers: &HeaderMap) -> bool {
    for val in headers.get_all(header::CONTENT_ENCODING) {
        let Ok(s) = val.to_str() else {
            return true;
        };
        for part in s.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("identity") {
                return true;
            }
        }
    }
    false
}

enum BodyReadError {
    TooLarge,
    Io(String),
}

async fn read_bounded_axum_body(
    mut body: Body,
    headers: &HeaderMap,
    max_bytes: usize,
) -> Result<Vec<u8>, BodyReadError> {
    if let Some(cl_val) = headers.get(header::CONTENT_LENGTH) {
        if let Ok(cl_str) = cl_val.to_str() {
            if let Ok(cl_len) = cl_str.trim().parse::<u64>() {
                if cl_len > max_bytes as u64 {
                    return Err(BodyReadError::TooLarge);
                }
            }
        }
    }

    let mut buf: Vec<u8> = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|err| BodyReadError::Io(err.to_string()))?;
        if let Ok(data) = frame.into_data() {
            if data.len() > max_bytes.saturating_sub(buf.len()) {
                return Err(BodyReadError::TooLarge);
            }
            buf.extend_from_slice(&data);
        }
    }
    Ok(buf)
}

enum UpstreamReadError {
    TooLarge,
    Timeout,
    Io,
}

async fn read_bounded_reqwest_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>, UpstreamReadError> {
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
            return Err(UpstreamReadError::TooLarge);
        }
    }

    let read_fut = async move {
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|_| UpstreamReadError::Io)? {
            if chunk.len() > max_bytes.saturating_sub(buf.len()) {
                return Err(UpstreamReadError::TooLarge);
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    };

    tokio::time::timeout(timeout, read_fut)
        .await
        .map_err(|_| UpstreamReadError::Timeout)?
}

// -----------------------------------------------------------------------------
// Header sanitization and URL helpers
// -----------------------------------------------------------------------------

fn collect_connection_nominated_headers(headers: &HeaderMap) -> HashSet<String> {
    let mut nominated = HashSet::new();
    for val in headers.get_all(header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let name = token.trim().to_ascii_lowercase();
                if !name.is_empty() {
                    nominated.insert(name);
                }
            }
        }
    }
    nominated
}

fn is_hop_by_hop_header(name: &HeaderName, connection_nominated: &HashSet<String>) -> bool {
    let lower = name.as_str();
    HOP_BY_HOP_HEADERS.contains(&lower) || connection_nominated.contains(lower)
}

fn copy_safe_request_headers(incoming: &HeaderMap, body_mutated: Option<bool>) -> HeaderMap {
    let nominated = collect_connection_nominated_headers(incoming);
    let mut out = HeaderMap::new();

    for (name, value) in incoming {
        if is_hop_by_hop_header(name, &nominated) {
            continue;
        }
        if matches!(
            *name,
            header::HOST
                | header::CONTENT_LENGTH
                | header::ACCEPT_ENCODING
                | header::CONTENT_ENCODING
        ) {
            continue;
        }
        if *name == header::CONTENT_TYPE && body_mutated == Some(true) {
            continue;
        }
        out.append(name.clone(), value.clone());
    }

    if body_mutated == Some(true) {
        out.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
    }

    out
}

fn copy_safe_response_headers(upstream: &HeaderMap) -> HeaderMap {
    let nominated = collect_connection_nominated_headers(upstream);
    let mut out = HeaderMap::new();

    for (name, value) in upstream {
        if is_hop_by_hop_header(name, &nominated) {
            continue;
        }
        if matches!(
            *name,
            header::CONTENT_LENGTH | header::CONTENT_ENCODING | header::CONTENT_TYPE
        ) {
            continue;
        }
        out.append(name.clone(), value.clone());
    }

    out
}

fn validate_upstream_url(url: &Url) -> Result<(), McpError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(McpError::Config(format!(
            "upstream_url must use http or https scheme (found '{}')",
            url.scheme()
        )));
    }
    if url.cannot_be_a_base() || url.host_str().is_none() {
        return Err(McpError::Config(
            "upstream_url must include a valid host".to_owned(),
        ));
    }
    Ok(())
}

fn is_url_loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn derive_mcp_path(upstream_url: &Url) -> String {
    let path = upstream_url.path();
    let trimmed = if path.len() > 1 {
        path.trim_end_matches('/')
    } else {
        path
    };
    if trimmed.is_empty()
        || trimmed == "/"
        || trimmed == DEFAULT_LEGACY_SSE_PATH
        || trimmed == DEFAULT_LEGACY_MESSAGE_PATH
    {
        DEFAULT_MCP_PATH.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn normalize_route_path(raw: &str, field_name: &str) -> Result<String, McpError> {
    if !raw.starts_with('/')
        || raw.contains("//")
        || raw.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'?' | b'#' | b'\\' | b'{' | b'}' | b'*')
        })
    {
        return Err(McpError::Config(format!(
            "{field_name} must be a static absolute path starting with '/' without '//' or route patterns (found '{raw}')"
        )));
    }
    let normalized = if raw.len() > 1 {
        raw.trim_end_matches('/')
    } else {
        raw
    };
    if normalized.is_empty() || !normalized.starts_with('/') {
        return Err(McpError::Config(format!(
            "{field_name} must not normalize to an empty path (found '{raw}')"
        )));
    }
    Ok(normalized.to_owned())
}

fn resolve_legacy_sse_upstream_url(upstream_url: &Url, legacy_sse_path: &str) -> Url {
    let normalized_upstream_path = if upstream_url.path().len() > 1 {
        upstream_url.path().trim_end_matches('/')
    } else {
        upstream_url.path()
    };

    if normalized_upstream_path == legacy_sse_path || normalized_upstream_path.ends_with("/sse") {
        return upstream_url.clone();
    }

    let mut url = upstream_url.clone();
    url.set_path(legacy_sse_path);
    url.set_query(None);
    url.set_fragment(None);
    url
}

fn build_streamable_upstream_url(base: &Url, incoming_query: Option<&str>) -> Url {
    let mut url = base.clone();
    if url.query().is_none() {
        if let Some(q) = incoming_query {
            url.set_query(Some(q));
        }
    }
    url
}

fn looks_like_jsonrpc(bytes: &[u8]) -> bool {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return false;
    };
    match val {
        serde_json::Value::Object(ref map) => map
            .get("jsonrpc")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|v| v == "2.0"),
        serde_json::Value::Array(ref items) => items.first().is_some_and(|first| {
            first
                .get("jsonrpc")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|v| v == "2.0")
        }),
        _ => false,
    }
}

fn redact_upstream_text(state: &HttpProxyState, raw: &[u8]) -> String {
    let lossy = String::from_utf8_lossy(raw);
    match state.inspector.redactor().redact_str(&lossy) {
        Ok(res) => res.redacted,
        Err(_) => "[REDACTED:UPSTREAM_BODY_EXCEEDED_SCAN_LIMIT]".to_owned(),
    }
}

// -----------------------------------------------------------------------------
// Response constructors
// -----------------------------------------------------------------------------

fn build_response(status: StatusCode, headers: HeaderMap, body: Body) -> Response {
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    *resp.headers_mut() = headers;
    resp
}

fn empty_response(status: StatusCode, headers: HeaderMap) -> Response {
    build_response(status, headers, Body::empty())
}

fn json_response(status: StatusCode, headers: Option<HeaderMap>, bytes: Vec<u8>) -> Response {
    let mut map = headers.unwrap_or_default();
    map.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    build_response(status, map, Body::from(bytes))
}

fn text_response(status: StatusCode, mut headers: HeaderMap, text: String) -> Response {
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    build_response(status, headers, Body::from(text))
}

fn plain_error_response(status: StatusCode, message: &str) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    build_response(status, headers, Body::from(message.to_owned()))
}

#[cfg(test)]
mod tests {
    use agentwall_core::HeadlessDenyApprovalHandler;
    use agentwall_policy::{CompiledPolicy, PolicyLoader};

    use super::*;

    const EXAMPLE_POLICY: &str = include_str!("../../../examples/agentwall.toml");

    #[test]
    fn loopback_host_validation_blocks_dns_rebinding() {
        assert!(is_valid_loopback_host("localhost"));
        assert!(is_valid_loopback_host("LOCALHOST:8787"));
        assert!(is_valid_loopback_host("127.0.0.1"));
        assert!(is_valid_loopback_host("127.0.0.1:8787"));
        assert!(is_valid_loopback_host("[::1]"));
        assert!(is_valid_loopback_host("[::1]:8787"));

        assert!(!is_valid_loopback_host(""));
        assert!(!is_valid_loopback_host("evil.example"));
        assert!(!is_valid_loopback_host("evil.example:8787"));
        assert!(!is_valid_loopback_host("localhost.evil.example"));
        assert!(!is_valid_loopback_host("sub.localhost"));
        assert!(!is_valid_loopback_host("127.0.0.1.evil.example"));
        assert!(!is_valid_loopback_host("127.0.0.1:0"));
        assert!(!is_valid_loopback_host("127.0.0.1:"));
        assert!(!is_valid_loopback_host("127.0.0.1:99999"));
        assert!(!is_valid_loopback_host("127.0.0.1:+80"));
        assert!(!is_valid_loopback_host("[::ffff:127.0.0.1]:8787"));
        assert!(!is_valid_loopback_host("evil@localhost:8787"));
    }

    #[test]
    fn origin_matching_enforces_scheme_host_and_port_rules() {
        let loopback_any_port =
            parse_origin_spec("http://localhost", true).expect("portless loopback");
        let loopback_3000 =
            parse_origin_spec("http://localhost:3000", true).expect("explicit port 3000");
        let loopback_80 = parse_origin_spec("http://localhost:80", true).expect("explicit port 80");
        let remote_https = parse_origin_spec("https://app.example", true).expect("remote https");

        let req_local_3000 =
            parse_origin_spec("http://localhost:3000", false).expect("req local 3000");
        let req_local_4000 =
            parse_origin_spec("http://localhost:4000", false).expect("req local 4000");
        let req_local_https =
            parse_origin_spec("https://localhost:3000", false).expect("req local https");
        let req_evil = parse_origin_spec("https://evil.example", false).expect("req evil");
        let req_remote_8443 =
            parse_origin_spec("https://app.example:8443", false).expect("req remote 8443");
        let req_remote_default =
            parse_origin_spec("https://app.example", false).expect("req remote 443");

        assert!(loopback_any_port.allows(&req_local_3000));
        assert!(loopback_any_port.allows(&req_local_4000));
        assert!(!loopback_any_port.allows(&req_local_https));
        assert!(!loopback_any_port.allows(&req_evil));

        assert!(loopback_3000.allows(&req_local_3000));
        assert!(!loopback_3000.allows(&req_local_4000));

        assert!(!loopback_80.allows(&req_local_3000));

        assert!(remote_https.allows(&req_remote_default));
        assert!(!remote_https.allows(&req_remote_8443));

        assert!(parse_origin_spec("null", false).is_err());
        assert!(parse_origin_spec("http://localhost:3000/path", false).is_err());
        assert!(parse_origin_spec("http://user@localhost:3000", false).is_err());
        assert!(parse_origin_spec("ftp://localhost", false).is_err());
    }

    #[test]
    fn from_policy_rejects_non_http_schemes_and_derives_paths() {
        let policy = PolicyLoader::from_str(EXAMPLE_POLICY).expect("load policy");

        let ftp_url = Url::parse("ftp://127.0.0.1:21/mcp").expect("url");
        assert!(HttpProxyConfig::from_policy(&policy, None, ftp_url).is_err());

        let file_url = Url::parse("file:///etc/passwd").expect("url");
        assert!(HttpProxyConfig::from_policy(&policy, None, file_url).is_err());

        let custom = Url::parse("http://127.0.0.1:9000/v1/mcp").expect("url");
        let cfg = HttpProxyConfig::from_policy(&policy, None, custom).expect("valid config");
        assert_eq!(cfg.mcp_path, "/v1/mcp");
        assert_eq!(cfg.legacy_sse_path, "/sse");
        assert_eq!(cfg.legacy_message_path, "/messages");

        let sse_upstream = Url::parse("http://127.0.0.1:9000/sse").expect("url");
        let cfg_sse =
            HttpProxyConfig::from_policy(&policy, None, sse_upstream).expect("valid sse config");
        assert_eq!(cfg_sse.mcp_path, "/mcp");
    }

    #[test]
    fn validate_rejects_malformed_and_dynamic_route_paths() {
        let policy = PolicyLoader::from_str(EXAMPLE_POLICY).expect("load policy");
        let base_upstream = Url::parse("http://127.0.0.1:9000/mcp").expect("url");

        for bad_path in [
            "", "//", "///", "/mcp//v1", "/{bad}", "/{bad", "/*", "/mcp/*",
        ] {
            let mut cfg = HttpProxyConfig::from_policy(&policy, None, base_upstream.clone())
                .expect("base config");
            cfg.mcp_path = bad_path.to_owned();
            assert!(
                cfg.validate().is_err(),
                "expected validate() to reject malformed route path '{bad_path}'"
            );
        }

        let mut ok_cfg =
            HttpProxyConfig::from_policy(&policy, None, base_upstream).expect("base config");
        ok_cfg.mcp_path = "/v1/mcp/".to_owned();
        assert!(ok_cfg.validate().is_ok());
    }

    #[test]
    fn bounded_sse_parser_handles_split_chunks_crlf_and_enforces_frame_cap() {
        let mut parser = BoundedSseParser::new(64, 256);

        let stream = b": keepalive\r\n\r\nevent: message\r\nid: 1\r\ndata: {\"a\": 1}\r\n\r\ndata: line1\ndata: line2\n\n";
        let mut collected = Vec::new();
        for piece in stream.chunks(3) {
            collected.extend(parser.push_chunk(piece).expect("valid chunk"));
        }
        collected.extend(parser.finish().expect("finish"));

        assert_eq!(collected.len(), 3);
        assert_eq!(collected[0].data, None);
        assert_eq!(collected[0].raw_block, b": keepalive\r\n\r\n");
        assert_eq!(collected[1].event_type.as_deref(), Some("message"));
        assert_eq!(collected[1].id.as_deref(), Some("1"));
        assert_eq!(collected[1].data.as_deref(), Some(b"{\"a\": 1}".as_slice()));
        assert_eq!(
            collected[1].raw_block,
            b"event: message\r\nid: 1\r\ndata: {\"a\": 1}\r\n\r\n"
        );
        assert_eq!(
            collected[2].data.as_deref(),
            Some(b"line1\nline2".as_slice())
        );

        // Oversized event fails closed immediately while streaming.
        let mut strict = BoundedSseParser::new(16, 64);
        let oversized = format!("data: {}\n\n", "x".repeat(17));
        let err = strict
            .push_chunk(oversized.as_bytes())
            .expect_err("oversized SSE event must fail closed");
        assert!(matches!(err, McpError::FrameTooLarge { max_bytes: 16 }));
    }

    #[test]
    fn legacy_endpoint_rewriter_blocks_ssrf_and_maps_same_origin() {
        let mut policy = PolicyLoader::from_str(EXAMPLE_POLICY).expect("load policy");
        policy.mcp.tool_pin_store_path = String::new();
        let compiled = Arc::new(CompiledPolicy::compile(policy.clone()).expect("compile"));
        let inspector = Arc::new(
            McpInspector::from_compiled_policy(
                compiled,
                "legacy-srv",
                Arc::new(HeadlessDenyApprovalHandler),
                None,
            )
            .expect("inspector"),
        );

        let upstream = Url::parse("http://127.0.0.1:9123/sse").expect("url");
        let cfg = HttpProxyConfig::from_policy(&policy, None, upstream).expect("cfg");
        let proxy = HttpProxy::new(inspector, cfg).expect("proxy");

        // Relative path rewritten to local legacy_message_path preserving query string.
        let rewritten =
            rewrite_legacy_endpoint(&proxy.state, b"/custom/rpc?sessionId=abc-123").expect("ok");
        assert_eq!(rewritten, "/messages?sessionId=abc-123");

        let resolved_url =
            resolve_legacy_message_target_url(&proxy.state, Some("sessionId=abc-123"))
                .expect("resolved");
        assert_eq!(
            resolved_url.as_str(),
            "http://127.0.0.1:9123/custom/rpc?sessionId=abc-123"
        );

        // Same-origin absolute URL accepted and rewritten to local relative path.
        let same_origin = rewrite_legacy_endpoint(
            &proxy.state,
            b"http://127.0.0.1:9123/messages?sessionId=xyz",
        )
        .expect("same origin allowed");
        assert_eq!(same_origin, "/messages?sessionId=xyz");

        // Foreign host, foreign port, scheme-relative, and non-HTTP URLs rejected fail-closed.
        assert!(
            rewrite_legacy_endpoint(&proxy.state, b"http://169.254.169.254/latest/meta-data/")
                .is_err()
        );
        assert!(rewrite_legacy_endpoint(&proxy.state, b"http://127.0.0.1:9999/messages").is_err());
        assert!(
            rewrite_legacy_endpoint(&proxy.state, b"//169.254.169.254/latest/meta-data/").is_err()
        );
        assert!(rewrite_legacy_endpoint(&proxy.state, b"file:///etc/passwd").is_err());
        assert!(
            rewrite_legacy_endpoint(&proxy.state, b"http://127.0.0.1:9123@evil.example/x").is_err()
        );
    }

    #[test]
    fn hop_by_hop_headers_are_stripped_while_mcp_headers_preserved() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, x-custom-hop"),
        );
        headers.insert(
            HeaderName::from_static("keep-alive"),
            HeaderValue::from_static("timeout=5"),
        );
        headers.insert(
            HeaderName::from_static("x-custom-hop"),
            HeaderValue::from_static("drop-me"),
        );
        headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:8787"));
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip, br"),
        );
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        headers.insert(
            HeaderName::from_static("mcp-session-id"),
            HeaderValue::from_static("sess-1"),
        );
        headers.insert(
            HeaderName::from_static("mcp-protocol-version"),
            HeaderValue::from_static("2025-03-26"),
        );
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer tok"),
        );
        headers.insert(
            HeaderName::from_static("last-event-id"),
            HeaderValue::from_static("42"),
        );
        headers.insert(
            header::ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );

        let safe = copy_safe_request_headers(&headers, Some(false));
        assert!(!safe.contains_key(header::CONNECTION));
        assert!(!safe.contains_key("keep-alive"));
        assert!(!safe.contains_key("x-custom-hop"));
        assert!(!safe.contains_key(header::HOST));
        assert!(!safe.contains_key(header::ACCEPT_ENCODING));
        assert!(!safe.contains_key(header::CONTENT_ENCODING));

        assert_eq!(safe.get("mcp-session-id").unwrap(), "sess-1");
        assert_eq!(safe.get("mcp-protocol-version").unwrap(), "2025-03-26");
        assert_eq!(safe.get(header::AUTHORIZATION).unwrap(), "Bearer tok");
        assert_eq!(safe.get("last-event-id").unwrap(), "42");
        assert_eq!(
            safe.get(header::ACCEPT).unwrap(),
            "application/json, text/event-stream"
        );
    }
}
