//! Stdio NDJSON MCP security proxy transport (`agentwall mcp -- <server_cmd> [args...]`).
//!
//! Spawns (or attaches to) an upstream MCP server over newline-delimited UTF-8 JSON-RPC 2.0
//! streams, pumps bounded frames concurrently in both directions through the shared
//! transport-agnostic [`McpInspector`], serializes all client-bound frames through a dedicated
//! bounded writer channel so synthesized JSON-RPC errors and upstream responses never interleave
//! mid-line, preserves untouched `ALLOW` frames byte-for-byte (`INV-05`), and never writes
//! non-protocol bytes to `stdout` (`ADR-0002`, `INV-06`, `INV-10`).

use std::future::Future;
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::error::{ERR_INVALID_REQUEST, McpError};
use crate::framing::{
    LineEnding, RawFrame, read_bounded_ndjson_frame, write_ndjson_frame, write_raw_frame,
};
use crate::inspector::{InspectOutcome, McpInspector};
use crate::protocol::synthesize_error_response;

/// Bounded capacity of the dedicated `client_write` serialization channel.
///
/// Backpressures both `client -> server` synthesized error responses and `server -> client`
/// forwarded frames while preventing mid-line interleaving on `stdout`.
pub const CLIENT_WRITE_CHANNEL_CAPACITY: usize = 256;

/// Grace period to allow an upstream child process to exit cleanly after its `stdin` closes.
const CHILD_EXIT_GRACE_PERIOD: Duration = Duration::from_secs(5);

/// Upper bound when waiting to reap a child process after `start_kill()`.
const CHILD_KILL_WAIT_TIMEOUT: Duration = Duration::from_secs(2);

/// Upper bound when enqueueing a fail-closed `-32600` error frame before tearing down a
/// desynchronized oversized client stream.
const FAIL_CLOSED_ERROR_SEND_TIMEOUT: Duration = Duration::from_secs(2);

/// Counters summarizing frames processed during a [`StdioProxy`] session.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StdioProxyStats {
    /// Total non-blank NDJSON frames read from the MCP client (`agent -> server`).
    pub client_frames_in: u64,
    /// Total non-blank NDJSON frames read from the upstream MCP server (`server -> agent`).
    pub server_frames_in: u64,
    /// Frames forwarded verbatim without JSON re-serialization (`INV-05`).
    pub forwarded_raw: u64,
    /// Frames forwarded after redaction or indirect-injection sanitization.
    pub forwarded_mutated: u64,
    /// Synthesized JSON-RPC 2.0 error responses delivered back to the client.
    pub rejected_errors: u64,
    /// Frames dropped silently on the wire (already audited by [`McpInspector`]).
    pub dropped: u64,
}

/// Transparent, byte-exact bidirectional Stdio NDJSON MCP security proxy (`ADR-0002`).
///
/// Wraps an [`Arc<McpInspector>`] and bridges either arbitrary async streams
/// ([`Self::run_streams`]) or a spawned upstream MCP child process ([`Self::run_child`]).
#[derive(Debug, Clone)]
pub struct StdioProxy {
    inspector: Arc<McpInspector>,
}

impl StdioProxy {
    /// Creates a new [`StdioProxy`] backed by the shared [`McpInspector`].
    pub const fn new(inspector: Arc<McpInspector>) -> Self {
        Self { inspector }
    }

    /// Returns a reference to the underlying [`McpInspector`].
    pub const fn inspector(&self) -> &Arc<McpInspector> {
        &self.inspector
    }

    /// Runs the bidirectional NDJSON proxy loop over arbitrary client and server streams.
    ///
    /// - Spawns independent concurrent `client -> server` and `server -> client` Tokio tasks
    ///   so an interactive `ASK` approval wait never stalls responses for earlier in-flight
    ///   requests.
    /// - Serializes all writes to `client_write` through a single dedicated writer task backed
    ///   by a bounded [`mpsc::channel`] ([`CLIENT_WRITE_CHANNEL_CAPACITY`]) so synthesized
    ///   error frames and upstream responses can never interleave mid-line.
    /// - Preserves exact [`RawFrame`] payload bytes and original `\n`/`\r\n` line endings on
    ///   [`InspectOutcome::ForwardRaw`] (`INV-05`).
    /// - Enforces `inspector.config().max_frame_bytes` incrementally while reading on both
    ///   streams: an oversized client frame triggers a synthesized `-32600` JSON-RPC error
    ///   response followed by immediate fail-closed termination; an oversized server frame
    ///   aborts fail-closed without forwarding any oversized bytes.
    /// - On client EOF, flushes, shuts down, and drops `server_write` (closing child `stdin`)
    ///   while draining all remaining server responses. On server EOF, flushes `client_write`
    ///   and exits cleanly.
    pub async fn run_streams<CR, CW, SR, SW>(
        &self,
        client_read: CR,
        client_write: CW,
        server_read: SR,
        server_write: SW,
    ) -> Result<StdioProxyStats, McpError>
    where
        CR: AsyncRead + Unpin + Send + 'static,
        CW: AsyncWrite + Unpin + Send + 'static,
        SR: AsyncRead + Unpin + Send + 'static,
        SW: AsyncWrite + Unpin + Send + 'static,
    {
        self.run_streams_with_shutdown(
            client_read,
            client_write,
            server_read,
            server_write,
            std::future::pending::<()>(),
        )
        .await
    }

    /// Runs [`Self::run_streams`] with an external cooperative `shutdown` signal.
    ///
    /// When `shutdown` resolves, both reader tasks stop reading new frames, `server_write` is
    /// flushed and shut down to notify the upstream peer, and the dedicated `client_write` task
    /// flushes any already-queued frames before returning.
    pub async fn run_streams_with_shutdown<CR, CW, SR, SW, F>(
        &self,
        client_read: CR,
        client_write: CW,
        server_read: SR,
        server_write: SW,
        shutdown: F,
    ) -> Result<StdioProxyStats, McpError>
    where
        CR: AsyncRead + Unpin + Send + 'static,
        CW: AsyncWrite + Unpin + Send + 'static,
        SR: AsyncRead + Unpin + Send + 'static,
        SW: AsyncWrite + Unpin + Send + 'static,
        F: Future<Output = ()> + Send,
    {
        let (client_write_tx, client_write_rx) =
            mpsc::channel::<ClientOutboundFrame>(CLIENT_WRITE_CHANNEL_CAPACITY);
        let (cancel_tx, cancel_rx) = watch::channel(CancelSignal::None);

        let mut cw_task = AbortOnDrop::new(tokio::spawn(run_client_writer(
            client_write,
            client_write_rx,
            cancel_tx.clone(),
        )));

        let mut c2s_task = AbortOnDrop::new(tokio::spawn(run_client_to_server(
            Arc::clone(&self.inspector),
            client_read,
            server_write,
            client_write_tx.clone(),
            cancel_tx.clone(),
            cancel_rx.clone(),
        )));

        let mut s2c_task = AbortOnDrop::new(tokio::spawn(run_server_to_client(
            Arc::clone(&self.inspector),
            server_read,
            client_write_tx,
            cancel_tx.clone(),
            cancel_rx,
        )));

        let (c2s_join, s2c_join) = {
            let mut both = std::pin::pin!(async { tokio::join!(c2s_task.join(), s2c_task.join()) });
            let mut shutdown = std::pin::pin!(shutdown);
            tokio::select! {
                res = &mut both => res,
                () = &mut shutdown => {
                    let _ = cancel_tx.send(CancelSignal::GracefulStop);
                    both.await
                }
            }
        };

        // Both producer tasks have now exited and dropped their `client_write_tx` clones, so
        // `cw_task` drains every buffered frame (including synthesized `-32600` errors), flushes
        // `client_write`, and exits cleanly.
        let cw_join = cw_task.join().await;

        let client_stats = c2s_join??;
        let server_stats = s2c_join??;
        cw_join??;

        Ok(StdioProxyStats {
            client_frames_in: client_stats.frames_in,
            server_frames_in: server_stats.frames_in,
            forwarded_raw: client_stats
                .forwarded_raw
                .saturating_add(server_stats.forwarded_raw),
            forwarded_mutated: client_stats
                .forwarded_mutated
                .saturating_add(server_stats.forwarded_mutated),
            rejected_errors: client_stats
                .rejected_errors
                .saturating_add(server_stats.rejected_errors),
            dropped: client_stats.dropped.saturating_add(server_stats.dropped),
        })
    }

    /// Spawns the upstream MCP server child process (`program` with `args`) and proxies
    /// `tokio::io::stdin()` / `tokio::io::stdout()` through [`Self::run_streams`].
    ///
    /// Child `stderr` is inherited directly so diagnostic logs stay isolated on `stderr` and
    /// never corrupt `stdout` (`INV-10`). The child is configured with `.kill_on_drop(true)`.
    pub async fn run_child(&self, program: &str, args: &[String]) -> Result<ExitStatus, McpError> {
        self.run_child_with_shutdown(program, args, std::future::pending::<()>())
            .await
    }

    /// Spawns the upstream MCP server child process with an external cooperative `shutdown`
    /// signal, bridging `tokio::io::stdin()` and `tokio::io::stdout()`.
    pub async fn run_child_with_shutdown<F>(
        &self,
        program: &str,
        args: &[String],
        shutdown: F,
    ) -> Result<ExitStatus, McpError>
    where
        F: Future<Output = ()> + Send,
    {
        let (status, _stats) = self
            .run_child_on_streams_with_shutdown(
                program,
                args,
                tokio::io::stdin(),
                tokio::io::stdout(),
                shutdown,
            )
            .await?;
        Ok(status)
    }

    /// Spawns the upstream MCP server child process (`program` with `args`) and bridges it to
    /// explicit client streams (`client_read`, `client_write`), returning both the child's
    /// [`ExitStatus`] and session [`StdioProxyStats`].
    pub async fn run_child_on_streams<CR, CW>(
        &self,
        program: &str,
        args: &[String],
        client_read: CR,
        client_write: CW,
    ) -> Result<(ExitStatus, StdioProxyStats), McpError>
    where
        CR: AsyncRead + Unpin + Send + 'static,
        CW: AsyncWrite + Unpin + Send + 'static,
    {
        self.run_child_on_streams_with_shutdown(
            program,
            args,
            client_read,
            client_write,
            std::future::pending::<()>(),
        )
        .await
    }

    /// Spawns the upstream MCP server child process with explicit client streams and a
    /// cooperative `shutdown` future.
    pub async fn run_child_on_streams_with_shutdown<CR, CW, F>(
        &self,
        program: &str,
        args: &[String],
        client_read: CR,
        client_write: CW,
        shutdown: F,
    ) -> Result<(ExitStatus, StdioProxyStats), McpError>
    where
        CR: AsyncRead + Unpin + Send + 'static,
        CW: AsyncWrite + Unpin + Send + 'static,
        F: Future<Output = ()> + Send,
    {
        if program.trim().is_empty() {
            return Err(McpError::Config(
                "upstream MCP server command must not be empty".to_owned(),
            ));
        }

        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .map_err(|err| {
                McpError::Transport(format!(
                    "failed to spawn upstream MCP server '{program}': {err}"
                ))
            })?;

        let child_stdin = child.stdin.take().ok_or_else(|| {
            McpError::Transport("failed to capture piped stdin of upstream MCP server".to_owned())
        })?;
        let child_stdout = child.stdout.take().ok_or_else(|| {
            McpError::Transport("failed to capture piped stdout of upstream MCP server".to_owned())
        })?;

        let stream_result = self
            .run_streams_with_shutdown(
                client_read,
                client_write,
                child_stdout,
                child_stdin,
                shutdown,
            )
            .await;

        match stream_result {
            Ok(stats) => {
                let status = wait_or_kill_child(&mut child, CHILD_EXIT_GRACE_PERIOD).await?;
                Ok((status, stats))
            }
            Err(err) => {
                let _ = child.start_kill();
                let _ = tokio::time::timeout(CHILD_KILL_WAIT_TIMEOUT, child.wait()).await;
                Err(err)
            }
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct DirectionStats {
    frames_in: u64,
    forwarded_raw: u64,
    forwarded_mutated: u64,
    rejected_errors: u64,
    dropped: u64,
}

#[derive(Debug)]
enum ClientOutboundFrame {
    Raw(RawFrame),
    JsonLine(Vec<u8>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CancelSignal {
    None,
    GracefulStop,
    FatalAbort,
}

struct AbortOnDrop<T> {
    handle: Option<JoinHandle<T>>,
}

impl<T> AbortOnDrop<T> {
    const fn new(handle: JoinHandle<T>) -> Self {
        Self {
            handle: Some(handle),
        }
    }

    async fn join(&mut self) -> Result<T, McpError> {
        let Some(handle) = self.handle.as_mut() else {
            return Err(McpError::Transport(
                "stdio proxy task handle was already consumed".to_owned(),
            ));
        };
        let result = handle
            .await
            .map_err(|err| McpError::Transport(format!("stdio proxy task failed: {err}")));
        self.handle = None;
        result
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

async fn wait_cancelled(rx: &mut watch::Receiver<CancelSignal>) -> CancelSignal {
    let current = *rx.borrow_and_update();
    if current != CancelSignal::None {
        return current;
    }
    while rx.changed().await.is_ok() {
        let next = *rx.borrow_and_update();
        if next != CancelSignal::None {
            return next;
        }
    }
    std::future::pending::<CancelSignal>().await
}

async fn run_client_to_server<CR, SW>(
    inspector: Arc<McpInspector>,
    client_read: CR,
    mut server_write: SW,
    client_write_tx: mpsc::Sender<ClientOutboundFrame>,
    cancel_tx: watch::Sender<CancelSignal>,
    mut cancel_rx: watch::Receiver<CancelSignal>,
) -> Result<DirectionStats, McpError>
where
    CR: AsyncRead + Unpin,
    SW: AsyncWrite + Unpin,
{
    let max_frame_bytes = inspector.config().max_frame_bytes;
    let mut reader = BufReader::new(client_read);
    let mut stats = DirectionStats::default();
    let mut result: Result<(), McpError> = Ok(());

    loop {
        let read_outcome = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => break,
            res = read_bounded_ndjson_frame(&mut reader, max_frame_bytes) => res,
        };

        let frame = match read_outcome {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(McpError::Io(ref io_err)) if is_peer_closed_io_error(io_err) => break,
            Err(McpError::FrameTooLarge { max_bytes }) => {
                let err_payload = synthesize_error_response(
                    None,
                    ERR_INVALID_REQUEST,
                    "Blocked by agentwall: JSON-RPC frame exceeds max_frame_bytes",
                    Some(serde_json::json!({ "max_frame_bytes": max_bytes })),
                );
                let _ = tokio::time::timeout(
                    FAIL_CLOSED_ERROR_SEND_TIMEOUT,
                    client_write_tx.send(ClientOutboundFrame::JsonLine(err_payload)),
                )
                .await;
                stats.rejected_errors = stats.rejected_errors.saturating_add(1);
                let _ = cancel_tx.send(CancelSignal::FatalAbort);
                result = Err(McpError::FrameTooLarge { max_bytes });
                break;
            }
            Err(err) => {
                let _ = cancel_tx.send(CancelSignal::FatalAbort);
                result = Err(err);
                break;
            }
        };

        stats.frames_in = stats.frames_in.saturating_add(1);
        let original_line_ending = frame.line_ending;

        let inspect_outcome = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => break,
            outcome = inspector.inspect_client_message(&frame.payload) => outcome,
        };

        match inspect_outcome {
            InspectOutcome::ForwardRaw(payload) => {
                let raw_frame = RawFrame {
                    payload,
                    line_ending: original_line_ending,
                };
                let write_outcome = tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel_rx) => break,
                    res = write_raw_frame(&mut server_write, &raw_frame) => res,
                };
                match write_outcome {
                    Ok(()) => {
                        stats.forwarded_raw = stats.forwarded_raw.saturating_add(1);
                    }
                    Err(McpError::Io(ref io_err)) if is_peer_closed_io_error(io_err) => break,
                    Err(err) => {
                        let _ = cancel_tx.send(CancelSignal::FatalAbort);
                        result = Err(err);
                        break;
                    }
                }
            }
            InspectOutcome::ForwardMutated(payload) => {
                let write_outcome = tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel_rx) => break,
                    res = write_ndjson_frame(&mut server_write, &payload, LineEnding::Lf) => res,
                };
                match write_outcome {
                    Ok(()) => {
                        stats.forwarded_mutated = stats.forwarded_mutated.saturating_add(1);
                    }
                    Err(McpError::Io(ref io_err)) if is_peer_closed_io_error(io_err) => break,
                    Err(err) => {
                        let _ = cancel_tx.send(CancelSignal::FatalAbort);
                        result = Err(err);
                        break;
                    }
                }
            }
            InspectOutcome::RejectWithError(payload) => {
                let send_outcome = tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel_rx) => break,
                    res = client_write_tx.send(ClientOutboundFrame::JsonLine(payload)) => res,
                };
                if send_outcome.is_err() {
                    break;
                }
                stats.rejected_errors = stats.rejected_errors.saturating_add(1);
            }
            InspectOutcome::Drop { .. } => {
                stats.dropped = stats.dropped.saturating_add(1);
            }
        }
    }

    // Flush, shut down, and drop `server_write` so the upstream server observes clean stdin EOF.
    let _ = server_write.flush().await;
    let _ = server_write.shutdown().await;
    drop(server_write);

    result.map(|()| stats)
}

async fn run_server_to_client<SR>(
    inspector: Arc<McpInspector>,
    server_read: SR,
    client_write_tx: mpsc::Sender<ClientOutboundFrame>,
    cancel_tx: watch::Sender<CancelSignal>,
    mut cancel_rx: watch::Receiver<CancelSignal>,
) -> Result<DirectionStats, McpError>
where
    SR: AsyncRead + Unpin,
{
    let max_frame_bytes = inspector.config().max_frame_bytes;
    let mut reader = BufReader::new(server_read);
    let mut stats = DirectionStats::default();

    loop {
        let read_outcome = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => return Ok(stats),
            res = read_bounded_ndjson_frame(&mut reader, max_frame_bytes) => res,
        };

        let frame = match read_outcome {
            Ok(Some(f)) => f,
            Ok(None) => {
                let _ = cancel_tx.send(CancelSignal::GracefulStop);
                return Ok(stats);
            }
            Err(McpError::Io(ref io_err)) if is_peer_closed_io_error(io_err) => {
                let _ = cancel_tx.send(CancelSignal::GracefulStop);
                return Ok(stats);
            }
            Err(McpError::FrameTooLarge { max_bytes }) => {
                let _ = cancel_tx.send(CancelSignal::FatalAbort);
                return Err(McpError::FrameTooLarge { max_bytes });
            }
            Err(err) => {
                let _ = cancel_tx.send(CancelSignal::FatalAbort);
                return Err(err);
            }
        };

        stats.frames_in = stats.frames_in.saturating_add(1);
        let original_line_ending = frame.line_ending;

        let inspect_outcome = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => return Ok(stats),
            outcome = inspector.inspect_server_message(&frame.payload) => outcome,
        };

        match inspect_outcome {
            InspectOutcome::ForwardRaw(payload) => {
                let raw_frame = RawFrame {
                    payload,
                    line_ending: original_line_ending,
                };
                let send_outcome = tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel_rx) => return Ok(stats),
                    res = client_write_tx.send(ClientOutboundFrame::Raw(raw_frame)) => res,
                };
                if send_outcome.is_err() {
                    return Ok(stats);
                }
                stats.forwarded_raw = stats.forwarded_raw.saturating_add(1);
            }
            InspectOutcome::ForwardMutated(payload) => {
                let send_outcome = tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel_rx) => return Ok(stats),
                    res = client_write_tx.send(ClientOutboundFrame::JsonLine(payload)) => res,
                };
                if send_outcome.is_err() {
                    return Ok(stats);
                }
                stats.forwarded_mutated = stats.forwarded_mutated.saturating_add(1);
            }
            InspectOutcome::RejectWithError(payload) => {
                let send_outcome = tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel_rx) => return Ok(stats),
                    res = client_write_tx.send(ClientOutboundFrame::JsonLine(payload)) => res,
                };
                if send_outcome.is_err() {
                    return Ok(stats);
                }
                stats.rejected_errors = stats.rejected_errors.saturating_add(1);
            }
            InspectOutcome::Drop { .. } => {
                stats.dropped = stats.dropped.saturating_add(1);
            }
        }
    }
}

async fn run_client_writer<CW>(
    mut client_write: CW,
    mut rx: mpsc::Receiver<ClientOutboundFrame>,
    cancel_tx: watch::Sender<CancelSignal>,
) -> Result<(), McpError>
where
    CW: AsyncWrite + Unpin,
{
    let mut needs_newline_separator = false;

    while let Some(frame) = rx.recv().await {
        if needs_newline_separator {
            if let Err(err) = client_write.write_all(b"\n").await {
                return handle_client_write_io_error(err, &cancel_tx);
            }
            needs_newline_separator = false;
        }

        let write_result = match frame {
            ClientOutboundFrame::Raw(raw) => {
                if raw.line_ending == LineEnding::None {
                    needs_newline_separator = true;
                }
                write_raw_frame(&mut client_write, &raw).await
            }
            ClientOutboundFrame::JsonLine(payload) => {
                write_ndjson_frame(&mut client_write, &payload, LineEnding::Lf).await
            }
        };

        if let Err(err) = write_result {
            return match err {
                McpError::Io(io_err) => handle_client_write_io_error(io_err, &cancel_tx),
                other => {
                    let _ = cancel_tx.send(CancelSignal::FatalAbort);
                    Err(other)
                }
            };
        }
    }

    if let Err(err) = client_write.flush().await {
        return handle_client_write_io_error(err, &cancel_tx);
    }
    let _ = client_write.shutdown().await;
    Ok(())
}

fn handle_client_write_io_error(
    err: std::io::Error,
    cancel_tx: &watch::Sender<CancelSignal>,
) -> Result<(), McpError> {
    if is_peer_closed_io_error(&err) {
        let _ = cancel_tx.send(CancelSignal::GracefulStop);
        Ok(())
    } else {
        let _ = cancel_tx.send(CancelSignal::FatalAbort);
        Err(McpError::Io(err))
    }
}

fn is_peer_closed_io_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
    )
}

async fn wait_or_kill_child(
    child: &mut tokio::process::Child,
    grace: Duration,
) -> Result<ExitStatus, McpError> {
    if let Ok(wait_res) = tokio::time::timeout(grace, child.wait()).await {
        return wait_res.map_err(McpError::Io);
    }
    let _ = child.start_kill();
    tokio::time::timeout(CHILD_KILL_WAIT_TIMEOUT, child.wait())
        .await
        .map_err(|_| {
            McpError::Transport("timed out waiting for killed upstream MCP server".to_owned())
        })?
        .map_err(McpError::Io)
}

#[cfg(test)]
mod tests {
    use agentwall_core::HeadlessDenyApprovalHandler;
    use agentwall_policy::{CompiledPolicy, PolicyLoader, ToolPinningMode};
    use tokio::io::{AsyncBufReadExt as _, duplex, split};
    use tokio::sync::oneshot;

    use super::*;

    const EXAMPLE_POLICY: &str = include_str!("../../../examples/agentwall.toml");

    fn build_proxy() -> StdioProxy {
        let mut cfg = PolicyLoader::from_str(EXAMPLE_POLICY).expect("load example policy");
        cfg.mcp.tool_pin_store_path = String::new();
        cfg.mcp.tool_pinning = ToolPinningMode::PinOnFirstUse;
        let compiled = Arc::new(CompiledPolicy::compile(cfg).expect("compile policy"));
        let inspector = Arc::new(
            McpInspector::from_compiled_policy(
                compiled,
                "unit-stdio-srv",
                Arc::new(HeadlessDenyApprovalHandler),
                None,
            )
            .expect("build inspector"),
        );
        StdioProxy::new(inspector)
    }

    #[tokio::test]
    async fn client_eof_closes_server_stdin_and_drains_server_responses() {
        let proxy = build_proxy();
        assert_eq!(proxy.inspector().config().server_name, "unit-stdio-srv");

        let (client_end, proxy_client_end) = duplex(8192);
        let (server_end, proxy_server_end) = duplex(8192);
        let (proxy_cr, proxy_cw) = split(proxy_client_end);
        let (proxy_sr, proxy_sw) = split(proxy_server_end);

        let proxy_task = tokio::spawn(async move {
            proxy
                .run_streams(proxy_cr, proxy_cw, proxy_sr, proxy_sw)
                .await
        });

        let server_task = tokio::spawn(async move {
            let (sr, mut sw) = split(server_end);
            let mut lines = BufReader::new(sr).lines();
            let first = lines.next_line().await.expect("read line").expect("req 1");
            assert!(first.contains("\"git_status\""));
            // Wait for EOF on server stdin before emitting response to prove draining works.
            assert!(lines.next_line().await.expect("read eof").is_none());
            sw.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\n")
                .await
                .expect("write resp");
            sw.flush().await.expect("flush resp");
            sw.shutdown().await.expect("shutdown server write");
        });

        let (client_r, mut client_w) = split(client_end);
        client_w
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"git_status\"}}\n",
            )
            .await
            .expect("write req");
        client_w.flush().await.expect("flush req");
        client_w.shutdown().await.expect("close client write");

        let mut resp_lines = BufReader::new(client_r).lines();
        let resp = resp_lines
            .next_line()
            .await
            .expect("read resp")
            .expect("resp present");
        assert_eq!(
            resp,
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}"
        );
        assert!(resp_lines.next_line().await.expect("eof").is_none());

        server_task.await.expect("server join");
        let stats = proxy_task.await.expect("proxy join").expect("proxy ok");
        assert_eq!(stats.client_frames_in, 1);
        assert_eq!(stats.server_frames_in, 1);
        assert_eq!(stats.forwarded_raw, 2);
        assert_eq!(stats.forwarded_mutated, 0);
        assert_eq!(stats.rejected_errors, 0);
        assert_eq!(stats.dropped, 0);
    }

    #[tokio::test]
    async fn server_eof_exits_cleanly_while_client_pipe_remains_open() {
        let proxy = build_proxy();
        let (client_end, proxy_client_end) = duplex(8192);
        let (server_end, proxy_server_end) = duplex(8192);
        let (proxy_cr, proxy_cw) = split(proxy_client_end);
        let (proxy_sr, proxy_sw) = split(proxy_server_end);

        let proxy_task = tokio::spawn(async move {
            proxy
                .run_streams(proxy_cr, proxy_cw, proxy_sr, proxy_sw)
                .await
        });

        let server_task = tokio::spawn(async move {
            let (sr, mut sw) = split(server_end);
            let mut lines = BufReader::new(sr).lines();
            let _ = lines.next_line().await.expect("read req");
            sw.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\n")
                .await
                .expect("write resp");
            sw.flush().await.expect("flush");
            // Server exits immediately without waiting for client EOF.
            sw.shutdown().await.expect("shutdown");
        });

        let (client_r, mut client_w) = split(client_end);
        client_w
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"git_status\"}}\n",
            )
            .await
            .expect("write req");
        client_w.flush().await.expect("flush req");
        // Intentionally keep `client_w` open!

        let mut resp_lines = BufReader::new(client_r).lines();
        let resp = resp_lines
            .next_line()
            .await
            .expect("read resp")
            .expect("resp line");
        assert!(resp.contains("\"ok\":true"));

        let stats = tokio::time::timeout(Duration::from_secs(3), proxy_task)
            .await
            .expect("proxy must exit cleanly on server EOF without hanging")
            .expect("join")
            .expect("proxy ok");
        server_task.await.expect("server join");
        drop(client_w);

        assert_eq!(stats.client_frames_in, 1);
        assert_eq!(stats.server_frames_in, 1);
        assert_eq!(stats.forwarded_raw, 2);
    }

    #[tokio::test]
    async fn external_shutdown_stops_proxy_cleanly_and_rejects_empty_program() {
        let proxy = build_proxy();

        let err = proxy
            .run_child("   ", &[])
            .await
            .expect_err("empty program must fail closed");
        assert!(matches!(err, McpError::Config(_)));

        let (_client_end, proxy_client_end) = duplex(4096);
        let (_server_end, proxy_server_end) = duplex(4096);
        let (proxy_cr, proxy_cw) = split(proxy_client_end);
        let (proxy_sr, proxy_sw) = split(proxy_server_end);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let proxy_task = tokio::spawn(async move {
            proxy
                .run_streams_with_shutdown(proxy_cr, proxy_cw, proxy_sr, proxy_sw, async move {
                    let _ = shutdown_rx.await;
                })
                .await
        });

        shutdown_tx.send(()).expect("trigger shutdown");
        let stats = tokio::time::timeout(Duration::from_secs(3), proxy_task)
            .await
            .expect("proxy must exit on shutdown")
            .expect("join")
            .expect("proxy ok");
        assert_eq!(stats, StdioProxyStats::default());
    }
}
