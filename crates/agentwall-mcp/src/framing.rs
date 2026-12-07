//! Incremental bounded NDJSON frame reader and byte-exact writer (`ADR-0002`, `INV-05`).
//!
//! Enforces `max_frame_bytes` while streaming from [`AsyncBufRead`] *before* buffering an
//! entire line so malicious peers sending unbounded data without `\n` cannot OOM the proxy.

use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::error::McpError;

/// Line delimiter observed on an NDJSON wire frame (`INV-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LineEnding {
    /// Unix line feed (`\n`).
    Lf,
    /// Windows carriage return + line feed (`\r\n`).
    CrLf,
    /// Stream reached EOF without a trailing newline.
    None,
}

impl LineEnding {
    /// Returns the exact wire delimiter bytes for this line ending.
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Lf => b"\n",
            Self::CrLf => b"\r\n",
            Self::None => b"",
        }
    }
}

/// Raw NDJSON frame captured directly from a stream without JSON re-serialization (`INV-05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFrame {
    /// Exact original wire payload bytes (excluding the trailing line delimiter).
    pub payload: Vec<u8>,
    /// Original line ending (`\n`, `\r\n`, or `None` at EOF).
    pub line_ending: LineEnding,
}

/// Reads the next non-blank NDJSON frame incrementally while enforcing `max_frame_bytes`.
///
/// - Preserves exact original payload bytes and `\n` vs. `\r\n` delimiter for byte-exact
///   forwarding of unmodified `ALLOW` frames (`INV-05`).
/// - Skips empty or ASCII whitespace-only lines cleanly per `ADR-0002`.
/// - Returns `Ok(None)` on clean EOF.
/// - Immediately returns `Err(McpError::FrameTooLarge)` without unbounded allocation if a
///   frame exceeds `max_frame_bytes` bytes (excluding its trailing `\n` or `\r\n`).
pub async fn read_bounded_ndjson_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_frame_bytes: usize,
) -> Result<Option<RawFrame>, McpError> {
    let mut buf: Vec<u8> = Vec::new();

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            if buf.len() > max_frame_bytes {
                return Err(McpError::FrameTooLarge {
                    max_bytes: max_frame_bytes,
                });
            }
            if is_blank_ascii(&buf) {
                return Ok(None);
            }
            return Ok(Some(RawFrame {
                payload: buf,
                line_ending: LineEnding::None,
            }));
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let segment = &available[..nl_pos];
            let has_cr = if let Some(&last) = segment.last() {
                last == b'\r'
            } else {
                buf.last() == Some(&b'\r')
            };

            let total_before_nl = buf.len().saturating_add(nl_pos);
            let payload_len = if has_cr {
                total_before_nl.saturating_sub(1)
            } else {
                total_before_nl
            };

            if payload_len > max_frame_bytes {
                reader.consume(nl_pos + 1);
                return Err(McpError::FrameTooLarge {
                    max_bytes: max_frame_bytes,
                });
            }

            buf.extend_from_slice(segment);
            reader.consume(nl_pos + 1);

            let line_ending = if has_cr {
                let _ = buf.pop();
                LineEnding::CrLf
            } else {
                LineEnding::Lf
            };

            if buf.is_empty() || is_blank_ascii(&buf) {
                buf.clear();
                continue;
            }

            return Ok(Some(RawFrame {
                payload: buf,
                line_ending,
            }));
        }

        // No newline in the current chunk: enforce hard cap before copying bytes.
        // Allow a single extra byte ONLY when it is a trailing `\r` that might pair with `\n`
        // at the start of the very next chunk.
        let chunk_len = available.len();
        let combined = buf.len().saturating_add(chunk_len);
        let allowed_with_pending_cr = max_frame_bytes.saturating_add(1);

        if combined > allowed_with_pending_cr
            || (combined == allowed_with_pending_cr && available.last() != Some(&b'\r'))
        {
            reader.consume(chunk_len);
            return Err(McpError::FrameTooLarge {
                max_bytes: max_frame_bytes,
            });
        }

        buf.extend_from_slice(available);
        reader.consume(chunk_len);
    }
}

/// Writes a single NDJSON payload followed by `line_ending` and flushes the destination writer.
///
/// When `line_ending` is [`LineEnding::None`], writes `\n` so mutated or synthesized frames
/// always stay properly newline-delimited on streaming transports.
pub async fn write_ndjson_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
    line_ending: LineEnding,
) -> Result<(), McpError> {
    writer.write_all(payload).await?;
    let delim = match line_ending {
        LineEnding::CrLf => b"\r\n".as_slice(),
        LineEnding::Lf | LineEnding::None => b"\n".as_slice(),
    };
    writer.write_all(delim).await?;
    writer.flush().await?;
    Ok(())
}

/// Writes a [`RawFrame`] verbatim (including exact original line ending) and flushes (`INV-05`).
pub async fn write_raw_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &RawFrame,
) -> Result<(), McpError> {
    writer.write_all(&frame.payload).await?;
    writer.write_all(frame.line_ending.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

fn is_blank_ascii(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

#[cfg(test)]
mod tests {
    use tokio::io::BufReader;

    use super::*;

    #[tokio::test]
    async fn preserves_exact_payload_bytes_and_line_endings() {
        let input = b"\n   \t\r\n{ \"b\" : 1e2 , \"a\" : \"hi\" }\n{\"x\":2}\r\n{\"eof\":true}";
        let mut reader = BufReader::with_capacity(7, &input[..]);

        let f1 = read_bounded_ndjson_frame(&mut reader, 1024)
            .await
            .expect("frame 1")
            .expect("some");
        assert_eq!(f1.payload, br#"{ "b" : 1e2 , "a" : "hi" }"#);
        assert_eq!(f1.line_ending, LineEnding::Lf);

        let f2 = read_bounded_ndjson_frame(&mut reader, 1024)
            .await
            .expect("frame 2")
            .expect("some");
        assert_eq!(f2.payload, br#"{"x":2}"#);
        assert_eq!(f2.line_ending, LineEnding::CrLf);

        let f3 = read_bounded_ndjson_frame(&mut reader, 1024)
            .await
            .expect("frame 3")
            .expect("some");
        assert_eq!(f3.payload, br#"{"eof":true}"#);
        assert_eq!(f3.line_ending, LineEnding::None);

        assert!(
            read_bounded_ndjson_frame(&mut reader, 1024)
                .await
                .expect("eof")
                .is_none()
        );

        let mut out = Vec::new();
        write_raw_frame(&mut out, &f1).await.expect("write f1");
        write_raw_frame(&mut out, &f2).await.expect("write f2");
        assert_eq!(out, b"{ \"b\" : 1e2 , \"a\" : \"hi\" }\n{\"x\":2}\r\n");
    }

    #[tokio::test]
    async fn enforces_exact_max_frame_bytes_boundary_for_lf_and_crlf() {
        // Exact limit with LF passes
        let exact_lf = format!("{}\n", "a".repeat(16));
        let mut r1 = BufReader::with_capacity(5, exact_lf.as_bytes());
        let f1 = read_bounded_ndjson_frame(&mut r1, 16)
            .await
            .expect("exact lf")
            .expect("some");
        assert_eq!(f1.payload.len(), 16);
        assert_eq!(f1.line_ending, LineEnding::Lf);

        // Exact limit with CRLF split across buffer boundary (`\r` at end of chunk, `\n` next)
        let exact_crlf = format!("{}\r\n", "b".repeat(16));
        let mut r2 = BufReader::with_capacity(17, exact_crlf.as_bytes());
        let f2 = read_bounded_ndjson_frame(&mut r2, 16)
            .await
            .expect("exact crlf across boundary")
            .expect("some");
        assert_eq!(f2.payload.len(), 16);
        assert_eq!(f2.line_ending, LineEnding::CrLf);

        // Over limit by 1 byte fails closed immediately
        let over = format!("{}\n", "c".repeat(17));
        let mut r3 = BufReader::with_capacity(5, over.as_bytes());
        let err = read_bounded_ndjson_frame(&mut r3, 16)
            .await
            .expect_err("17 > 16 must fail");
        assert!(matches!(err, McpError::FrameTooLarge { max_bytes: 16 }));

        // Unbounded stream without newline fails closed without reading whole stream
        let huge = vec![b'z'; 1024 * 1024];
        let mut r4 = BufReader::with_capacity(64, &huge[..]);
        let err = read_bounded_ndjson_frame(&mut r4, 128)
            .await
            .expect_err("unbounded line must fail");
        assert!(matches!(err, McpError::FrameTooLarge { max_bytes: 128 }));
    }
}
