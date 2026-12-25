// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` incremental Server-Sent Events (`text/event-stream`),
//! NDJSON line streaming, and HTTP/1.1 `Transfer-Encoding: chunked` decoders (M62).

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::NetError;

/// Maximum buffered line/event size accepted by [`SseDecoder`] (64 KiB).
pub const MAX_SSE_BUFFER_BYTES: usize = 65_536;
/// Maximum single HTTP/1.1 chunk payload size accepted by [`ChunkedBodyDecoder`] (256 KiB).
pub const MAX_CHUNK_BYTES: usize = 262_144;

/// One decoded streaming event yielded by [`SseDecoder`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SseEvent {
    /// Event type from `event:` line (`"message"` by default, or `"ndjson"` for raw JSON lines).
    pub event: String,
    /// Concatenated `data:` payload (lines joined with `\n`) or raw NDJSON object line.
    pub data: String,
    /// `true` when the stream signaled terminal `[DONE]`.
    pub is_done: bool,
}

/// Incremental sans-I/O parser for both WHATWG Server-Sent Events (`text/event-stream`)
/// and Ollama-style newline-delimited JSON (`application/x-ndjson`).
#[derive(Clone, Debug, Default)]
pub struct SseDecoder {
    line_buf: Vec<u8>,
    cur_event: String,
    cur_data: Vec<String>,
    done: bool,
}

impl SseDecoder {
    pub const fn new() -> Self {
        Self {
            line_buf: Vec::new(),
            cur_event: String::new(),
            cur_data: Vec::new(),
            done: false,
        }
    }

    pub const fn is_done(&self) -> bool {
        self.done
    }

    /// Feeds raw decoded HTTP body bytes (from HTTP/2 `DATA` frames or HTTP/1.1 chunks)
    /// and returns every complete [`SseEvent`] parsed so far.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<SseEvent>, NetError> {
        if self.line_buf.len().saturating_add(bytes.len()) > MAX_SSE_BUFFER_BYTES {
            return Err(NetError::BufferTooSmall);
        }
        self.line_buf.extend_from_slice(bytes);
        let mut events = Vec::new();

        while let Some(pos) = self.line_buf.iter().position(|&b| b == b'\n') {
            let mut raw_line: Vec<u8> = self.line_buf.drain(..=pos).collect();
            if raw_line.last() == Some(&b'\n') {
                raw_line.pop();
            }
            if raw_line.last() == Some(&b'\r') {
                raw_line.pop();
            }
            let line = String::from_utf8_lossy(&raw_line);
            self.process_line(&line, &mut events);
        }
        Ok(events)
    }

    /// Flushes any trailing buffered line or pending SSE block when the stream reaches EOF.
    pub fn finish(&mut self) -> Vec<SseEvent> {
        let mut events = Vec::new();
        if !self.line_buf.is_empty() {
            let mut tail = core::mem::take(&mut self.line_buf);
            if tail.last() == Some(&b'\r') {
                tail.pop();
            }
            let line = String::from_utf8_lossy(&tail);
            self.process_line(&line, &mut events);
        }
        self.flush_event(&mut events);
        events
    }

    fn process_line(&mut self, line: &str, out: &mut Vec<SseEvent>) {
        if line.is_empty() {
            self.flush_event(out);
            return;
        }
        // SSE comment line (`: keepalive`).
        if line.starts_with(':') {
            return;
        }
        // Raw NDJSON line (Ollama `/api/chat` streaming) when no SSE fields are open.
        if self.cur_data.is_empty()
            && self.cur_event.is_empty()
            && line.trim_start().starts_with('{')
        {
            out.push(SseEvent {
                event: String::from("ndjson"),
                data: String::from(line.trim()),
                is_done: false,
            });
            return;
        }

        let (field, val_raw) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => {
                self.cur_event.clear();
                self.cur_event.push_str(val_raw);
            }
            "data" => {
                self.cur_data.push(String::from(val_raw));
            }
            _ => {}
        }
    }

    fn flush_event(&mut self, out: &mut Vec<SseEvent>) {
        if self.cur_data.is_empty() {
            self.cur_event.clear();
            return;
        }
        let data = self.cur_data.join("\n");
        self.cur_data.clear();
        let event = if self.cur_event.is_empty() {
            String::from("message")
        } else {
            core::mem::take(&mut self.cur_event)
        };
        let is_done = data.trim() == "[DONE]";
        if is_done {
            self.done = true;
        }
        out.push(SseEvent {
            event,
            data,
            is_done,
        });
    }
}

/// Incremental HTTP/1.1 `Transfer-Encoding: chunked` body decoder (RFC 9112 §7.1).
#[derive(Clone, Debug, Default)]
pub struct ChunkedBodyDecoder {
    buf: Vec<u8>,
    remaining_in_chunk: usize,
    expect_chunk_crlf: bool,
    done: bool,
}

impl ChunkedBodyDecoder {
    pub const fn new() -> Self {
        Self {
            buf: Vec::new(),
            remaining_in_chunk: 0,
            expect_chunk_crlf: false,
            done: false,
        }
    }

    pub const fn is_done(&self) -> bool {
        self.done
    }

    /// Feeds raw wire bytes after HTTP/1.1 response headers and returns all newly
    /// decoded payload bytes ready to pass into [`SseDecoder`].
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<u8>, NetError> {
        if self.done {
            return Ok(Vec::new());
        }
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();

        loop {
            if self.expect_chunk_crlf {
                if self.buf.len() < 2 {
                    break;
                }
                if &self.buf[..2] != b"\r\n" {
                    return Err(NetError::HttpFormat);
                }
                self.buf.drain(..2);
                self.expect_chunk_crlf = false;
            }

            if self.remaining_in_chunk > 0 {
                let take = self.remaining_in_chunk.min(self.buf.len());
                if take == 0 {
                    break;
                }
                out.extend_from_slice(&self.buf[..take]);
                self.buf.drain(..take);
                self.remaining_in_chunk -= take;
                if self.remaining_in_chunk == 0 {
                    self.expect_chunk_crlf = true;
                }
                continue;
            }

            // Parse next `<hex-size>[;ext]\r\n` header line.
            let Some(crlf_pos) = self.buf.windows(2).position(|w| w == b"\r\n") else {
                if self.buf.len() > 256 {
                    return Err(NetError::HttpFormat);
                }
                break;
            };
            let size_raw =
                core::str::from_utf8(&self.buf[..crlf_pos]).map_err(|_| NetError::HttpFormat)?;
            let hex_part = size_raw.split(';').next().unwrap_or("").trim();
            if hex_part.is_empty() {
                return Err(NetError::HttpFormat);
            }
            let chunk_len =
                usize::from_str_radix(hex_part, 16).map_err(|_| NetError::HttpFormat)?;
            if chunk_len > MAX_CHUNK_BYTES {
                return Err(NetError::BufferTooSmall);
            }
            self.buf.drain(..crlf_pos + 2);
            if chunk_len == 0 {
                // Terminal chunk reached; mark done (optional trailers ignored cleanly).
                self.done = true;
                break;
            }
            self.remaining_in_chunk = chunk_len;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_split_sse_events_and_done_sentinel() {
        let mut dec = SseDecoder::new();
        let part1 = b": ping\nevent: content_block_delta\ndata: {\"delta\":";
        let part2 =
            b"{\"text\":\"Hel\"}}\n\ndata: {\"delta\":{\"text\":\"lo\"}}\n\ndata: [DONE]\n\n";

        let ev1 = dec.feed(part1).unwrap();
        assert!(ev1.is_empty());
        assert!(!dec.is_done());

        let ev2 = dec.feed(part2).unwrap();
        assert_eq!(ev2.len(), 3);
        assert_eq!(ev2[0].event, "content_block_delta");
        assert_eq!(ev2[0].data, "{\"delta\":{\"text\":\"Hel\"}}");
        assert!(!ev2[0].is_done);
        assert_eq!(ev2[1].event, "message");
        assert_eq!(ev2[1].data, "{\"delta\":{\"text\":\"lo\"}}");
        assert!(ev2[2].is_done);
        assert!(dec.is_done());
    }

    #[test]
    fn decodes_ollama_ndjson_lines() {
        let mut dec = SseDecoder::new();
        let evs = dec
            .feed(b"{\"message\":{\"content\":\"Hi \"},\"done\":false}\n{\"message\":{\"content\":\"OS\"},\"done\":true}\n")
            .unwrap();
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0].event, "ndjson");
        assert!(evs[0].data.contains("\"Hi \""));
        assert!(evs[1].data.contains("\"OS\""));
    }

    #[test]
    fn decodes_incremental_http11_chunked_stream() {
        let mut chunked = ChunkedBodyDecoder::new();
        let a = chunked.feed(b"5\r\nhel").unwrap();
        assert_eq!(a, b"hel");
        assert!(!chunked.is_done());

        let b = chunked
            .feed(b"lo\r\n6;ext=1\r\n world\r\n0\r\n\r\n")
            .unwrap();
        assert_eq!(b, b"lo world");
        assert!(chunked.is_done());
    }
}
