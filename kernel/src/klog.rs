// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` zero-heap circular byte ring buffer
//! for kernel boot/runtime diagnostics (`dmesg`) and bare-metal crash screen tails.
#![forbid(unsafe_code)]

use crate::boot::fb_console::ConsoleLogRing;

/// Fixed byte capacity of the Ring-0 kernel diagnostic ring buffer (`16 KiB`).
pub const KLOG_CAPACITY: usize = 16 * 1024;

/// Fixed-capacity zero-heap circular byte buffer storing recent Ring-0 kernel log output.
#[derive(Clone, Debug)]
pub struct KlogRing {
    buf: [u8; KLOG_CAPACITY],
    write_pos: usize,
    len: usize,
    dropped: u64,
}

impl Default for KlogRing {
    fn default() -> Self {
        Self::new()
    }
}

impl KlogRing {
    /// Creates an empty ring buffer suitable for static `.bss` initialization.
    pub const fn new() -> Self {
        Self {
            buf: [0u8; KLOG_CAPACITY],
            write_pos: 0,
            len: 0,
            dropped: 0,
        }
    }

    /// Number of valid chronological bytes currently stored (`0..=KLOG_CAPACITY`).
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no bytes have been recorded yet.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Total number of oldest bytes evicted due to ring wrap-around.
    pub const fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Appends `bytes` to the circular buffer, evicting oldest bytes on overflow.
    pub fn push_bytes(&mut self, bytes: &[u8]) {
        let n = bytes.len();
        if n == 0 {
            return;
        }
        if n >= KLOG_CAPACITY {
            let overflow = (self.len as u64).saturating_add((n - KLOG_CAPACITY) as u64);
            self.dropped = self.dropped.saturating_add(overflow);
            self.buf.copy_from_slice(&bytes[n - KLOG_CAPACITY..]);
            self.write_pos = 0;
            self.len = KLOG_CAPACITY;
            return;
        }

        let first = n.min(KLOG_CAPACITY - self.write_pos);
        self.buf[self.write_pos..self.write_pos + first].copy_from_slice(&bytes[..first]);
        let second = n - first;
        if second > 0 {
            self.buf[..second].copy_from_slice(&bytes[first..]);
        }
        self.write_pos = (self.write_pos + n) % KLOG_CAPACITY;

        let new_total = self.len + n;
        if new_total > KLOG_CAPACITY {
            self.dropped = self
                .dropped
                .saturating_add((new_total - KLOG_CAPACITY) as u64);
            self.len = KLOG_CAPACITY;
        } else {
            self.len = new_total;
        }
    }

    /// Copies up to `dst.len()` of the most recent chronological bytes into `dst`,
    /// returning the exact number of bytes copied.
    pub fn read_tail(&self, dst: &mut [u8]) -> usize {
        let count = self.len.min(dst.len());
        if count == 0 {
            return 0;
        }
        let start = (self.write_pos + KLOG_CAPACITY - count) % KLOG_CAPACITY;
        let first = count.min(KLOG_CAPACITY - start);
        dst[..first].copy_from_slice(&self.buf[start..start + first]);
        let second = count - first;
        if second > 0 {
            dst[first..count].copy_from_slice(&self.buf[..second]);
        }
        count
    }

    /// Populates `out` with up to `LOG_RING_LINES` of the most recent non-empty
    /// printable ASCII lines from this ring buffer using zero heap allocation.
    pub fn copy_tail_to_console_ring(&self, out: &mut ConsoleLogRing) {
        out.clear();
        if self.len == 0 {
            return;
        }

        let start = (self.write_pos + KLOG_CAPACITY - self.len) % KLOG_CAPACITY;
        let first_len = self.len.min(KLOG_CAPACITY - start);
        let segments = [
            &self.buf[start..start + first_len],
            &self.buf[..self.len - first_len],
        ];

        let mut has_any_line = false;
        let mut cur_line_has_bytes = false;

        for segment in segments {
            for &byte in segment {
                match byte {
                    b'\n' => {
                        cur_line_has_bytes = false;
                    }
                    b'\r' => {}
                    b'\t' => {
                        if !cur_line_has_bytes {
                            if has_any_line {
                                out.advance_line();
                            }
                            has_any_line = true;
                            cur_line_has_bytes = true;
                        }
                        out.push_byte(b' ');
                    }
                    0x20..=0x7E => {
                        if !cur_line_has_bytes {
                            if has_any_line {
                                out.advance_line();
                            }
                            has_any_line = true;
                            cur_line_has_bytes = true;
                        }
                        out.push_byte(byte);
                    }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot::fb_console::{LOG_RING_COLS, LOG_RING_LINES};
    use alloc::{format, vec, vec::Vec};

    #[test]
    fn empty_ring_reports_zero_len_and_reads_nothing() {
        let ring = KlogRing::new();
        assert!(ring.is_empty());
        assert_eq!(ring.len(), 0);
        assert_eq!(ring.dropped(), 0);

        let mut out = [0xAAu8; 16];
        assert_eq!(ring.read_tail(&mut out), 0);
        assert_eq!(out, [0xAAu8; 16]);

        let mut console_ring = ConsoleLogRing::new();
        console_ring.push_byte(b'X');
        ring.copy_tail_to_console_ring(&mut console_ring);
        assert!(console_ring.is_empty());
    }

    #[test]
    fn push_and_tail_slicing_preserve_chronological_order() {
        let mut ring = KlogRing::new();
        ring.push_bytes(b"");
        ring.push_bytes(b"hello ");
        ring.push_bytes(b"rustic-os\n");
        assert_eq!(ring.len(), 16);
        assert_eq!(ring.dropped(), 0);

        let mut full = [0u8; 32];
        let n = ring.read_tail(&mut full);
        assert_eq!(n, 16);
        assert_eq!(&full[..n], b"hello rustic-os\n");

        let mut small = [0u8; 6];
        let n = ring.read_tail(&mut small);
        assert_eq!(n, 6);
        assert_eq!(&small, b"ic-os\n");

        let mut zero = [];
        assert_eq!(ring.read_tail(&mut zero), 0);
    }

    #[test]
    fn wrap_around_evicts_oldest_bytes_and_tracks_dropped_accurately() {
        let mut ring = KlogRing::new();
        let chunk_a = vec![b'A'; KLOG_CAPACITY - 10];
        let chunk_b = b"0123456789abcdefghij"; // 20 bytes -> wraps by 10 bytes
        ring.push_bytes(&chunk_a);
        assert_eq!(ring.len(), KLOG_CAPACITY - 10);
        assert_eq!(ring.dropped(), 0);

        ring.push_bytes(chunk_b);
        assert_eq!(ring.len(), KLOG_CAPACITY);
        assert_eq!(ring.dropped(), 10);

        let mut tail = [0u8; 25];
        let n = ring.read_tail(&mut tail);
        assert_eq!(n, 25);
        assert_eq!(&tail[..5], b"AAAAA");
        assert_eq!(&tail[5..], chunk_b);

        let mut full = vec![0u8; KLOG_CAPACITY];
        let n = ring.read_tail(&mut full);
        assert_eq!(n, KLOG_CAPACITY);
        assert!(full[..KLOG_CAPACITY - 20].iter().all(|&b| b == b'A'));
        assert_eq!(&full[KLOG_CAPACITY - 20..], chunk_b);
    }

    #[test]
    fn oversized_single_write_retains_final_capacity_bytes() {
        let mut ring = KlogRing::new();
        ring.push_bytes(b"seed-data");
        assert_eq!(ring.len(), 9);

        let big_len = KLOG_CAPACITY + 37;
        let big: Vec<u8> = (0..big_len).map(|i| b'a' + (i % 26) as u8).collect();
        ring.push_bytes(&big);

        assert_eq!(ring.len(), KLOG_CAPACITY);
        assert_eq!(ring.dropped(), 9 + 37);

        let mut full = vec![0u8; KLOG_CAPACITY];
        assert_eq!(ring.read_tail(&mut full), KLOG_CAPACITY);
        assert_eq!(&full[..], &big[37..]);
    }

    #[test]
    fn copy_tail_to_console_ring_extracts_most_recent_non_empty_printable_lines() {
        let mut ring = KlogRing::new();
        // Mix CRLF, blank lines, non-printable bytes, tabs, and >LOG_RING_LINES total lines.
        ring.push_bytes(b"\r\n\n\x00\x07\x1b\n");
        for i in 0..(LOG_RING_LINES + 12) {
            let line = format!("boot-line-{i:02}\tstatus=ok\r\n\n");
            ring.push_bytes(line.as_bytes());
        }
        // Final line without trailing newline + non-ASCII bytes filtered out.
        ring.push_bytes(b"final\x80\xff-tail");

        let mut out = ConsoleLogRing::new();
        ring.copy_tail_to_console_ring(&mut out);

        assert_eq!(out.len(), LOG_RING_LINES);
        // The final line plus the preceding (LOG_RING_LINES - 1) lines should be retained.
        let first_expected_idx = (LOG_RING_LINES + 12) - (LOG_RING_LINES - 1);
        assert_eq!(
            out.line(0),
            Some(format!("boot-line-{first_expected_idx:02} status=ok").as_str())
        );
        assert_eq!(out.line(LOG_RING_LINES - 1), Some("final-tail"));
    }

    #[test]
    fn copy_tail_to_console_ring_handles_wrapped_ring_and_long_lines() {
        let mut ring = KlogRing::new();
        // Force wrap-around before appending recent lines.
        let filler = vec![b'x'; KLOG_CAPACITY];
        ring.push_bytes(&filler);
        ring.push_bytes(b"\n");

        let long_line = vec![b'Z'; LOG_RING_COLS + 40];
        ring.push_bytes(&long_line);
        ring.push_bytes(b"\npost-wrap-ok\n");

        let mut out = ConsoleLogRing::new();
        ring.copy_tail_to_console_ring(&mut out);
        assert!(out.len() >= 2);
        let last = out.len() - 1;
        assert_eq!(out.line(last), Some("post-wrap-ok"));
        assert_eq!(out.line(last - 1).map(str::len), Some(LOG_RING_COLS));
    }
}
