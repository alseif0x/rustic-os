// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` early UEFI GOP framebuffer text
//! console and bare-metal on-screen kernel panic renderer.
//!
//! Renders an embedded 8x16 (row-doubled 8x8) ASCII bitmap font directly into
//! linear `BGRX32`, `RGBX32`, or `24bpp` framebuffers using zero heap
//! allocations so it remains safe during early boot and terminal kernel panics.

use crate::hw::FramebufferDesc;

/// Pixel width of one rendered character cell.
pub const CELL_W: u32 = 8;
/// Pixel height of one rendered character cell (row-doubled 8x8 glyph).
pub const CELL_H: u32 = 16;

/// Fixed zero-heap scrollback buffer dimensions for bare-metal UEFI GOP diagnostics.
pub const LOG_RING_LINES: usize = 32;
pub const LOG_RING_COLS: usize = 96;

/// Zero-heap circular line buffer capturing recent early-boot UEFI GOP log lines
/// for smooth scrolling and post-mortem bare-metal panic screens.
#[derive(Clone, Copy, Debug)]
pub struct ConsoleLogRing {
    lines: [[u8; LOG_RING_COLS]; LOG_RING_LINES],
    lens: [u8; LOG_RING_LINES],
    head: usize,
    count: usize,
}

impl Default for ConsoleLogRing {
    fn default() -> Self {
        Self::new()
    }
}

impl ConsoleLogRing {
    pub const fn new() -> Self {
        Self {
            lines: [[0u8; LOG_RING_COLS]; LOG_RING_LINES],
            lens: [0u8; LOG_RING_LINES],
            head: 0,
            count: 0,
        }
    }

    pub fn clear(&mut self) {
        self.head = 0;
        self.count = 0;
        self.lens = [0u8; LOG_RING_LINES];
    }

    pub const fn len(&self) -> usize {
        self.count
    }

    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Appends one printable ASCII byte to the active line.
    pub fn push_byte(&mut self, byte: u8) {
        if self.count == 0 {
            self.count = 1;
            self.lens[0] = 0;
        }
        let cur = (self.head + self.count - 1) % LOG_RING_LINES;
        let len = usize::from(self.lens[cur]);
        if len < LOG_RING_COLS {
            self.lines[cur][len] = byte;
            self.lens[cur] = (len + 1) as u8;
        }
    }

    /// Starts a fresh empty line, evicting the oldest line once full.
    pub fn advance_line(&mut self) {
        if self.count == 0 {
            self.count = 1;
            self.lens[0] = 0;
            return;
        }
        if self.count < LOG_RING_LINES {
            let next = (self.head + self.count) % LOG_RING_LINES;
            self.lens[next] = 0;
            self.count += 1;
        } else {
            let next = self.head;
            self.head = (self.head + 1) % LOG_RING_LINES;
            self.lens[next] = 0;
        }
    }

    /// Returns the `idx`-th oldest buffered line (`0..self.len()`).
    pub fn line(&self, idx: usize) -> Option<&str> {
        if idx >= self.count {
            return None;
        }
        let slot = (self.head + idx) % LOG_RING_LINES;
        let len = usize::from(self.lens[slot]).min(LOG_RING_COLS);
        core::str::from_utf8(&self.lines[slot][..len]).ok()
    }
}

/// Abstract linear framebuffer byte/pixel sink (MMIO in Ring 0, slice in tests).
pub trait FbPixelSink {
    fn desc(&self) -> FramebufferDesc;
    fn write_u32(&mut self, byte_offset: usize, pixel: u32);
    fn write_u8(&mut self, byte_offset: usize, byte: u8);
}

/// Packs `(r, g, b)` into the target framebuffer's native 32-bit channel order.
#[inline]
pub const fn pack_rgb(desc: &FramebufferDesc, r: u8, g: u8, b: u8) -> u32 {
    ((r as u32) << desc.red_shift)
        | ((g as u32) << desc.green_shift)
        | ((b as u32) << desc.blue_shift)
}

/// Returns the 8-row monochrome bitmap for printable ASCII (`0x20..=0x7E`, MSB = leftmost pixel).
pub const fn glyph_rows(byte: u8) -> [u8; 8] {
    if byte < 0x20 || byte > 0x7e {
        return [0x3C, 0x66, 0x06, 0x1C, 0x18, 0x00, 0x18, 0x00]; // '?'
    }
    FONT_8X8[(byte - 0x20) as usize]
}

/// Stateful Ring-0 early UEFI GOP text console (`Copy`, zero heap allocation).
#[derive(Clone, Copy, Debug)]
pub struct BootConsole {
    desc: FramebufferDesc,
    cols: u32,
    rows: u32,
    col: u32,
    row: u32,
    scrolls: u32,
    fg_rgb: (u8, u8, u8),
    bg_rgb: (u8, u8, u8),
    log: ConsoleLogRing,
}

impl BootConsole {
    const MARGIN_X: u32 = 12;
    const MARGIN_Y: u32 = 8;
    const BODY_START_ROW: u32 = 2;

    /// Creates a new early boot console sized to `desc`.
    pub const fn new(desc: FramebufferDesc) -> Self {
        let usable_w = desc.width.saturating_sub(Self::MARGIN_X * 2);
        let usable_h = desc.height.saturating_sub(Self::MARGIN_Y * 2);
        let cols = usable_w / CELL_W;
        let rows = usable_h / CELL_H;
        Self {
            desc,
            cols: if cols == 0 { 1 } else { cols },
            rows: if rows < 3 { 3 } else { rows },
            col: 0,
            row: Self::BODY_START_ROW,
            scrolls: 0,
            fg_rgb: (224, 236, 248),
            bg_rgb: (11, 19, 32),
            log: ConsoleLogRing::new(),
        }
    }

    pub const fn desc(&self) -> FramebufferDesc {
        self.desc
    }

    pub const fn cursor(&self) -> (u32, u32) {
        (self.col, self.row)
    }

    pub const fn scrolls(&self) -> u32 {
        self.scrolls
    }

    pub const fn log_ring(&self) -> &ConsoleLogRing {
        &self.log
    }

    /// Clears the screen to a deep slate backdrop and draws the RusticOS UEFI boot banner.
    pub fn init_screen(&mut self, sink: &mut impl FbPixelSink, title: &str) {
        fill_rect(sink, 0, 0, self.desc.width, self.desc.height, self.bg_rgb);
        let bar_h = (Self::MARGIN_Y + CELL_H + 8).min(self.desc.height);
        fill_rect(sink, 0, 0, self.desc.width, bar_h, (24, 54, 92));
        if bar_h + 2 <= self.desc.height {
            fill_rect(sink, 0, bar_h, self.desc.width, 2, (56, 189, 248));
        }
        draw_text_at(
            sink,
            Self::MARGIN_X,
            Self::MARGIN_Y,
            title,
            (248, 250, 252),
            (24, 54, 92),
        );
        self.col = 0;
        self.row = Self::BODY_START_ROW;
        self.scrolls = 0;
        self.log.clear();
    }

    /// Writes a text string with line wrapping and newline handling.
    pub fn write_str(&mut self, sink: &mut impl FbPixelSink, text: &str) {
        for &byte in text.as_bytes() {
            match byte {
                b'\r' => self.col = 0,
                b'\n' => self.newline(sink),
                b'\t' => {
                    for _ in 0..4 {
                        self.put_byte(sink, b' ');
                    }
                }
                b => self.put_byte(sink, b),
            }
        }
    }

    /// Writes a single line followed by a newline.
    pub fn write_line(&mut self, sink: &mut impl FbPixelSink, line: &str) {
        self.write_str(sink, line);
        self.newline(sink);
    }

    fn put_byte(&mut self, sink: &mut impl FbPixelSink, byte: u8) {
        if self.col >= self.cols {
            self.newline(sink);
        }
        let x = Self::MARGIN_X + self.col * CELL_W;
        let y = Self::MARGIN_Y + self.row * CELL_H;
        draw_glyph(sink, x, y, byte, self.fg_rgb, self.bg_rgb);
        self.log.push_byte(byte);
        self.col += 1;
    }

    fn newline(&mut self, sink: &mut impl FbPixelSink) {
        self.col = 0;
        self.log.advance_line();
        if self.row + 1 < self.rows {
            self.row += 1;
            return;
        }
        // Smooth line-by-line scrollback: repaint the last visible window from `self.log`
        // so early-boot diagnostics stay readable on serial-less bare-metal laptops.
        self.scrolls = self.scrolls.saturating_add(1);
        let visible_rows = (self.rows - Self::BODY_START_ROW) as usize;
        let body_y = Self::MARGIN_Y + Self::BODY_START_ROW * CELL_H;
        let clear_h = self.desc.height.saturating_sub(body_y);
        fill_rect(sink, 0, body_y, self.desc.width, clear_h, self.bg_rgb);
        let total = self.log.len();
        let start = total.saturating_sub(visible_rows);
        for (idx, ring_idx) in (start..total).enumerate() {
            if let Some(line) = self.log.line(ring_idx) {
                let y = Self::MARGIN_Y + (Self::BODY_START_ROW + idx as u32) * CELL_H;
                draw_text_at(sink, Self::MARGIN_X, y, line, self.fg_rgb, self.bg_rgb);
            }
        }
        self.row = self.rows - 1;
    }
}

/// Renders a high-contrast bare-metal kernel panic / fatal diagnostic screen
/// directly onto the UEFI GOP framebuffer using zero heap allocations.
pub fn render_panic_screen(sink: &mut impl FbPixelSink, build: &str, banner: &str, message: &str) {
    render_panic_screen_with_log(sink, build, banner, message, None);
}

/// Renders a bare-metal kernel panic screen with an optional scrollable early-boot
/// log tail (`ConsoleLogRing`) so serial-less PCs show the exact preceding boot trace.
pub fn render_panic_screen_with_log(
    sink: &mut impl FbPixelSink,
    build: &str,
    banner: &str,
    message: &str,
    log: Option<&ConsoleLogRing>,
) {
    let desc = sink.desc();
    let bg = (18, 21, 28);
    let hdr_bg = (138, 24, 34);
    let accent = (239, 68, 68);
    let white = (248, 250, 252);
    let amber = (252, 211, 77);
    let muted = (160, 178, 198);

    fill_rect(sink, 0, 0, desc.width, desc.height, bg);
    let hdr_h = 44u32.min(desc.height);
    fill_rect(sink, 0, 0, desc.width, hdr_h, hdr_bg);
    if hdr_h + 3 <= desc.height {
        fill_rect(sink, 0, hdr_h, desc.width, 3, accent);
    }
    draw_text_at(sink, 16, 14, banner, white, hdr_bg);

    let mut y = hdr_h.saturating_add(20);
    let margin_x = 16u32;
    let max_cols = desc.width.saturating_sub(margin_x * 2) / CELL_W;
    let cols = if max_cols == 0 { 1 } else { max_cols };

    // Build line
    draw_text_at(sink, margin_x, y, "Build:   ", muted, bg);
    draw_text_at(sink, margin_x + 9 * CELL_W, y, build, amber, bg);
    y = y.saturating_add(CELL_H + 4);

    // Resolution summary without heap formatting
    let mut geom_buf = [0u8; 48];
    let geom_str = format_geom(&mut geom_buf, desc.width, desc.height, desc.bpp);
    draw_text_at(sink, margin_x, y, "Display: ", muted, bg);
    draw_text_at(sink, margin_x + 9 * CELL_W, y, geom_str, white, bg);
    y = y.saturating_add(CELL_H + 12);

    // Diagnostic box header
    draw_text_at(sink, margin_x, y, "Diagnostic Details:", amber, bg);
    y = y.saturating_add(CELL_H + 6);

    // Wrap panic message across lines without allocating
    let max_y = desc.height.saturating_sub(CELL_H * 3);
    let mut col = 0u32;
    for &byte in message.as_bytes() {
        if y + CELL_H > max_y {
            break;
        }
        match byte {
            b'\r' => col = 0,
            b'\n' => {
                col = 0;
                y = y.saturating_add(CELL_H + 2);
            }
            b => {
                if col >= cols {
                    col = 0;
                    y = y.saturating_add(CELL_H + 2);
                    if y + CELL_H > max_y {
                        break;
                    }
                }
                draw_glyph(sink, margin_x + col * CELL_W, y, b, white, bg);
                col += 1;
            }
        }
    }

    let footer_y = desc.height.saturating_sub(CELL_H + 14);
    if let Some(ring) = log
        && !ring.is_empty()
    {
        y = y.saturating_add(CELL_H + 14);
        if y + CELL_H * 2 < footer_y {
            draw_text_at(sink, margin_x, y, "Recent Boot Log:", amber, bg);
            y = y.saturating_add(CELL_H + 4);
            let avail_rows = (footer_y.saturating_sub(y) / (CELL_H + 2)) as usize;
            let total = ring.len();
            let start = total.saturating_sub(avail_rows);
            for ring_idx in start..total {
                if let Some(line) = ring.line(ring_idx)
                    && !line.is_empty()
                {
                    draw_text_at(sink, margin_x, y, line, muted, bg);
                    y = y.saturating_add(CELL_H + 2);
                }
            }
        }
    }

    if footer_y > hdr_h + CELL_H {
        draw_text_at(
            sink,
            margin_x,
            footer_y,
            "System halted safely. Power-cycle or inspect COM1 serial log.",
            muted,
            bg,
        );
    }
}

fn format_geom(buf: &mut [u8; 48], w: u32, h: u32, bpp: u8) -> &str {
    let mut len = 0usize;
    len += push_u32(&mut buf[len..], w);
    if len < buf.len() {
        buf[len] = b'x';
        len += 1;
    }
    len += push_u32(&mut buf[len..], h);
    if len < buf.len() {
        buf[len] = b'@';
        len += 1;
    }
    len += push_u32(&mut buf[len..], u32::from(bpp));
    for &b in b"bpp UEFI GOP" {
        if len < buf.len() {
            buf[len] = b;
            len += 1;
        }
    }
    core::str::from_utf8(&buf[..len]).unwrap_or("GOP")
}

fn push_u32(dst: &mut [u8], mut n: u32) -> usize {
    let mut digits = [0u8; 10];
    let mut count = 0usize;
    if n == 0 {
        digits[0] = b'0';
        count = 1;
    } else {
        while n > 0 && count < digits.len() {
            digits[count] = b'0' + (n % 10) as u8;
            n /= 10;
            count += 1;
        }
    }
    let mut written = 0usize;
    while written < count && written < dst.len() {
        dst[written] = digits[count - 1 - written];
        written += 1;
    }
    written
}

fn fill_rect(sink: &mut impl FbPixelSink, x: u32, y: u32, w: u32, h: u32, rgb: (u8, u8, u8)) {
    let desc = sink.desc();
    let x1 = x.saturating_add(w).min(desc.width);
    let y1 = y.saturating_add(h).min(desc.height);
    if x >= x1 || y >= y1 {
        return;
    }
    let pixel = pack_rgb(&desc, rgb.0, rgb.1, rgb.2);
    let pitch = desc.pitch as usize;
    let max_bytes = desc.size_bytes as usize;
    if desc.bpp == 32 {
        for py in y..y1 {
            let row_base = (py as usize).saturating_mul(pitch);
            for px in x..x1 {
                let off = row_base + (px as usize) * 4;
                if off + 4 <= max_bytes {
                    sink.write_u32(off, pixel);
                }
            }
        }
    } else if desc.bpp == 24 {
        let b0 = (pixel & 0xff) as u8;
        let b1 = ((pixel >> 8) & 0xff) as u8;
        let b2 = ((pixel >> 16) & 0xff) as u8;
        for py in y..y1 {
            let row_base = (py as usize).saturating_mul(pitch);
            for px in x..x1 {
                let off = row_base + (px as usize) * 3;
                if off + 3 <= max_bytes {
                    sink.write_u8(off, b0);
                    sink.write_u8(off + 1, b1);
                    sink.write_u8(off + 2, b2);
                }
            }
        }
    }
}

fn draw_text_at(
    sink: &mut impl FbPixelSink,
    mut x: u32,
    y: u32,
    text: &str,
    fg: (u8, u8, u8),
    bg: (u8, u8, u8),
) {
    let max_w = sink.desc().width;
    for &byte in text.as_bytes() {
        if x.saturating_add(CELL_W) > max_w {
            break;
        }
        draw_glyph(sink, x, y, byte, fg, bg);
        x = x.saturating_add(CELL_W);
    }
}

fn draw_glyph(
    sink: &mut impl FbPixelSink,
    x: u32,
    y: u32,
    byte: u8,
    fg: (u8, u8, u8),
    bg: (u8, u8, u8),
) {
    let desc = sink.desc();
    if x >= desc.width || y >= desc.height {
        return;
    }
    let rows = glyph_rows(byte);
    let fg_px = pack_rgb(&desc, fg.0, fg.1, fg.2);
    let bg_px = pack_rgb(&desc, bg.0, bg.1, bg.2);
    let pitch = desc.pitch as usize;
    let max_bytes = desc.size_bytes as usize;
    for (gy, &bits) in rows.iter().enumerate() {
        for dup in 0..2u32 {
            let py = y + (gy as u32) * 2 + dup;
            if py >= desc.height {
                break;
            }
            let row_base = (py as usize).saturating_mul(pitch);
            for gx in 0..CELL_W {
                let px = x + gx;
                if px >= desc.width {
                    break;
                }
                let on = ((bits >> (7 - gx)) & 1) != 0;
                let pixel = if on { fg_px } else { bg_px };
                if desc.bpp == 32 {
                    let off = row_base + (px as usize) * 4;
                    if off + 4 <= max_bytes {
                        sink.write_u32(off, pixel);
                    }
                } else if desc.bpp == 24 {
                    let off = row_base + (px as usize) * 3;
                    if off + 3 <= max_bytes {
                        sink.write_u8(off, (pixel & 0xff) as u8);
                        sink.write_u8(off + 1, ((pixel >> 8) & 0xff) as u8);
                        sink.write_u8(off + 2, ((pixel >> 16) & 0xff) as u8);
                    }
                }
            }
        }
    }
}

/// Original Apache-2.0 8x8 printable ASCII (`0x20..=0x7E`) bitmap font.
const FONT_8X8: [[u8; 8]; 95] = [
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // ' '
    [0x18, 0x3C, 0x3C, 0x18, 0x18, 0x00, 0x18, 0x00], // '!'
    [0x66, 0x66, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00], // '"'
    [0x24, 0x7E, 0x24, 0x24, 0x7E, 0x24, 0x00, 0x00], // '#'
    [0x18, 0x3E, 0x60, 0x3C, 0x06, 0x7C, 0x18, 0x00], // '$'
    [0x62, 0x64, 0x08, 0x10, 0x26, 0x46, 0x00, 0x00], // '%'
    [0x38, 0x44, 0x38, 0x54, 0x48, 0x34, 0x00, 0x00], // '&'
    [0x18, 0x18, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00], // '\''
    [0x0C, 0x18, 0x30, 0x30, 0x30, 0x18, 0x0C, 0x00], // '('
    [0x30, 0x18, 0x0C, 0x0C, 0x0C, 0x18, 0x30, 0x00], // ')'
    [0x00, 0x66, 0x3C, 0xFF, 0x3C, 0x66, 0x00, 0x00], // '*'
    [0x00, 0x18, 0x18, 0x7E, 0x18, 0x18, 0x00, 0x00], // '+'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x30], // ','
    [0x00, 0x00, 0x00, 0x7E, 0x00, 0x00, 0x00, 0x00], // '-'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x00], // '.'
    [0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x00, 0x00], // '/'
    [0x3C, 0x66, 0x6E, 0x76, 0x66, 0x66, 0x3C, 0x00], // '0'
    [0x18, 0x38, 0x18, 0x18, 0x18, 0x18, 0x7E, 0x00], // '1'
    [0x3C, 0x66, 0x06, 0x1C, 0x30, 0x60, 0x7E, 0x00], // '2'
    [0x3C, 0x66, 0x06, 0x1C, 0x06, 0x66, 0x3C, 0x00], // '3'
    [0x0C, 0x1C, 0x3C, 0x6C, 0x7E, 0x0C, 0x0C, 0x00], // '4'
    [0x7E, 0x60, 0x7C, 0x06, 0x06, 0x66, 0x3C, 0x00], // '5'
    [0x3C, 0x60, 0x7C, 0x66, 0x66, 0x66, 0x3C, 0x00], // '6'
    [0x7E, 0x06, 0x0C, 0x18, 0x30, 0x30, 0x30, 0x00], // '7'
    [0x3C, 0x66, 0x66, 0x3C, 0x66, 0x66, 0x3C, 0x00], // '8'
    [0x3C, 0x66, 0x66, 0x3E, 0x06, 0x0C, 0x38, 0x00], // '9'
    [0x00, 0x18, 0x18, 0x00, 0x18, 0x18, 0x00, 0x00], // ':'
    [0x00, 0x18, 0x18, 0x00, 0x18, 0x18, 0x30, 0x00], // ';'
    [0x06, 0x0C, 0x18, 0x30, 0x18, 0x0C, 0x06, 0x00], // '<'
    [0x00, 0x00, 0x7E, 0x00, 0x7E, 0x00, 0x00, 0x00], // '='
    [0x60, 0x30, 0x18, 0x0C, 0x18, 0x30, 0x60, 0x00], // '>'
    [0x3C, 0x66, 0x06, 0x1C, 0x18, 0x00, 0x18, 0x00], // '?'
    [0x3C, 0x66, 0x6E, 0x6E, 0x60, 0x62, 0x3C, 0x00], // '@'
    [0x18, 0x3C, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x00], // 'A'
    [0x7C, 0x66, 0x66, 0x7C, 0x66, 0x66, 0x7C, 0x00], // 'B'
    [0x3C, 0x66, 0x60, 0x60, 0x60, 0x66, 0x3C, 0x00], // 'C'
    [0x78, 0x6C, 0x66, 0x66, 0x66, 0x6C, 0x78, 0x00], // 'D'
    [0x7E, 0x60, 0x60, 0x78, 0x60, 0x60, 0x7E, 0x00], // 'E'
    [0x7E, 0x60, 0x60, 0x78, 0x60, 0x60, 0x60, 0x00], // 'F'
    [0x3C, 0x66, 0x60, 0x6E, 0x66, 0x66, 0x3E, 0x00], // 'G'
    [0x66, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x66, 0x00], // 'H'
    [0x3C, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00], // 'I'
    [0x1E, 0x0C, 0x0C, 0x0C, 0x6C, 0x6C, 0x38, 0x00], // 'J'
    [0x66, 0x6C, 0x78, 0x70, 0x78, 0x6C, 0x66, 0x00], // 'K'
    [0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x7E, 0x00], // 'L'
    [0x63, 0x77, 0x7F, 0x6B, 0x63, 0x63, 0x63, 0x00], // 'M'
    [0x66, 0x76, 0x7E, 0x7E, 0x6E, 0x66, 0x66, 0x00], // 'N'
    [0x3C, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00], // 'O'
    [0x7C, 0x66, 0x66, 0x7C, 0x60, 0x60, 0x60, 0x00], // 'P'
    [0x3C, 0x66, 0x66, 0x66, 0x6A, 0x6C, 0x36, 0x00], // 'Q'
    [0x7C, 0x66, 0x66, 0x7C, 0x6C, 0x66, 0x66, 0x00], // 'R'
    [0x3C, 0x66, 0x60, 0x3C, 0x06, 0x66, 0x3C, 0x00], // 'S'
    [0x7E, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x00], // 'T'
    [0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00], // 'U'
    [0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x18, 0x00], // 'V'
    [0x63, 0x63, 0x63, 0x6B, 0x7F, 0x77, 0x63, 0x00], // 'W'
    [0x66, 0x66, 0x3C, 0x18, 0x3C, 0x66, 0x66, 0x00], // 'X'
    [0x66, 0x66, 0x66, 0x3C, 0x18, 0x18, 0x18, 0x00], // 'Y'
    [0x7E, 0x06, 0x0C, 0x18, 0x30, 0x60, 0x7E, 0x00], // 'Z'
    [0x3C, 0x30, 0x30, 0x30, 0x30, 0x30, 0x3C, 0x00], // '['
    [0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x00, 0x00], // '\\'
    [0x3C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x3C, 0x00], // ']'
    [0x18, 0x3C, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00], // '^'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7E, 0x00], // '_'
    [0x30, 0x18, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00], // '`'
    [0x00, 0x00, 0x3C, 0x06, 0x3E, 0x66, 0x3E, 0x00], // 'a'
    [0x60, 0x60, 0x7C, 0x66, 0x66, 0x66, 0x7C, 0x00], // 'b'
    [0x00, 0x00, 0x3C, 0x60, 0x60, 0x60, 0x3C, 0x00], // 'c'
    [0x06, 0x06, 0x3E, 0x66, 0x66, 0x66, 0x3E, 0x00], // 'd'
    [0x00, 0x00, 0x3C, 0x66, 0x7E, 0x60, 0x3C, 0x00], // 'e'
    [0x1C, 0x30, 0x7C, 0x30, 0x30, 0x30, 0x30, 0x00], // 'f'
    [0x00, 0x00, 0x3E, 0x66, 0x66, 0x3E, 0x06, 0x3C], // 'g'
    [0x60, 0x60, 0x7C, 0x66, 0x66, 0x66, 0x66, 0x00], // 'h'
    [0x18, 0x00, 0x38, 0x18, 0x18, 0x18, 0x3C, 0x00], // 'i'
    [0x0C, 0x00, 0x1C, 0x0C, 0x0C, 0x0C, 0x6C, 0x38], // 'j'
    [0x60, 0x60, 0x66, 0x6C, 0x78, 0x6C, 0x66, 0x00], // 'k'
    [0x38, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00], // 'l'
    [0x00, 0x00, 0x66, 0x7F, 0x6B, 0x6B, 0x63, 0x00], // 'm'
    [0x00, 0x00, 0x7C, 0x66, 0x66, 0x66, 0x66, 0x00], // 'n'
    [0x00, 0x00, 0x3C, 0x66, 0x66, 0x66, 0x3C, 0x00], // 'o'
    [0x00, 0x00, 0x7C, 0x66, 0x66, 0x7C, 0x60, 0x60], // 'p'
    [0x00, 0x00, 0x3E, 0x66, 0x66, 0x3E, 0x06, 0x06], // 'q'
    [0x00, 0x00, 0x7C, 0x66, 0x60, 0x60, 0x60, 0x00], // 'r'
    [0x00, 0x00, 0x3E, 0x60, 0x3C, 0x06, 0x7C, 0x00], // 's'
    [0x30, 0x30, 0x7C, 0x30, 0x30, 0x30, 0x1C, 0x00], // 't'
    [0x00, 0x00, 0x66, 0x66, 0x66, 0x66, 0x3E, 0x00], // 'u'
    [0x00, 0x00, 0x66, 0x66, 0x66, 0x3C, 0x18, 0x00], // 'v'
    [0x00, 0x00, 0x63, 0x6B, 0x6B, 0x7F, 0x36, 0x00], // 'w'
    [0x00, 0x00, 0x66, 0x3C, 0x18, 0x3C, 0x66, 0x00], // 'x'
    [0x00, 0x00, 0x66, 0x66, 0x66, 0x3E, 0x06, 0x3C], // 'y'
    [0x00, 0x00, 0x7E, 0x0C, 0x18, 0x30, 0x7E, 0x00], // 'z'
    [0x0E, 0x18, 0x18, 0x70, 0x18, 0x18, 0x0E, 0x00], // '{'
    [0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x00], // '|'
    [0x70, 0x18, 0x18, 0x0E, 0x18, 0x18, 0x70, 0x00], // '}'
    [0x32, 0x4C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // '~'
];

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{vec, vec::Vec};

    struct MockFb {
        desc: FramebufferDesc,
        bytes: Vec<u8>,
    }

    impl MockFb {
        fn new(w: u32, h: u32, bpp: u8, red_shift: u8, green_shift: u8, blue_shift: u8) -> Self {
            let pitch = w * u32::from(bpp / 8);
            let size_bytes = u64::from(pitch) * u64::from(h);
            Self {
                desc: FramebufferDesc {
                    phys_base: 0x8000_0000,
                    width: w,
                    height: h,
                    pitch,
                    bpp,
                    red_shift,
                    green_shift,
                    blue_shift,
                    size_bytes,
                },
                bytes: vec![0u8; size_bytes as usize],
            }
        }

        fn pixel_u32(&self, x: u32, y: u32) -> u32 {
            let off = (y as usize) * (self.desc.pitch as usize) + (x as usize) * 4;
            u32::from_le_bytes([
                self.bytes[off],
                self.bytes[off + 1],
                self.bytes[off + 2],
                self.bytes[off + 3],
            ])
        }
    }

    impl FbPixelSink for MockFb {
        fn desc(&self) -> FramebufferDesc {
            self.desc
        }

        fn write_u32(&mut self, byte_offset: usize, pixel: u32) {
            self.bytes[byte_offset..byte_offset + 4].copy_from_slice(&pixel.to_le_bytes());
        }

        fn write_u8(&mut self, byte_offset: usize, byte: u8) {
            self.bytes[byte_offset] = byte;
        }
    }

    #[test]
    fn pack_rgb_supports_bgrx_and_rgbx() {
        let bgrx = MockFb::new(320, 200, 32, 16, 8, 0).desc;
        assert_eq!(pack_rgb(&bgrx, 0x11, 0x22, 0x33), 0x0011_2233);
        let rgbx = MockFb::new(320, 200, 32, 0, 8, 16).desc;
        assert_eq!(pack_rgb(&rgbx, 0x11, 0x22, 0x33), 0x0033_2211);
    }

    #[test]
    fn boot_console_draws_header_and_wraps_cleanly() {
        let mut fb = MockFb::new(320, 200, 32, 16, 8, 0);
        let mut con = BootConsole::new(fb.desc);
        con.init_screen(&mut fb, "RusticOS UEFI Boot");
        assert_eq!(con.cursor(), (0, 2));
        // Banner pixel at (0, 0) uses header blue (24, 54, 92).
        assert_eq!(fb.pixel_u32(0, 0), pack_rgb(&fb.desc, 24, 54, 92));
        con.write_line(&mut fb, "SMP online=2 ACPI=ok PCIe=6");
        assert_eq!(con.cursor(), (0, 3));
        // Writing long text scrolls smoothly without panicking or indexing OOB.
        for _ in 0..25 {
            con.write_line(
                &mut fb,
                "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
            );
        }
        assert!(con.cursor().1 >= 2);
        assert!(
            con.scrolls() > 0,
            "expected true line scrolling when screen fills"
        );
        assert!(!con.log_ring().is_empty());

        // Panic screen with boot log ring renders cleanly without panicking.
        let mut fb_panic = MockFb::new(640, 480, 32, 16, 8, 0);
        render_panic_screen_with_log(
            &mut fb_panic,
            "m69-scroll",
            "RUSTICOS KERNEL PANIC",
            "bare-metal crash trace",
            Some(con.log_ring()),
        );
        assert_eq!(
            fb_panic.pixel_u32(0, 0),
            pack_rgb(&fb_panic.desc, 138, 24, 34)
        );
    }

    #[test]
    fn panic_screen_paints_crimson_banner_and_diagnostic_text_on_32bpp_and_24bpp() {
        let mut fb32 = MockFb::new(640, 480, 32, 16, 8, 0);
        render_panic_screen(
            &mut fb32,
            "m30-test",
            "RUSTICOS KERNEL PANIC",
            "panicked at kernel/src/boot/entry.rs:156: deliberate boot test",
        );
        assert_eq!(fb32.pixel_u32(0, 0), pack_rgb(&fb32.desc, 138, 24, 34));
        assert_eq!(fb32.pixel_u32(0, 44), pack_rgb(&fb32.desc, 239, 68, 68));
        assert_eq!(fb32.pixel_u32(0, 100), pack_rgb(&fb32.desc, 18, 21, 28));
        // Some white text pixels rendered in diagnostic region.
        let white = pack_rgb(&fb32.desc, 248, 250, 252);
        let fb_ref = &fb32;
        let lit = (0..640)
            .flat_map(|x| (0..480).map(move |y| fb_ref.pixel_u32(x, y)))
            .filter(|&p| p == white)
            .count();
        assert!(lit > 200);

        let mut fb24 = MockFb::new(320, 200, 24, 16, 8, 0);
        render_panic_screen(&mut fb24, "m30-24", "PANIC", "24bpp ok");
        assert_eq!(fb24.bytes[0], 34); // B
        assert_eq!(fb24.bytes[1], 24); // G
        assert_eq!(fb24.bytes[2], 138); // R
    }
}
