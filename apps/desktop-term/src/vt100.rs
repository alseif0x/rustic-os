// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` ANSI / VT100 / xterm-256 / 24-bit TrueColor
//! terminal emulator with 2D character cell grid, alternate screen buffer (`?1049h`/`?1049l`),
//! scroll regions (`DECSTBM`), cursor save/restore, and live window resize.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

/// Default foreground ARGB8888 text color.
pub const DEFAULT_FG: u32 = 0xFFD8_E1EE;
/// Default background ARGB8888 cell color.
pub const DEFAULT_BG: u32 = 0xFF14_1824;
/// Maximum primary-screen scrollback rows retained in memory.
pub const MAX_SCROLLBACK_ROWS: usize = 128;

/// Standard 16-color ANSI palette (0..8 normal, 8..16 bright) tuned for dark RusticOS surfaces.
pub const ANSI_16: [u32; 16] = [
    0xFF1E_2433, // 0 black
    0xFFEF_4444, // 1 red
    0xFF22_C55E, // 2 green
    0xFFEA_B308, // 3 yellow
    0xFF3B_82F6, // 4 blue
    0xFFC0_84FC, // 5 magenta
    0xFF22_D3EE, // 6 cyan
    0xFFD8_E1EE, // 7 white
    0xFF64_748B, // 8 bright black (gray)
    0xFFF8_7171, // 9 bright red
    0xFF4A_DE80, // 10 bright green
    0xFFFD_E047, // 11 bright yellow
    0xFF60_A5FA, // 12 bright blue
    0xFFE8_79F9, // 13 bright magenta
    0xFF67_E8F9, // 14 bright cyan
    0xFFF8_FAFC, // 15 bright white
];

/// Converts an xterm 256-color index (`0..=255`) into an ARGB8888 pixel color.
pub fn xterm_256_color(idx: u8) -> u32 {
    if idx < 16 {
        return ANSI_16[usize::from(idx)];
    }
    if idx < 232 {
        let n = idx - 16;
        let r_i = n / 36;
        let g_i = (n % 36) / 6;
        let b_i = n % 6;
        const LEVELS: [u8; 6] = [0x00, 0x5F, 0x87, 0xAF, 0xD7, 0xFF];
        let r = u32::from(LEVELS[usize::from(r_i)]);
        let g = u32::from(LEVELS[usize::from(g_i)]);
        let b = u32::from(LEVELS[usize::from(b_i)]);
        return 0xFF00_0000 | (r << 16) | (g << 8) | b;
    }
    let gray = u32::from(8 + (idx - 232) * 10);
    0xFF00_0000 | (gray << 16) | (gray << 8) | gray
}

/// Single character cell inside the 2D VT100 screen grid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell {
    pub ch: char,
    pub fg: u32,
    pub bg: u32,
    pub bold: bool,
    pub reverse: bool,
    pub underline: bool,
}

impl Default for Cell {
    fn default() -> Self {
        Self::blank(DEFAULT_FG, DEFAULT_BG)
    }
}

impl Cell {
    pub const fn blank(fg: u32, bg: u32) -> Self {
        Self {
            ch: ' ',
            fg,
            bg,
            bold: false,
            reverse: false,
            underline: false,
        }
    }

    /// Returns effective `(fg, bg)` after resolving SGR reverse-video.
    pub const fn resolved_colors(&self) -> (u32, u32) {
        if self.reverse {
            (self.bg, self.fg)
        } else {
            (self.fg, self.bg)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pen {
    fg: u32,
    bg: u32,
    bold: bool,
    reverse: bool,
    underline: bool,
}

impl Default for Pen {
    fn default() -> Self {
        Self {
            fg: DEFAULT_FG,
            bg: DEFAULT_BG,
            bold: false,
            reverse: false,
            underline: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParserState {
    Ground,
    Escape,
    Csi,
    Osc,
    OscEsc,
}

/// Complete ANSI/VT100/256-color/TrueColor terminal screen buffer and escape parser.
#[derive(Clone, Debug)]
pub struct Vt100Screen {
    cols: usize,
    rows: usize,
    primary: Vec<Vec<Cell>>,
    alternate: Vec<Vec<Cell>>,
    scrollback: Vec<Vec<Cell>>,
    alt_active: bool,
    cursor_row: usize,
    cursor_col: usize,
    cursor_visible: bool,
    saved_cursor: (usize, usize),
    saved_primary_cursor: (usize, usize),
    saved_primary_pen: Pen,
    scroll_top: usize,
    scroll_bottom: usize,
    pen: Pen,
    state: ParserState,
    csi_private: bool,
    csi_params: Vec<u16>,
    csi_cur: u16,
    csi_has_digit: bool,
    utf8_buf: [u8; 4],
    utf8_len: usize,
    utf8_expected: usize,
}

impl Vt100Screen {
    pub fn new(cols: usize, rows: usize) -> Self {
        let cols = cols.clamp(16, 240);
        let rows = rows.clamp(4, 120);
        Self {
            cols,
            rows,
            primary: blank_grid(cols, rows),
            alternate: blank_grid(cols, rows),
            scrollback: Vec::new(),
            alt_active: false,
            cursor_row: 0,
            cursor_col: 0,
            cursor_visible: true,
            saved_cursor: (0, 0),
            saved_primary_cursor: (0, 0),
            saved_primary_pen: Pen::default(),
            scroll_top: 0,
            scroll_bottom: rows - 1,
            pen: Pen::default(),
            state: ParserState::Ground,
            csi_private: false,
            csi_params: Vec::new(),
            csi_cur: 0,
            csi_has_digit: false,
            utf8_buf: [0; 4],
            utf8_len: 0,
            utf8_expected: 0,
        }
    }

    pub fn cols(&self) -> usize {
        self.cols
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    pub fn cursor(&self) -> (usize, usize) {
        (self.cursor_row, self.cursor_col)
    }

    pub fn cursor_visible(&self) -> bool {
        self.cursor_visible
    }

    pub fn alt_screen_active(&self) -> bool {
        self.alt_active
    }

    pub fn scrollback_len(&self) -> usize {
        self.scrollback.len()
    }

    pub fn active_grid(&self) -> &[Vec<Cell>] {
        if self.alt_active {
            &self.alternate
        } else {
            &self.primary
        }
    }

    fn active_grid_mut(&mut self) -> &mut Vec<Vec<Cell>> {
        if self.alt_active {
            &mut self.alternate
        } else {
            &mut self.primary
        }
    }

    pub fn cell(&self, row: usize, col: usize) -> Cell {
        self.active_grid()
            .get(row)
            .and_then(|r| r.get(col))
            .copied()
            .unwrap_or_default()
    }

    /// Returns the trimmed UTF-8 string of active screen row `row`.
    pub fn row_text(&self, row: usize) -> String {
        let Some(cells) = self.active_grid().get(row) else {
            return String::new();
        };
        let mut s = String::with_capacity(cells.len());
        for c in cells {
            s.push(c.ch);
        }
        let trimmed_len = s.trim_end_matches(' ').len();
        s.truncate(trimmed_len);
        s
    }

    /// Returns a visible viewport row honoring primary scrollback offset (`0` = live bottom).
    pub fn viewport_row(&self, row: usize, scroll_offset: usize) -> Option<&[Cell]> {
        if self.alt_active || scroll_offset == 0 {
            return self.active_grid().get(row).map(Vec::as_slice);
        }
        let total = self.scrollback.len() + self.primary.len();
        let off = scroll_offset.min(self.scrollback.len());
        let start = total.saturating_sub(self.rows + off);
        let idx = start + row;
        if idx < self.scrollback.len() {
            self.scrollback.get(idx).map(Vec::as_slice)
        } else {
            self.primary
                .get(idx - self.scrollback.len())
                .map(Vec::as_slice)
        }
    }

    /// Resizes both primary and alternate screen grids cleanly.
    pub fn resize(&mut self, cols: usize, rows: usize) {
        let cols = cols.clamp(16, 240);
        let rows = rows.clamp(4, 120);
        if cols == self.cols && rows == self.rows {
            return;
        }
        resize_grid(&mut self.primary, cols, rows);
        resize_grid(&mut self.alternate, cols, rows);
        self.cols = cols;
        self.rows = rows;
        self.scroll_top = 0;
        self.scroll_bottom = rows - 1;
        self.cursor_row = self.cursor_row.min(rows - 1);
        self.cursor_col = self.cursor_col.min(cols - 1);
    }

    /// Clears the active screen and resets cursor to `(0, 0)`.
    pub fn clear_all(&mut self) {
        let blank = Cell::blank(self.pen.fg, self.pen.bg);
        for row in self.active_grid_mut().iter_mut() {
            row.fill(blank);
        }
        self.cursor_row = 0;
        self.cursor_col = 0;
    }

    /// Feeds a UTF-8 string containing plain text and/or ANSI/VT100 escape sequences.
    pub fn feed_str(&mut self, s: &str) {
        self.feed_bytes(s.as_bytes());
    }

    /// Feeds raw bytes from a PTY slave or built-in command into the VT100 state machine.
    pub fn feed_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.feed_byte(b);
        }
    }

    fn feed_byte(&mut self, b: u8) {
        if self.utf8_expected > 0 {
            if (b & 0xC0) == 0x80 && self.utf8_len < 4 {
                self.utf8_buf[self.utf8_len] = b;
                self.utf8_len += 1;
                if self.utf8_len == self.utf8_expected {
                    let len = self.utf8_len;
                    self.utf8_len = 0;
                    self.utf8_expected = 0;
                    if let Ok(s) = core::str::from_utf8(&self.utf8_buf[..len])
                        && let Some(ch) = s.chars().next()
                    {
                        self.put_char(ch);
                    }
                }
                return;
            }
            self.utf8_len = 0;
            self.utf8_expected = 0;
        }

        match self.state {
            ParserState::Ground => match b {
                0x1B => self.state = ParserState::Escape,
                b'\r' => self.cursor_col = 0,
                b'\n' | 0x0B | 0x0C => self.line_feed(),
                0x08 => self.cursor_col = self.cursor_col.saturating_sub(1),
                b'\t' => {
                    let next = ((self.cursor_col / 8) + 1) * 8;
                    self.cursor_col = next.min(self.cols - 1);
                }
                0x07 => {} // BEL
                0x20..=0x7E => self.put_char(b as char),
                0xC2..=0xDF => {
                    self.utf8_buf[0] = b;
                    self.utf8_len = 1;
                    self.utf8_expected = 2;
                }
                0xE0..=0xEF => {
                    self.utf8_buf[0] = b;
                    self.utf8_len = 1;
                    self.utf8_expected = 3;
                }
                0xF0..=0xF4 => {
                    self.utf8_buf[0] = b;
                    self.utf8_len = 1;
                    self.utf8_expected = 4;
                }
                _ => {}
            },
            ParserState::Escape => match b {
                b'[' => {
                    self.state = ParserState::Csi;
                    self.csi_private = false;
                    self.csi_params.clear();
                    self.csi_cur = 0;
                    self.csi_has_digit = false;
                }
                b']' => self.state = ParserState::Osc,
                b'7' => {
                    self.saved_cursor = (self.cursor_row, self.cursor_col);
                    self.state = ParserState::Ground;
                }
                b'8' => {
                    self.cursor_row = self.saved_cursor.0.min(self.rows - 1);
                    self.cursor_col = self.saved_cursor.1.min(self.cols - 1);
                    self.state = ParserState::Ground;
                }
                b'M' => {
                    self.reverse_index();
                    self.state = ParserState::Ground;
                }
                b'c' => {
                    self.pen = Pen::default();
                    self.alt_active = false;
                    self.scroll_top = 0;
                    self.scroll_bottom = self.rows - 1;
                    self.clear_all();
                    self.state = ParserState::Ground;
                }
                _ => self.state = ParserState::Ground,
            },
            ParserState::Osc => match b {
                0x07 => self.state = ParserState::Ground,
                0x1B => self.state = ParserState::OscEsc,
                _ => {}
            },
            ParserState::OscEsc => {
                self.state = if b == b'\\' {
                    ParserState::Ground
                } else {
                    ParserState::Osc
                };
            }
            ParserState::Csi => match b {
                b'?' if self.csi_params.is_empty() && !self.csi_has_digit => {
                    self.csi_private = true;
                }
                b'0'..=b'9' => {
                    self.csi_cur = self
                        .csi_cur
                        .saturating_mul(10)
                        .saturating_add(u16::from(b - b'0'));
                    self.csi_has_digit = true;
                }
                b';' | b':' => {
                    if self.csi_params.len() < 16 {
                        self.csi_params
                            .push(if self.csi_has_digit { self.csi_cur } else { 0 });
                    }
                    self.csi_cur = 0;
                    self.csi_has_digit = false;
                }
                0x40..=0x7E => {
                    if (self.csi_has_digit || !self.csi_params.is_empty())
                        && self.csi_params.len() < 16
                    {
                        self.csi_params
                            .push(if self.csi_has_digit { self.csi_cur } else { 0 });
                    }
                    self.dispatch_csi(b);
                    self.state = ParserState::Ground;
                }
                _ => self.state = ParserState::Ground,
            },
        }
    }

    fn put_char(&mut self, ch: char) {
        if self.cursor_col >= self.cols {
            self.cursor_col = 0;
            self.line_feed();
        }
        let cell = Cell {
            ch,
            fg: self.pen.fg,
            bg: self.pen.bg,
            bold: self.pen.bold,
            reverse: self.pen.reverse,
            underline: self.pen.underline,
        };
        let row = self.cursor_row;
        let col = self.cursor_col;
        if let Some(slot) = self
            .active_grid_mut()
            .get_mut(row)
            .and_then(|r| r.get_mut(col))
        {
            *slot = cell;
        }
        self.cursor_col += 1;
    }

    fn line_feed(&mut self) {
        if self.cursor_row == self.scroll_bottom {
            self.scroll_up(1);
        } else if self.cursor_row + 1 < self.rows {
            self.cursor_row += 1;
        }
    }

    fn reverse_index(&mut self) {
        if self.cursor_row == self.scroll_top {
            self.scroll_down(1);
        } else {
            self.cursor_row = self.cursor_row.saturating_sub(1);
        }
    }

    fn scroll_up(&mut self, count: usize) {
        let top = self.scroll_top.min(self.rows - 1);
        let bot = self.scroll_bottom.min(self.rows - 1);
        if top > bot {
            return;
        }
        let blank = vec![Cell::blank(self.pen.fg, self.pen.bg); self.cols];
        for _ in 0..count.min(bot - top + 1) {
            let removed = self.active_grid_mut().remove(top);
            if !self.alt_active && top == 0 && bot == self.rows - 1 {
                self.scrollback.push(removed);
                if self.scrollback.len() > MAX_SCROLLBACK_ROWS {
                    let excess = self.scrollback.len() - MAX_SCROLLBACK_ROWS;
                    self.scrollback.drain(0..excess);
                }
            }
            self.active_grid_mut().insert(bot, blank.clone());
        }
    }

    fn scroll_down(&mut self, count: usize) {
        let top = self.scroll_top.min(self.rows - 1);
        let bot = self.scroll_bottom.min(self.rows - 1);
        if top > bot {
            return;
        }
        let blank = vec![Cell::blank(self.pen.fg, self.pen.bg); self.cols];
        for _ in 0..count.min(bot - top + 1) {
            self.active_grid_mut().remove(bot);
            self.active_grid_mut().insert(top, blank.clone());
        }
    }

    fn param_or(&self, idx: usize, default: usize) -> usize {
        self.csi_params
            .get(idx)
            .copied()
            .filter(|&v| v > 0)
            .map(usize::from)
            .unwrap_or(default)
    }

    fn dispatch_csi(&mut self, cmd: u8) {
        if self.csi_private {
            self.dispatch_private_csi(cmd);
            return;
        }
        match cmd {
            b'A' => {
                let n = self.param_or(0, 1);
                self.cursor_row = self.cursor_row.saturating_sub(n).max(self.scroll_top);
            }
            b'B' => {
                let n = self.param_or(0, 1);
                self.cursor_row = self.cursor_row.saturating_add(n).min(self.scroll_bottom);
            }
            b'C' => {
                let n = self.param_or(0, 1);
                self.cursor_col = self.cursor_col.saturating_add(n).min(self.cols - 1);
            }
            b'D' => {
                let n = self.param_or(0, 1);
                self.cursor_col = self.cursor_col.saturating_sub(n);
            }
            b'E' => {
                let n = self.param_or(0, 1);
                self.cursor_row = self.cursor_row.saturating_add(n).min(self.rows - 1);
                self.cursor_col = 0;
            }
            b'F' => {
                let n = self.param_or(0, 1);
                self.cursor_row = self.cursor_row.saturating_sub(n);
                self.cursor_col = 0;
            }
            b'G' => {
                let col = self.param_or(0, 1).saturating_sub(1);
                self.cursor_col = col.min(self.cols - 1);
            }
            b'H' | b'f' => {
                let row = self.param_or(0, 1).saturating_sub(1);
                let col = self.param_or(1, 1).saturating_sub(1);
                self.cursor_row = row.min(self.rows - 1);
                self.cursor_col = col.min(self.cols - 1);
            }
            b'J' => {
                let mode = self.csi_params.first().copied().unwrap_or(0);
                let blank = Cell::blank(self.pen.fg, self.pen.bg);
                let (cr, cc, cols) = (self.cursor_row, self.cursor_col.min(self.cols), self.cols);
                let grid = self.active_grid_mut();
                match mode {
                    0 => {
                        if let Some(r) = grid.get_mut(cr) {
                            for cell in r.iter_mut().skip(cc) {
                                *cell = blank;
                            }
                        }
                        for r in grid.iter_mut().skip(cr + 1) {
                            r.fill(blank);
                        }
                    }
                    1 => {
                        for r in grid.iter_mut().take(cr) {
                            r.fill(blank);
                        }
                        if let Some(r) = grid.get_mut(cr) {
                            for cell in r.iter_mut().take((cc + 1).min(cols)) {
                                *cell = blank;
                            }
                        }
                    }
                    2 | 3 => {
                        for r in grid.iter_mut() {
                            r.fill(blank);
                        }
                    }
                    _ => {}
                }
            }
            b'K' => {
                let mode = self.csi_params.first().copied().unwrap_or(0);
                let blank = Cell::blank(self.pen.fg, self.pen.bg);
                let (cr, cc, cols) = (self.cursor_row, self.cursor_col.min(self.cols), self.cols);
                if let Some(row) = self.active_grid_mut().get_mut(cr) {
                    match mode {
                        0 => {
                            for cell in row.iter_mut().skip(cc) {
                                *cell = blank;
                            }
                        }
                        1 => {
                            for cell in row.iter_mut().take((cc + 1).min(cols)) {
                                *cell = blank;
                            }
                        }
                        2 => row.fill(blank),
                        _ => {}
                    }
                }
            }
            b'L' => {
                let n = self.param_or(0, 1);
                if self.cursor_row >= self.scroll_top && self.cursor_row <= self.scroll_bottom {
                    let prev_top = self.scroll_top;
                    self.scroll_top = self.cursor_row;
                    self.scroll_down(n);
                    self.scroll_top = prev_top;
                }
            }
            b'M' => {
                let n = self.param_or(0, 1);
                if self.cursor_row >= self.scroll_top && self.cursor_row <= self.scroll_bottom {
                    let prev_top = self.scroll_top;
                    self.scroll_top = self.cursor_row;
                    self.scroll_up(n);
                    self.scroll_top = prev_top;
                }
            }
            b'S' => self.scroll_up(self.param_or(0, 1)),
            b'T' => self.scroll_down(self.param_or(0, 1)),
            b'r' => {
                let top = self.param_or(0, 1).saturating_sub(1);
                let bot = self
                    .param_or(1, self.rows)
                    .saturating_sub(1)
                    .min(self.rows - 1);
                if top < bot {
                    self.scroll_top = top;
                    self.scroll_bottom = bot;
                } else {
                    self.scroll_top = 0;
                    self.scroll_bottom = self.rows - 1;
                }
                self.cursor_row = 0;
                self.cursor_col = 0;
            }
            b's' => self.saved_cursor = (self.cursor_row, self.cursor_col),
            b'u' => {
                self.cursor_row = self.saved_cursor.0.min(self.rows - 1);
                self.cursor_col = self.saved_cursor.1.min(self.cols - 1);
            }
            b'm' => self.apply_sgr(),
            _ => {}
        }
    }

    fn dispatch_private_csi(&mut self, cmd: u8) {
        let enable = match cmd {
            b'h' => true,
            b'l' => false,
            _ => return,
        };
        for &p in &self.csi_params.clone() {
            match p {
                25 => self.cursor_visible = enable,
                47 | 1047 | 1049 => {
                    if enable && !self.alt_active {
                        self.saved_primary_cursor = (self.cursor_row, self.cursor_col);
                        self.saved_primary_pen = self.pen;
                        self.alt_active = true;
                        self.scroll_top = 0;
                        self.scroll_bottom = self.rows - 1;
                        let blank = Cell::blank(DEFAULT_FG, DEFAULT_BG);
                        for r in self.alternate.iter_mut() {
                            r.fill(blank);
                        }
                        self.cursor_row = 0;
                        self.cursor_col = 0;
                    } else if !enable && self.alt_active {
                        self.alt_active = false;
                        self.scroll_top = 0;
                        self.scroll_bottom = self.rows - 1;
                        self.cursor_row = self.saved_primary_cursor.0.min(self.rows - 1);
                        self.cursor_col = self.saved_primary_cursor.1.min(self.cols - 1);
                        self.pen = self.saved_primary_pen;
                    }
                }
                _ => {}
            }
        }
    }

    fn apply_sgr(&mut self) {
        if self.csi_params.is_empty() {
            self.pen = Pen::default();
            return;
        }
        let params = self.csi_params.clone();
        let mut i = 0usize;
        while i < params.len() {
            match params[i] {
                0 => self.pen = Pen::default(),
                1 => self.pen.bold = true,
                4 => self.pen.underline = true,
                7 => self.pen.reverse = true,
                22 => self.pen.bold = false,
                24 => self.pen.underline = false,
                27 => self.pen.reverse = false,
                30..=37 => self.pen.fg = ANSI_16[(params[i] - 30) as usize],
                39 => self.pen.fg = DEFAULT_FG,
                40..=47 => self.pen.bg = ANSI_16[(params[i] - 40) as usize],
                49 => self.pen.bg = DEFAULT_BG,
                90..=97 => self.pen.fg = ANSI_16[(params[i] - 90 + 8) as usize],
                100..=107 => self.pen.bg = ANSI_16[(params[i] - 100 + 8) as usize],
                38 | 48 => {
                    let is_fg = params[i] == 38;
                    if let Some(&mode) = params.get(i + 1) {
                        if mode == 5
                            && let Some(&idx) = params.get(i + 2)
                        {
                            let c = xterm_256_color((idx & 0xFF) as u8);
                            if is_fg {
                                self.pen.fg = c;
                            } else {
                                self.pen.bg = c;
                            }
                            i += 2;
                        } else if mode == 2
                            && let (Some(&r), Some(&g), Some(&b)) =
                                (params.get(i + 2), params.get(i + 3), params.get(i + 4))
                        {
                            let c = 0xFF00_0000
                                | (u32::from((r & 0xFF) as u8) << 16)
                                | (u32::from((g & 0xFF) as u8) << 8)
                                | u32::from((b & 0xFF) as u8);
                            if is_fg {
                                self.pen.fg = c;
                            } else {
                                self.pen.bg = c;
                            }
                            i += 4;
                        }
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
}

fn blank_grid(cols: usize, rows: usize) -> Vec<Vec<Cell>> {
    vec![vec![Cell::default(); cols]; rows]
}

fn resize_grid(grid: &mut Vec<Vec<Cell>>, cols: usize, rows: usize) {
    for row in grid.iter_mut() {
        row.resize(cols, Cell::default());
    }
    grid.resize_with(rows, || vec![Cell::default(); cols]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_16_256_and_truecolor_sgr_with_reverse_and_reset() {
        let mut vt = Vt100Screen::new(40, 10);
        vt.feed_str("\x1b[1;31mR\x1b[38;5;208mO\x1b[38;2;12;34;56;48;2;99;88;77mT\x1b[7mV\x1b[0mN");
        let c0 = vt.cell(0, 0);
        assert_eq!(c0.ch, 'R');
        assert_eq!(c0.fg, ANSI_16[1]);
        assert!(c0.bold);

        let c1 = vt.cell(0, 1);
        assert_eq!(c1.ch, 'O');
        assert_eq!(c1.fg, xterm_256_color(208));

        let c2 = vt.cell(0, 2);
        assert_eq!(c2.ch, 'T');
        assert_eq!(c2.fg, 0xFF0C_2238);
        assert_eq!(c2.bg, 0xFF63_584D);

        let c3 = vt.cell(0, 3);
        assert_eq!(c3.ch, 'V');
        assert_eq!(c3.resolved_colors(), (0xFF63_584D, 0xFF0C_2238));

        let c4 = vt.cell(0, 4);
        assert_eq!(c4.ch, 'N');
        assert_eq!(c4.fg, DEFAULT_FG);
        assert_eq!(c4.bg, DEFAULT_BG);
        assert!(!c4.bold && !c4.reverse);
    }

    #[test]
    fn alternate_screen_preserves_and_restores_primary_buffer_and_cursor() {
        let mut vt = Vt100Screen::new(40, 8);
        vt.feed_str("primary-line\r\nsecond");
        assert_eq!(vt.cursor(), (1, 6));
        assert!(!vt.alt_screen_active());

        vt.feed_str("\x1b[?1049h\x1b[2J\x1b[1;1H\x1b[7mRusticEdit\x1b[0m");
        assert!(vt.alt_screen_active());
        assert_eq!(vt.row_text(0), "RusticEdit");
        assert_eq!(vt.row_text(1), "");

        vt.feed_str("\x1b[?1049l");
        assert!(!vt.alt_screen_active());
        assert_eq!(vt.row_text(0), "primary-line");
        assert_eq!(vt.row_text(1), "second");
        assert_eq!(vt.cursor(), (1, 6));
    }

    #[test]
    fn scroll_region_and_erase_and_resize_work_cleanly() {
        let mut vt = Vt100Screen::new(32, 6);
        vt.feed_str("HEADER\r\nL1\r\nL2\r\nL3\r\nL4\r\nFOOTER");
        // Set scroll region rows 2..=5 (1-indexed) and scroll up 1 inside region.
        vt.feed_str("\x1b[2;5r\x1b[5;1H\nL5");
        assert_eq!(vt.row_text(0), "HEADER");
        assert_eq!(vt.row_text(1), "L2");
        assert_eq!(vt.row_text(4), "L5");
        assert_eq!(vt.row_text(5), "FOOTER");

        // Erase from col 2 to end of line on row 0.
        vt.feed_str("\x1b[1;3H\x1b[K");
        assert_eq!(vt.row_text(0), "HE");

        // Resize preserves contents and updates bounds.
        vt.resize(48, 12);
        assert_eq!((vt.cols(), vt.rows()), (48, 12));
        assert_eq!(vt.row_text(0), "HE");
    }
}
