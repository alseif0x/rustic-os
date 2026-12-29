// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` BiDi/RTL direction detection, visual line
//! reordering with embedded LTR preservation and paired-delimiter mirroring, logical-to-visual
//! index mapping for hit-testing/cursor movement, and deterministic 8x16 Arabic/Hebrew glyphs
//! (`#271`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::GLYPH_WIDTH;

/// Base or resolved text flow direction for paragraph/line layout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TextDirection {
    /// Left-to-right flow (Latin, Greek, Cyrillic, CJK, numbers, code).
    #[default]
    Ltr = 0,
    /// Right-to-left flow (Arabic, Hebrew, Syriac, Thaana).
    Rtl = 1,
    /// Automatically detect base paragraph direction from the first strong character.
    Auto = 2,
}

impl TextDirection {
    /// Canonical lowercase direction identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ltr => "ltr",
            Self::Rtl => "rtl",
            Self::Auto => "auto",
        }
    }

    /// Returns `true` when explicitly right-to-left.
    pub const fn is_rtl(self) -> bool {
        matches!(self, Self::Rtl)
    }
}

/// One contiguous visual run in left-to-right display order produced by [`reorder_bidi_line`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BidiRun {
    pub logical_start: usize,
    pub logical_end: usize,
    pub visual_start: usize,
    pub visual_end: usize,
    pub direction: TextDirection,
    pub is_embedded_ltr: bool,
}

/// Visual layout and bidirectional index maps for one logical text line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BidiLayout {
    pub base_direction: TextDirection,
    pub logical_len: usize,
    pub visual: String,
    pub logical_to_visual: Vec<usize>,
    pub visual_to_logical: Vec<usize>,
    pub runs: Vec<BidiRun>,
    pub mirrored_delimiters: usize,
}

impl BidiLayout {
    /// Maps a logical character index to its visual cell column index.
    pub fn visual_index_for_logical(&self, logical_idx: usize) -> Option<usize> {
        self.logical_to_visual.get(logical_idx).copied()
    }

    /// Maps a visual cell column index back to its logical character index.
    pub fn logical_index_for_visual(&self, visual_idx: usize) -> Option<usize> {
        self.visual_to_logical.get(visual_idx).copied()
    }

    /// Hit-tests horizontal pixel coordinate `px_x` and returns its logical character index.
    pub fn hit_test_x(&self, px_x: i32, origin_x: i32, cell_width: u32) -> Option<usize> {
        if self.logical_len == 0 || cell_width == 0 || px_x < origin_x {
            return None;
        }
        let vis_col = (px_x.saturating_sub(origin_x) as u32 / cell_width) as usize;
        self.logical_index_for_visual(vis_col)
    }

    /// Returns the pixel X coordinate of the cell for `logical_idx`.
    pub fn cursor_x_for_logical(&self, logical_idx: usize, origin_x: i32, cell_width: u32) -> i32 {
        let cell = cell_width.max(1);
        if logical_idx >= self.logical_len {
            let end_col = if self.base_direction.is_rtl() {
                0
            } else {
                self.logical_len as u32
            };
            return origin_x.saturating_add_unsigned(end_col.saturating_mul(cell));
        }
        let vis = self.logical_to_visual[logical_idx] as u32;
        origin_x.saturating_add_unsigned(vis.saturating_mul(cell))
    }

    /// Returns rendered pixel width using the fixed 8px bitmap cell width.
    pub fn pixel_width(&self) -> u32 {
        (self.logical_len as u32).saturating_mul(GLYPH_WIDTH)
    }
}

/// Returns `true` for strong right-to-left script codepoints (Hebrew, Arabic, Syriac, Thaana,
/// Arabic Presentation Forms, and Right-to-Left Mark `U+200F`).
pub const fn is_rtl_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x0590..=0x05FF
            | 0x0600..=0x06FF
            | 0x0700..=0x07BF
            | 0x08A0..=0x08FF
            | 0x200F
            | 0xFB1D..=0xFDFF
            | 0xFE70..=0xFEFF
    )
}

/// Returns `true` for strong left-to-right letters (ASCII, Latin, Greek, Cyrillic, CJK, LRM).
pub const fn is_ltr_strong_char(ch: char) -> bool {
    ch.is_ascii_alphabetic()
        || matches!(
            ch as u32,
            0x00C0..=0x024F
                | 0x0370..=0x052F
                | 0x200E
                | 0x3040..=0x30FF
                | 0x3400..=0x4DBF
                | 0x4E00..=0x9FFF
        )
}

/// Returns `true` for ASCII or Arabic-Indic decimal digits.
pub const fn is_bidi_digit(ch: char) -> bool {
    ch.is_ascii_digit() || matches!(ch as u32, 0x0660..=0x0669 | 0x06F0..=0x06F9)
}

/// Mirrors paired delimiters in RTL visual context per UAX #9 rule L4.
pub const fn mirror_bidi_delimiter(ch: char) -> Option<char> {
    match ch {
        '(' => Some(')'),
        ')' => Some('('),
        '[' => Some(']'),
        ']' => Some('['),
        '{' => Some('}'),
        '}' => Some('{'),
        '<' => Some('>'),
        '>' => Some('<'),
        '\u{00AB}' => Some('\u{00BB}'),
        '\u{00BB}' => Some('\u{00AB}'),
        _ => None,
    }
}

/// Detects base paragraph direction from the first strong directional character in `text`.
pub fn detect_text_direction(text: &str) -> TextDirection {
    for ch in text.chars() {
        if is_rtl_char(ch) {
            return TextDirection::Rtl;
        }
        if is_ltr_strong_char(ch) {
            return TextDirection::Ltr;
        }
    }
    TextDirection::Ltr
}

/// Resolves `requested` against `text`, replacing [`TextDirection::Auto`] via detection.
pub fn resolve_text_direction(requested: TextDirection, text: &str) -> TextDirection {
    match requested {
        TextDirection::Auto => detect_text_direction(text),
        explicit => explicit,
    }
}

/// Reorders a single logical line into visual display order, preserving embedded LTR tokens
/// (numbers, ASCII IDs, `{placeholders}`, `%s`, URLs, inline code `` `cmd` ``), mirroring paired
/// brackets in RTL runs, and returning bijective logical<->visual index maps.
pub fn reorder_bidi_line(line: &str, base: TextDirection) -> BidiLayout {
    let chars: Vec<char> = line.chars().collect();
    let n = chars.len();
    let base_direction = resolve_text_direction(base, line);
    if n == 0 {
        return BidiLayout {
            base_direction,
            logical_len: 0,
            visual: String::new(),
            logical_to_visual: Vec::new(),
            visual_to_logical: Vec::new(),
            runs: Vec::new(),
            mirrored_delimiters: 0,
        };
    }

    let protected_ltr = mark_embedded_ltr_spans(&chars);
    let mut dir = vec![None::<TextDirection>; n];
    for i in 0..n {
        if protected_ltr[i] || is_bidi_digit(chars[i]) || is_ltr_strong_char(chars[i]) {
            dir[i] = Some(TextDirection::Ltr);
        } else if is_rtl_char(chars[i]) {
            dir[i] = Some(TextDirection::Rtl);
        }
    }

    resolve_paired_brackets(&chars, &protected_ltr, &mut dir, base_direction);

    let mut i = 0;
    while i < n {
        if dir[i].is_some() {
            i += 1;
            continue;
        }
        let start = i;
        while i < n && dir[i].is_none() {
            i += 1;
        }
        let prev_dir = start.checked_sub(1).and_then(|p| dir[p]);
        let next_dir = dir.get(i).copied().flatten();
        let chosen = match (prev_dir, next_dir) {
            (Some(a), Some(b)) if a == b => a,
            _ => base_direction,
        };
        dir[start..i].fill(Some(chosen));
    }

    let mut logical_runs: Vec<(usize, usize, TextDirection, bool)> = Vec::new();
    let mut run_start = 0;
    while run_start < n {
        let rdir = dir[run_start].unwrap_or(base_direction);
        let mut run_end = run_start + 1;
        let mut has_embedded = protected_ltr[run_start];
        while run_end < n && dir[run_end].unwrap_or(base_direction) == rdir {
            has_embedded |= protected_ltr[run_end];
            run_end += 1;
        }
        logical_runs.push((
            run_start,
            run_end,
            rdir,
            base_direction.is_rtl() && !rdir.is_rtl() && has_embedded,
        ));
        run_start = run_end;
    }

    if base_direction.is_rtl() {
        logical_runs.reverse();
    }

    let mut visual = String::with_capacity(line.len());
    let mut logical_to_visual = vec![0usize; n];
    let mut visual_to_logical = Vec::with_capacity(n);
    let mut runs = Vec::with_capacity(logical_runs.len());
    let mut mirrored_delimiters = 0usize;

    for (l_start, l_end, rdir, is_embedded_ltr) in logical_runs {
        let v_start = visual_to_logical.len();
        if rdir.is_rtl() {
            for l_idx in (l_start..l_end).rev() {
                let raw = chars[l_idx];
                let out_ch = if !protected_ltr[l_idx] {
                    if let Some(m) = mirror_bidi_delimiter(raw) {
                        mirrored_delimiters += 1;
                        m
                    } else {
                        raw
                    }
                } else {
                    raw
                };
                logical_to_visual[l_idx] = visual_to_logical.len();
                visual_to_logical.push(l_idx);
                visual.push(out_ch);
            }
        } else {
            for (l_idx, &ch) in chars.iter().enumerate().take(l_end).skip(l_start) {
                logical_to_visual[l_idx] = visual_to_logical.len();
                visual_to_logical.push(l_idx);
                visual.push(ch);
            }
        }
        runs.push(BidiRun {
            logical_start: l_start,
            logical_end: l_end,
            visual_start: v_start,
            visual_end: visual_to_logical.len(),
            direction: rdir,
            is_embedded_ltr,
        });
    }

    BidiLayout {
        base_direction,
        logical_len: n,
        visual,
        logical_to_visual,
        visual_to_logical,
        runs,
        mirrored_delimiters,
    }
}

/// Reorders multi-line text line by line, returning one [`BidiLayout`] per line.
pub fn reorder_bidi_text(text: &str, base: TextDirection) -> Vec<BidiLayout> {
    if text.is_empty() {
        return Vec::new();
    }
    text.split('\n')
        .map(|line| reorder_bidi_line(line.trim_end_matches('\r'), base))
        .collect()
}

fn opening_for_closing(ch: char) -> Option<char> {
    match ch {
        ')' => Some('('),
        ']' => Some('['),
        '}' => Some('{'),
        '>' => Some('<'),
        '\u{00BB}' => Some('\u{00AB}'),
        _ => None,
    }
}

fn resolve_paired_brackets(
    chars: &[char],
    protected_ltr: &[bool],
    dir: &mut [Option<TextDirection>],
    base_direction: TextDirection,
) {
    let mut stack: Vec<(usize, char)> = Vec::new();
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    for (idx, &ch) in chars.iter().enumerate() {
        if protected_ltr[idx] || dir[idx].is_some() {
            continue;
        }
        if matches!(ch, '(' | '[' | '{' | '<' | '\u{00AB}') {
            stack.push((idx, ch));
        } else if let Some(exp) = opening_for_closing(ch)
            && let Some(pos) = stack.iter().rposition(|&(_, open)| open == exp)
        {
            let (open_idx, _) = stack.remove(pos);
            stack.truncate(pos);
            pairs.push((open_idx, idx));
        }
    }
    pairs.sort_by_key(|&(open_idx, _)| open_idx);

    for (open_idx, close_idx) in pairs {
        let mut has_base = false;
        let mut has_opp = false;
        for &slot in &dir[open_idx + 1..close_idx] {
            if let Some(d) = slot {
                if d == base_direction {
                    has_base = true;
                } else {
                    has_opp = true;
                }
            }
        }
        let chosen = if has_base || !has_opp {
            base_direction
        } else {
            let prev_strong = dir[..open_idx].iter().rev().flatten().copied().next();
            if prev_strong.is_some_and(|d| d != base_direction) {
                if base_direction.is_rtl() {
                    TextDirection::Ltr
                } else {
                    TextDirection::Rtl
                }
            } else {
                base_direction
            }
        };
        dir[open_idx] = Some(chosen);
        dir[close_idx] = Some(chosen);
    }
}

fn mark_embedded_ltr_spans(chars: &[char]) -> Vec<bool> {
    let n = chars.len();
    let mut marked = vec![false; n];
    let mut i = 0;

    while i < n {
        if chars[i] == '`'
            && let Some(rel) = chars[i + 1..].iter().position(|&c| c == '`')
        {
            let end = i + rel + 2;
            marked[i..end].fill(true);
            i = end;
        } else if i + 3 < n
            && chars[i] == '{'
            && chars[i + 1] == '{'
            && let Some(end) = scan_brace_placeholder(chars, i, true)
        {
            marked[i..end].fill(true);
            i = end;
        } else if chars[i] == '{'
            && let Some(end) = scan_brace_placeholder(chars, i, false)
        {
            marked[i..end].fill(true);
            i = end;
        } else if chars[i] == '%'
            && let Some(end) = scan_printf_placeholder(chars, i)
        {
            marked[i..end].fill(true);
            i = end;
        } else if (matches_ascii_prefix(chars, i, "https://")
            || matches_ascii_prefix(chars, i, "http://"))
            && let Some(end) = scan_url_span(chars, i)
        {
            marked[i..end].fill(true);
            i = end;
        } else if is_ltr_token_start(chars, i) {
            let end = scan_ltr_token(chars, i);
            if end > i {
                marked[i..end].fill(true);
                i = end;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    marked
}

fn scan_brace_placeholder(chars: &[char], start: usize, double: bool) -> Option<usize> {
    let step = if double { 2 } else { 1 };
    let mut j = start + step;
    let body_start = j;
    while j + step <= chars.len() {
        let closed = if double {
            chars[j] == '}' && chars[j + 1] == '}'
        } else {
            chars[j] == '}'
        };
        if closed {
            return (j > body_start).then_some(j + step);
        }
        if !(chars[j].is_ascii_alphanumeric() || matches!(chars[j], '_' | '-' | '.' | ':')) {
            return None;
        }
        j += 1;
    }
    None
}

fn scan_printf_placeholder(chars: &[char], start: usize) -> Option<usize> {
    let mut j = start + 1;
    while j < chars.len()
        && (chars[j].is_ascii_digit() || matches!(chars[j], '.' | '$' | '+' | '-'))
    {
        j += 1;
    }
    (j < chars.len()
        && matches!(
            chars[j],
            's' | 'd' | 'u' | 'f' | 'x' | 'X' | 'i' | 'c' | 'p'
        ))
    .then_some(j + 1)
}

fn matches_ascii_prefix(chars: &[char], start: usize, prefix: &str) -> bool {
    start + prefix.len() <= chars.len()
        && prefix
            .chars()
            .enumerate()
            .all(|(idx, exp)| chars[start + idx].eq_ignore_ascii_case(&exp))
}

fn scan_url_span(chars: &[char], start: usize) -> Option<usize> {
    let mut j = start;
    while j < chars.len()
        && !chars[j].is_whitespace()
        && !matches!(chars[j], ')' | ']' | '}' | '>' | '"' | '\'')
    {
        j += 1;
    }
    while j > start && matches!(chars[j - 1], '.' | ',' | ';' | ':' | '!' | '?') {
        j -= 1;
    }
    (j > start + 7).then_some(j)
}

fn is_ltr_token_start(chars: &[char], idx: usize) -> bool {
    let ch = chars[idx];
    ch.is_ascii_alphanumeric()
        || is_bidi_digit(ch)
        || (matches!(ch, '+' | '-' | '$' | '/')
            && chars
                .get(idx + 1)
                .is_some_and(|&n| n.is_ascii_alphanumeric() || is_bidi_digit(n)))
}

fn scan_ltr_token(chars: &[char], start: usize) -> usize {
    let mut j = start;
    while j < chars.len() {
        let ch = chars[j];
        let is_inner_sep = matches!(ch, '.' | ',' | ':' | '/' | '@')
            && chars
                .get(j + 1)
                .is_some_and(|&n| n.is_ascii_alphanumeric() || is_bidi_digit(n));
        if ch.is_ascii_alphanumeric()
            || is_bidi_digit(ch)
            || matches!(ch, '_' | '-')
            || is_inner_sep
        {
            j += 1;
        } else if ch == '%'
            && j > start
            && (chars[j - 1].is_ascii_digit() || is_bidi_digit(chars[j - 1]))
        {
            j += 1;
            break;
        } else {
            break;
        }
    }
    while j > start && matches!(chars[j - 1], '-' | ':' | '.' | ',') {
        j -= 1;
    }
    j
}

const fn g(hi: u64, lo: u64) -> [u8; 16] {
    let a = hi.to_be_bytes();
    let b = lo.to_be_bytes();
    [
        a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], b[0], b[1], b[2], b[3], b[4], b[5], b[6],
        b[7],
    ]
}

/// Looks up an explicit 8x16 bitmap glyph or synthesizes a deterministic non-empty bitmap for
/// Hebrew, Arabic, Presentation Forms, and BiDi directional marks (`replaced_count == 0`).
pub(super) const fn lookup_rtl_glyph(ch: char) -> Option<[u8; 16]> {
    if let Some(rows) = lookup_explicit_hebrew(ch) {
        return Some(rows);
    }
    if let Some(rows) = lookup_explicit_arabic(ch) {
        return Some(rows);
    }
    let cp = ch as u32;
    if matches!(cp, 0x200E | 0x200F | 0x0591..=0x05C7 | 0x064B..=0x065F | 0x0670) {
        return Some(g(0x0000_0000_0000_0000, 0x0000_0000_0018_0000));
    }
    if matches!(cp, 0x05D0..=0x05F4) {
        let mid = 0x42 | (((cp - 0x05D0) as u8 & 0x0F) << 2);
        return Some([
            0, 0, 0, 0x7E, 0x06, mid, 0x46, 0x46, mid, 0x06, 0x06, 0x7E, 0, 0, 0, 0,
        ]);
    }
    if matches!(
        cp,
        0x0600..=0x06FF | 0x0750..=0x077F | 0x08A0..=0x08FF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFF
    ) {
        let mix = ((cp ^ (cp >> 4)) & 0x3F) as u8;
        let body = 0x42 | ((mix & 0x0F) << 1);
        let dot = if (mix & 0x10) != 0 { 0x18 } else { 0x00 };
        return Some([
            0, 0, dot, 0, 0, 0x3C, body, 0x42, body, 0x3C, 0, 0, 0, 0, 0, 0,
        ]);
    }
    None
}

const fn lookup_explicit_hebrew(ch: char) -> Option<[u8; 16]> {
    Some(match ch {
        '\u{05D0}' => g(0x0000_0062_6438_1C1E, 0x3666_6662_0000_0000),
        '\u{05D1}' => g(0x0000_007C_0606_0606, 0x0606_067F_0000_0000),
        '\u{05D2}' => g(0x0000_003C_0C0C_0C0C, 0x1C34_6464_0000_0000),
        '\u{05D3}' => g(0x0000_007E_0C0C_0C0C, 0x0C0C_0C0C_0000_0000),
        '\u{05D4}' => g(0x0000_007E_0606_6666, 0x6666_6666_0000_0000),
        '\u{05D5}' => g(0x0000_0038_1818_1818, 0x1818_1818_0000_0000),
        '\u{05D6}' => g(0x0000_007E_1818_1818, 0x1818_1818_0000_0000),
        '\u{05D7}' => g(0x0000_007E_6666_6666, 0x6666_6666_0000_0000),
        '\u{05D8}' => g(0x0000_0066_6666_6666, 0x6666_663C_0000_0000),
        '\u{05D9}' => g(0x0000_0038_1818_1800, 0x0000_0000_0000_0000),
        '\u{05DA}' => g(0x0000_007C_0606_0606, 0x0606_0606_0606_0000),
        '\u{05DB}' => g(0x0000_007C_0606_0606, 0x0606_067C_0000_0000),
        '\u{05DC}' => g(0x0060_607C_0606_060C, 0x1830_3030_0000_0000),
        '\u{05DD}' => g(0x0000_007E_6666_6666, 0x6666_667E_0000_0000),
        '\u{05DE}' => g(0x0000_006E_3666_6666, 0x6666_666E_0000_0000),
        '\u{05DF}' => g(0x0000_0030_1818_1818, 0x1818_1818_1818_0000),
        '\u{05E0}' => g(0x0000_0038_1818_1818, 0x1818_1878_0000_0000),
        '\u{05E1}' => g(0x0000_007E_6666_6666, 0x6666_3C18_0000_0000),
        '\u{05E2}' => g(0x0000_0066_6666_6636, 0x1E0E_3C70_0000_0000),
        '\u{05E3}' => g(0x0000_007C_6666_7606, 0x0606_0606_0606_0000),
        '\u{05E4}' => g(0x0000_007C_6666_7606, 0x0606_067C_0000_0000),
        '\u{05E5}' => g(0x0000_0066_663C_1818, 0x1818_1818_1818_0000),
        '\u{05E6}' => g(0x0000_0066_663C_1818, 0x0C0C_0C7C_0000_0000),
        '\u{05E7}' => g(0x0000_007E_0606_6666, 0x6660_6060_6060_0000),
        '\u{05E8}' => g(0x0000_007C_0606_0606, 0x0606_0606_0000_0000),
        '\u{05E9}' => g(0x0000_0066_6676_7E6E, 0x6666_3C18_0000_0000),
        '\u{05EA}' => g(0x0000_003E_3636_3636, 0x3636_3676_0000_0000),
        _ => return None,
    })
}

const fn lookup_explicit_arabic(ch: char) -> Option<[u8; 16]> {
    Some(match ch {
        '\u{0627}' => g(0x0000_1818_1818_1818, 0x1818_1818_0000_0000),
        '\u{0623}' => g(0x1C08_1818_1818_1818, 0x1818_1818_0000_0000),
        '\u{0625}' => g(0x0000_1818_1818_1818, 0x1818_1800_1C08_0000),
        '\u{0622}' => g(0x366C_1818_1818_1818, 0x1818_1818_0000_0000),
        '\u{0628}' => g(0x0000_0000_0000_4242, 0x423C_0018_0000_0000),
        '\u{062A}' => g(0x0000_0024_0000_4242, 0x423C_0000_0000_0000),
        '\u{062B}' => g(0x0000_1824_0000_4242, 0x423C_0000_0000_0000),
        '\u{0629}' => g(0x0000_2400_3C42_4242, 0x3C00_0000_0000_0000),
        '\u{062C}' => g(0x0000_0000_7C08_1830, 0x6860_3E00_0000_0000),
        '\u{062D}' => g(0x0000_0000_7C08_1830, 0x6060_3E00_0000_0000),
        '\u{062E}' => g(0x0000_1800_7C08_1830, 0x6060_3E00_0000_0000),
        '\u{062F}' => g(0x0000_0000_0018_0C06, 0x067E_0000_0000_0000),
        '\u{0630}' => g(0x0000_1800_0018_0C06, 0x067E_0000_0000_0000),
        '\u{0631}' => g(0x0000_0000_0000_0C0C, 0x0C18_3060_0000_0000),
        '\u{0632}' => g(0x0000_000C_0000_0C0C, 0x0C18_3060_0000_0000),
        '\u{0633}' => g(0x0000_0000_0000_5555, 0x7F42_3C00_0000_0000),
        '\u{0634}' => g(0x0000_1824_0000_5555, 0x7F42_3C00_0000_0000),
        '\u{0635}' => g(0x0000_0000_001C_2242, 0x7E42_3C00_0000_0000),
        '\u{0636}' => g(0x0000_1800_001C_2242, 0x7E42_3C00_0000_0000),
        '\u{0637}' => g(0x0000_1010_101C_1212, 0x7E00_0000_0000_0000),
        '\u{0638}' => g(0x0004_1010_101C_1212, 0x7E00_0000_0000_0000),
        '\u{0639}' => g(0x0000_0000_3C60_3E60, 0x6060_3E00_0000_0000),
        '\u{063A}' => g(0x0000_1800_3C60_3E60, 0x6060_3E00_0000_0000),
        '\u{0641}' => g(0x0000_0C00_1E12_1E42, 0x423C_0000_0000_0000),
        '\u{0642}' => g(0x0000_2400_1E12_1E42, 0x4242_3C00_0000_0000),
        '\u{0643}' => g(0x0000_0606_0616_2616, 0x463C_0000_0000_0000),
        '\u{0644}' => g(0x0000_0C0C_0C0C_0C4C, 0x4C38_0000_0000_0000),
        '\u{0645}' => g(0x0000_0000_003C_6666, 0x7C60_6060_0000_0000),
        '\u{0646}' => g(0x0000_0000_0018_4242, 0x4242_3C00_0000_0000),
        '\u{0647}' => g(0x0000_0000_3C42_5A42, 0x3C00_0000_0000_0000),
        '\u{0648}' => g(0x0000_0000_1C24_1C0C, 0x1830_6000_0000_0000),
        '\u{064A}' => g(0x0000_0000_001C_201C, 0x423C_0024_0000_0000),
        '\u{0649}' => g(0x0000_0000_001C_201C, 0x423C_0000_0000_0000),
        '\u{060C}' => g(0x0000_0000_0000_0000, 0x1830_3018_0000_0000),
        '\u{061B}' => g(0x0000_0000_1830_1800, 0x0018_1800_0000_0000),
        '\u{061F}' => g(0x0000_003C_4240_3018, 0x1800_1818_0000_0000),
        _ => return None,
    })
}
