//! A terminal's emulator, with no display (Am. 11 22.3–22.5): fed every byte the bridge reads from the
//! terminal, in log order and at every size the log records; it answers the program's questions, and
//! writes the screen as VT bytes that rebuild it in a fresh terminal.
//!
//! **Two parts, split by whether a piece of state moves a cell.** `avt` (asciinema's virtual terminal)
//! is the screen: everything that decides where a byte lands — the scroll region, tab stops, charsets,
//! the insert, wraparound and origin modes, the normal buffer beneath the alternate — is its own, and
//! its `dump` rebuilds all of it. What moves no cell and `avt` does not keep — the program's questions,
//! the mouse modes, the keypad mode, the title — is read beside it from the same bytes by `vte`'s
//! parser ([`Side`]). A tracker beside an emulator could not fix where a cell lands, so nothing that
//! does is tracked there.
//!
//! ⛔ **The screen's bytes are portable VT, never one emulator's dialect** (22.4: *"in a fresh
//! terminal"*). `avt`'s dump places each cursor with DECRSPS, a VT510 restore that xterm.js and most
//! emulators drop, as C1 bytes; [`portable`] rewrites each into DECOM, CUP and, for a cursor waiting to
//! wrap, the last cell printed again. The rows check it against a second emulator, never against `avt`
//! alone, which would read its own dialect back. ⛔ **And from a named set** (Am. 12 23.1): every control
//! function in the bytes is one of [23.1's](self#the-named-set), checked by a row that reads them back.
//!
//! ⛔ **An erase shows the background alone** (23.2): `avt` erases, scrolls a line in and makes a buffer
//! with the whole pen, where the terminals that read a screen use its background. A second `avt`
//! ([`Emulator::fills`]) is fed the same functions with a pen of nothing but the background and no
//! printed blank, so a cell blank in both was filled, never printed, and that one holds the pen the floor
//! fills it with; the screen paints those cells again in it ([`repaint`]). `avt`'s own reading, never a
//! copy of its rules beside it, says which cells were filled.
//!
//! # The named set
//!
//! [`crate::named_set`]'s, which reads a screen back knowing only the set: text in UTF-8; C0 CR, LF, SI,
//! SO; `ESC` SCS, HTS, DECSC, DECKPAM; `CSI` CUP, DECSTBM, SGR (`;`), SM/RM 4 and 20 (Am. 13 24.2), TBC,
//! REP, DECSET/DECRST 1, 6, 7, 25, 1049, 2004 and the mouse modes; `OSC 2` ended by `ESC \`. A character
//! or sequence a read cut ends the bytes (24.1), so the log's next bytes complete it.

use std::collections::BTreeSet;

use avt::ansi::{Function, SgrOp};
use avt::{Cell, Color, Pen, Screen, ScreenKind, Terminal};
use vte::{Params, Perform};

/// The mouse modes (22.5 `mouse`): reporting (X10, normal, highlight, button, any) and encoding
/// (UTF-8, SGR, urxvt, SGR pixels), each a DEC private mode set and reset on its own.
const MOUSE_MODES: [u16; 9] = [9, 1000, 1001, 1002, 1003, 1005, 1006, 1015, 1016];

/// DECNKM: the keypad mode as a DEC private mode, the same state `ESC =` and `ESC >` set.
const KEYPAD_MODE: u16 = 66;

/// 22.3's questions, at least.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Query {
    /// `CSI c`: primary device attributes.
    Primary,
    /// `CSI > c`: secondary device attributes.
    Secondary,
    /// `CSI 5 n`: the status report.
    Status,
    /// `CSI 6 n`: the cursor position report.
    Cursor,
}

/// What this emulator answers to `CSI c`: a VT102, which claims no extension it may not keep.
const PRIMARY_ATTRIBUTES: &[u8] = b"\x1b[?6c";
/// To `CSI > c`: terminal type 0 (VT100), firmware 0, no cartridge.
const SECONDARY_ATTRIBUTES: &[u8] = b"\x1b[>0;0;0c";
/// To `CSI 5 n`: no malfunction.
const STATUS_OK: &[u8] = b"\x1b[0n";

/// The state no cell depends on, read from the bytes beside `avt` (module docs).
#[derive(Debug, Default)]
struct Side {
    keypad: bool,
    /// The mouse modes set, by number.
    mouse: BTreeSet<u16>,
    title: Option<String>,
    /// A question the last byte completed; the parser stops after it ([`Perform::terminated`]).
    asked: Option<Query>,
}

impl Side {
    fn decset(&mut self, params: &Params, on: bool) {
        for p in params.iter() {
            let Some(&mode) = p.first() else { continue };
            if MOUSE_MODES.contains(&mode) {
                if on {
                    self.mouse.insert(mode);
                } else {
                    self.mouse.remove(&mode);
                }
            } else if mode == KEYPAD_MODE {
                self.keypad = on;
            }
        }
    }

    /// The state as VT bytes, for a fresh terminal.
    fn write(&self, out: &mut String) {
        if let Some(t) = &self.title {
            out.push_str(&format!("\x1b]2;{t}\x1b\\"));
        }
        for m in &self.mouse {
            out.push_str(&format!("\x1b[?{m}h"));
        }
        if self.keypad {
            out.push_str("\x1b=");
        }
    }
}

/// A parameter list of nothing or one `0`: the default form of `CSI c` and `CSI > c`.
fn is_default(params: &Params) -> bool {
    params.iter().all(|p| p.iter().all(|&v| v == 0)) && params.len() <= 1
}

impl Perform for Side {
    fn csi_dispatch(&mut self, params: &Params, intermediates: &[u8], ignore: bool, action: char) {
        if ignore {
            return;
        }
        match (intermediates, action) {
            ([], 'c') if is_default(params) => self.asked = Some(Query::Primary),
            ([b'>'], 'c') if is_default(params) => self.asked = Some(Query::Secondary),
            ([], 'n') => match params.iter().next().and_then(|p| p.first().copied()) {
                Some(5) => self.asked = Some(Query::Status),
                Some(6) => self.asked = Some(Query::Cursor),
                _ => {}
            },
            ([b'?'], 'h') => self.decset(params, true),
            ([b'?'], 'l') => self.decset(params, false),
            // DECSTR: the keypad returns to numeric (the soft reset's `DECNKM`).
            ([b'!'], 'p') => self.keypad = false,
            _ => {}
        }
    }

    fn esc_dispatch(&mut self, intermediates: &[u8], _ignore: bool, byte: u8) {
        match (intermediates, byte) {
            ([], b'=') => self.keypad = true,
            ([], b'>') => self.keypad = false,
            // RIS: everything back to the start, as `avt` does for its own.
            ([], b'c') => {
                *self = Side {
                    asked: self.asked,
                    ..Side::default()
                }
            }
            _ => {}
        }
    }

    fn osc_dispatch(&mut self, params: &[&[u8]], _bell_terminated: bool) {
        // OSC 0 sets the icon name and the title, OSC 2 the title; a title may hold `;`.
        if let [which, rest @ ..] = params {
            if (*which == b"0" || *which == b"2") && !rest.is_empty() {
                self.title = Some(String::from_utf8_lossy(&rest.join(&b';')).into_owned());
            }
        }
    }

    fn terminated(&self) -> bool {
        self.asked.is_some()
    }
}

/// What a screen is (22.4), as the emulator writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub bytes: Vec<u8>,
    pub cols: u16,
    pub rows: u16,
    /// Lines above the screen the bytes carry.
    pub scrollback: u64,
}

/// One terminal's emulator.
pub(crate) struct Emulator {
    vt: Terminal,
    /// ⛔ `vt` fed every function with its pen cut to the background and each printed blank a
    /// [`PRINTED`] (23.2): a cell blank here and in `vt` was filled — erased, scrolled in, made with a
    /// buffer — never printed, and its pen here is the one the floor fills it with ([`floor`]).
    fills: Terminal,
    side: Side,
    parser: vte::Parser,
    /// The start of a UTF-8 sequence a read split, carried to the next feed (`avt` reads text).
    carry: Vec<u8>,
}

impl Emulator {
    /// A fresh terminal of `cols` × `rows` keeping `scrollback` lines above its screen (22.5: how many
    /// is the bridge's configuration).
    pub fn new(cols: u16, rows: u16, scrollback: usize) -> Self {
        let vt = || {
            Terminal::with_scrollback(cols.max(1).into(), rows.max(1).into(), Some(scrollback))
                .expect("a size of at least 1 × 1")
        };
        Emulator {
            vt: vt(),
            fills: vt(),
            side: Side::default(),
            parser: vte::Parser::new(),
            carry: Vec::new(),
        }
    }

    pub fn size(&self) -> (u16, u16) {
        let (c, r) = self.vt.size();
        (clamp(c), clamp(r))
    }

    /// A `resize` item: the size the terminal took at this point in the log (22.2).
    pub fn resize(&mut self, cols: u16, rows: u16) {
        self.vt.resize(cols.max(1).into(), rows.max(1).into());
        self.fills.resize(cols.max(1).into(), rows.max(1).into());
    }

    /// Feed bytes the terminal wrote. Returns the answers to the questions among them, in order, each
    /// from the state after the byte that asked it (22.3).
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut answers = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            let n = self
                .parser
                .advance_until_terminated(&mut self.side, &bytes[at..]);
            self.feed_screen(&bytes[at..at + n]);
            at += n;
            if let Some(q) = self.side.asked.take() {
                answers.push(self.answer(q));
            }
            if n == 0 {
                break; // nothing read and nothing asked: never spin
            }
        }
        answers
    }

    fn feed_screen(&mut self, bytes: &[u8]) {
        let mut text = std::mem::take(&mut self.carry);
        text.extend_from_slice(bytes);
        let mut rest = text.as_slice();
        let mut out = String::with_capacity(rest.len());
        loop {
            match std::str::from_utf8(rest) {
                Ok(s) => {
                    out.push_str(s);
                    break;
                }
                Err(e) => {
                    let (good, bad) = rest.split_at(e.valid_up_to());
                    out.push_str(std::str::from_utf8(good).expect("valid up to"));
                    match e.error_len() {
                        // Cut by the read: the next feed completes it.
                        None => {
                            self.carry = bad.to_vec();
                            break;
                        }
                        Some(len) => {
                            out.push(char::REPLACEMENT_CHARACTER);
                            rest = &bad[len..];
                        }
                    }
                }
            }
        }
        // `vt` parses, so its dump carries a sequence a read cut; `fills` runs what it ran, in one call
        // as `vt` did, so a line leaves the history at the same point.
        let ran = self.vt.feed_with(out.as_str(), Mirror::default());
        self.fills.execute(ran);
    }

    fn answer(&self, q: Query) -> Vec<u8> {
        match q {
            Query::Primary => PRIMARY_ATTRIBUTES.to_vec(),
            Query::Secondary => SECONDARY_ATTRIBUTES.to_vec(),
            Query::Status => STATUS_OK.to_vec(),
            Query::Cursor => {
                // In origin mode the report is relative to the scroll region's top (DECOM).
                let (_, state) = portable(&self.vt.dump(), &self.vt, None);
                let (cols, _) = self.size();
                let c = self.vt.cursor();
                let above = if state.origin { state.top - 1 } else { 0 };
                let row = (c.row + 1).saturating_sub(above).max(1);
                let col = (c.col + 1).min(cols.into());
                format!("\x1b[{row};{col}R").into_bytes()
            }
        }
    }

    /// The screen (22.4, 22.5): the side state, then the scrollback scrolled up past a blank screen,
    /// then `avt`'s dump made portable, then a character a read cut. In that order because the dump
    /// ends with any sequence a read cut, and the character after it, which the log's next bytes
    /// complete.
    pub fn snapshot(&self) -> Snapshot {
        let (cols, rows) = self.size();
        let mut out = String::new();
        self.side.write(&mut out);
        let primary = self.vt.primary_screen();
        let all: Vec<_> = primary.all_rows().collect();
        let fills: Vec<_> = self.fills.primary_screen().all_rows().collect();
        let history = &all[..all.len().saturating_sub(rows.into())];
        if !history.is_empty() {
            let mut pen = Pen::default();
            for (i, row) in history.iter().enumerate() {
                let cells = row.cells();
                let pens = floor_pens(cells, fills.get(i).map(|r| r.cells()));
                // A row that wraps is written whole, so the next one wraps onto it; one that does not
                // stops at its last cell that shows anything.
                let end = if row.wraps_to_next() {
                    cells.len()
                } else {
                    (0..cells.len())
                        .rposition(|c| cells[c].char() != ' ' || pens[c] != Pen::default())
                        .map_or(0, |i| i + 1)
                };
                for (cell, at) in cells[..end]
                    .iter()
                    .zip(&pens)
                    .filter(|(c, _)| c.width() > 0)
                {
                    if *at != pen {
                        pen = *at;
                        out.push_str(&sgr(&pen));
                    }
                    out.push(cell.char());
                }
                if !row.wraps_to_next() {
                    if pen != Pen::default() {
                        pen = Pen::default();
                        out.push_str("\x1b[0m");
                    }
                    out.push_str("\r\n");
                }
            }
            // Every history line above the screen: `rows - 1` more lines leave the screen blank.
            out.push_str("\x1b[0m");
            for _ in 1..rows {
                out.push('\n');
            }
            out.push_str("\x1b[H");
        }
        let (dump, _) = portable(&self.vt.dump(), &self.vt, Some(&self.fills));
        out.push_str(&dump);
        // Last of all, the start of a character a read cut, which `avt` has not seen: the log's next
        // bytes complete it.
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(&self.carry);
        Snapshot {
            bytes,
            cols,
            rows,
            scrollback: history.len() as u64,
        }
    }
}

fn clamp(n: usize) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}

/// What [`portable`] read off the dump: the last cursor's origin mode and the scroll region's top,
/// 1-based, as the dump leaves them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Left {
    origin: bool,
    top: usize,
}

/// `avt`'s dump in portable VT (module docs): each C1 control as its 7-bit `ESC` form; each DECRSPS as
/// DECOM, CUP and, for a cursor waiting to wrap, its row's last cell printed again — what any terminal
/// does to reach that state; and each of [`REWRITES`], a colon SGR and CHA in the forms of 23.1's set.
/// `vt` is the terminal dumped, for that cell. With `fills`, the cells `avt` filled with more than the
/// background are painted again in it ([`repaint`]): the normal buffer's before the first cursor or
/// switch, while it shows, and the alternate's, when it shows, before the live cursor (the dump's last).
fn portable(dump: &str, vt: &Terminal, fills: Option<&Terminal>) -> (String, Left) {
    let (cols, rows) = vt.size();
    let live = dump.rfind(DECRSPS);
    let mut normal_painted = false;
    let alternate_showing = vt.active_screen_kind() == ScreenKind::Alternate;
    let mut out = String::with_capacity(dump.len());
    let mut left = Left {
        origin: false,
        top: 1,
    };
    // Which buffer the fresh terminal is showing as the dump paints it.
    let mut alternate = false;
    // The normal buffer's saved cursor has been written (DECSC while it shows).
    let mut saved = false;
    // The charsets in effect, which `avt` sets last (the dump's tail, after its live cursor).
    let charsets: String = dump
        .rfind(DECRSPS)
        .map(|at| &dump[at..])
        .map(|tail| {
            ["\x1b(0", "\x1b)0", "\x0e"]
                .into_iter()
                .filter(|c| tail.contains(c))
                .collect()
        })
        .unwrap_or_default();
    let mut rest = dump;
    while let Some(c) = rest.chars().next() {
        if let Some(f) = fills {
            if !normal_painted
                && [DECRSPS, ALTERNATE_ON, SWITCHING]
                    .iter()
                    .any(|m| rest.starts_with(m))
            {
                repaint(&mut out, vt.primary_screen(), f.primary_screen());
                normal_painted = true;
            }
            if alternate_showing && Some(dump.len() - rest.len()) == live {
                repaint(&mut out, vt.screen(), f.screen());
            }
        }
        if let Some(body) = rest.strip_prefix(DECRSPS) {
            if let Some(end) = body.find('\u{9c}') {
                if let Some(p) = presentation(&body[..end]) {
                    let after = &body[end + '\u{9c}'.len_utf8()..];
                    left.origin = p.origin;
                    rest = after;
                    // The normal buffer's live cursor, placed before the switch: with a saved cursor
                    // the switch saves, it is not placed (below).
                    if !(saved && !alternate && after.starts_with(SWITCHING)) {
                        let cell = cell_at(vt, fills, alternate, p.row);
                        restore(&mut out, &p, left.top, cols, cell);
                    }
                    continue;
                }
            }
        }
        // ⛔ **Mode 1049 saves the cursor as it switches** (DECSC: position, pen, charsets, origin),
        // so what the switch saves must be the normal buffer's saved cursor, not whatever the dump
        // left: the pen it resets and the cursor it places before the switch are skipped once that
        // cursor is written, and the charsets in effect are set first. After the switch, the charsets
        // are ASCII and the buffer clear under the default pen, so the cells paint as `avt` holds them.
        if saved && !alternate && rest.starts_with(SWITCHING) {
            rest = &rest[SWITCHING.len() - ALTERNATE_ON.len()..];
            continue;
        }
        if rest.starts_with("\x1b7") && !alternate {
            saved = true;
        }
        if rest.starts_with(ALTERNATE_ON) {
            alternate = true;
            out.push_str(&charsets);
            out.push_str("\x1b[?1049h");
            if !charsets.is_empty() {
                out.push_str("\x1b(B\x1b)B\x0f");
            }
            // ⛔ No ED (23.1): 1049 clears the buffer it makes with the pen it saves, the normal buffer's
            // saved cursor's; where that sets a background, every row is printed blank in the default
            // pen, so what the dump does not paint is the default's.
            let background = sets_background(&out);
            out.push_str("\x1b[0m");
            if background {
                for r in 1..=rows {
                    out.push_str(&format!("\x1b[{r};1H"));
                    out.push_str(&" ".repeat(cols));
                }
            }
            rest = &rest[ALTERNATE_ON.len()..];
            continue;
        }
        if let Some(t) = stbm_top(rest) {
            left.top = t;
        }
        if let Some((from, to)) = REWRITES.iter().find(|(from, _)| rest.starts_with(from)) {
            if *from == ALTERNATE_OFF {
                alternate = false;
            }
            out.push_str(to);
            rest = &rest[from.len()..];
            continue;
        }
        if let Some(body) = rest.strip_prefix("\x1b[") {
            let end = body.find(|c: char| !c.is_ascii_digit() && c != ';' && c != ':');
            if let Some(end) = end {
                let params = &body[..end];
                match &body[end..end + 1] {
                    // SGR's ITU colon form (`38:5:n`, `38:2:r:g:b`) in the semicolon form every terminal
                    // reads.
                    "m" => {
                        out.push_str("\x1b[");
                        out.push_str(&params.replace(':', ";"));
                        out.push('m');
                    }
                    // CHA, which the dump sets tab stops with, as CUP (23.1): a tab stop is a column's.
                    "G" if !params.contains([';', ':']) => {
                        out.push_str(&format!(
                            "\x1b[1;{}H",
                            params.parse::<u16>().unwrap_or(1).max(1)
                        ));
                    }
                    _ => {
                        out.push(c);
                        rest = &rest[c.len_utf8()..];
                        continue;
                    }
                }
                rest = &body[end + 1..];
                continue;
            }
        }
        match u32::from(c) {
            0x80..=0x9f => {
                out.push('\x1b');
                out.push(char::from(u8::try_from(u32::from(c) - 0x40).expect("C1")));
            }
            _ => out.push(c),
        }
        rest = &rest[c.len_utf8()..];
    }
    (out, left)
}

/// DECRSPS's introducer, as `avt` writes it (C1 DCS).
const DECRSPS: &str = "\u{90}1$t";
const ALTERNATE_ON: &str = "\x1b[?1047h";
const ALTERNATE_OFF: &str = "\x1b[?1047l";
/// What `avt` writes before the switch: the pen reset, then the switch.
const SWITCHING: &str = "\x1b[0m\x1b[?1047h";

/// `avt`'s forms that some terminals do not read, each as the one they all do. The alternate buffer by
/// mode 1049, which alacritty, xterm, xterm.js and the rest implement, where 1047 is xterm's alone (the
/// way in, which also saves the cursor, is [`portable`]'s). Tab stops by TBC and HTS, where CTC
/// (`CSI W`) is ECMA-48's and xterm has none.
const REWRITES: [(&str, &str); 4] = [
    (ALTERNATE_OFF, "\x1b[?1049l"),
    ("\x1b[5W", "\x1b[3g"),
    ("\x1b[0W", "\x1bH"),
    ("\x1b[2W", "\x1b[0g"),
];

/// A DECRSPS's cursor fields: `row;col;page;rendition;protection;flags;…`, as `avt` writes them.
struct Presentation {
    row: usize,
    col: usize,
    origin: bool,
    pending_wrap: bool,
}

fn presentation(body: &str) -> Option<Presentation> {
    let fields: Vec<&str> = body.split(';').collect();
    let flags = u32::from(fields.get(5)?.chars().next()?);
    Some(Presentation {
        row: fields.first()?.parse().ok()?,
        col: fields.get(1)?.parse().ok()?,
        origin: flags & 1 != 0,
        pending_wrap: flags & 0b1000 != 0,
    })
}

/// `CSI t ; b r` at the start of `s`: the top it sets.
fn stbm_top(s: &str) -> Option<usize> {
    let body = s.strip_prefix("\x1b[")?;
    let end = body.find(|c: char| !c.is_ascii_digit() && c != ';')?;
    if !body[end..].starts_with('r') {
        return None;
    }
    let (t, _) = body[..end].split_once(';')?;
    t.parse().ok()
}

/// The cell a cursor waiting to wrap at `row` sits after, the column it is printed at — the last one,
/// or the head of a wide character ending there — and its pen in the floor's reading ([`floor`]). A
/// buffer the terminal is not showing was never painted into the fresh one, so its cell there is blank.
fn cell_at(
    vt: &Terminal,
    fills: Option<&Terminal>,
    alternate: bool,
    row: usize,
) -> Option<(usize, Cell, Pen)> {
    let showing = vt.active_screen_kind() == ScreenKind::Alternate;
    fn screen(t: &Terminal, alternate: bool, showing: bool) -> Option<Screen<'_>> {
        match (alternate, showing) {
            (false, false) | (true, true) => Some(t.screen()),
            (false, true) => Some(t.primary_screen()),
            (true, false) => None,
        }
    }
    let row = row.checked_sub(1)?;
    let cells = screen(vt, alternate, showing)?.row(row)?.cells();
    let last = cells.len().checked_sub(1)?;
    let at = if cells[last].width() == 0 && last > 0 {
        last - 1
    } else {
        last
    };
    let fill = fills.and_then(|f| {
        screen(f, alternate, showing)?
            .row(row)?
            .cells()
            .get(at)
            .copied()
    });
    Some((at + 1, cells[at], floor(&cells[at], fill.as_ref())))
}

fn restore(
    out: &mut String,
    p: &Presentation,
    top: usize,
    cols: usize,
    cell: Option<(usize, Cell, Pen)>,
) {
    // DECOM first: setting or resetting it homes the cursor.
    out.push_str(if p.origin { "\x1b[?6h" } else { "\x1b[?6l" });
    let row = if p.origin {
        p.row + 1 - top.min(p.row)
    } else {
        p.row
    };
    if p.pending_wrap && p.col == cols {
        let (col, cell, pen) = cell.unwrap_or((cols, Cell::default(), Pen::default()));
        out.push_str(&format!("\x1b[{row};{col}H"));
        out.push_str(&sgr(&pen));
        out.push(cell.char());
    } else {
        out.push_str(&format!("\x1b[{row};{}H", p.col));
    }
}

/// Each function `vt` runs, as [`Emulator::fills`] runs it ([`filled`]).
#[derive(Default)]
struct Mirror(Vec<Function<'static>>);

impl avt::Observer for Mirror {
    type Output = Vec<Function<'static>>;

    fn before(&mut self, _: &mut avt::Observation<'_>, op: &avt::Operation<'_>) {
        if let avt::Operation::Function(f) = op {
            self.0.push(filled(f).into_owned());
        }
    }

    fn end(&mut self, _: &mut avt::Observation<'_>) -> Self::Output {
        std::mem::take(&mut self.0)
    }
}

/// What a printed blank is in [`Emulator::fills`]: a character `avt` prints in one cell and neither
/// charset translates (the drawing set maps only `0x60`–`0x7e`).
const PRINTED: &str = "#";

/// `f` as [`Emulator::fills`] reads it: its pen cut to the background, each printed blank a [`PRINTED`].
/// Nothing else differs, so a cell lands where it lands in `vt`.
fn filled<'a>(f: &Function<'a>) -> Function<'a> {
    match f {
        Function::Print(text) if text.contains(' ') => {
            Function::Print(text.replace(' ', PRINTED).into())
        }
        Function::Sgr(ops) => Function::Sgr(
            ops.as_slice()
                .iter()
                .copied()
                .filter(|op| {
                    matches!(
                        op,
                        SgrOp::Reset | SgrOp::SetBackgroundColor(_) | SgrOp::ResetBackgroundColor
                    )
                })
                .collect::<Vec<_>>()
                .into(),
        ),
        f => f.clone(),
    }
}

/// ⛔ **A cell's pen in the floor's reading** (23.2): a blank in `vt` that is a blank in
/// [`Emulator::fills`] too was filled, never printed, and shows the background alone (`fill`'s pen); every
/// other cell shows its own.
fn floor(cell: &Cell, fill: Option<&Cell>) -> Pen {
    match fill {
        Some(f) if cell.char() == ' ' && cell.width() == 1 && f.char() == ' ' => *f.pen(),
        _ => *cell.pen(),
    }
}

/// [`floor`] for each of a row's `cells`, against the same row of [`Emulator::fills`].
fn floor_pens(cells: &[Cell], fills: Option<&[Cell]>) -> Vec<Pen> {
    cells
        .iter()
        .enumerate()
        .map(|(i, c)| floor(c, fills.and_then(|f| f.get(i))))
        .collect()
}

/// ⛔ **23.2's reading over `avt`'s**: each cell of `screen` that `avt` filled with more than the
/// background is printed again in the floor's pen, so a terminal holds what one given every byte shows.
/// Written while `screen` is the buffer showing, before the dump places the cursor and sets the pen;
/// origin mode off, so each CUP is the screen's.
fn repaint(out: &mut String, screen: Screen<'_>, fills: Screen<'_>) {
    let mut origin_off = false;
    for (r, (row, fill)) in screen.visible_rows().zip(fills.visible_rows()).enumerate() {
        let cells = row.cells();
        let pens = floor_pens(cells, Some(fill.cells()));
        let wrong = |c: usize| pens[c] != *cells[c].pen();
        let mut c = 0;
        while c < cells.len() {
            if !wrong(c) {
                c += 1;
                continue;
            }
            if !origin_off {
                out.push_str("\x1b[?6l");
                origin_off = true;
            }
            let pen = pens[c];
            out.push_str(&format!("\x1b[{};{}H{}", r + 1, c + 1, sgr(&pen)));
            while c < cells.len() && wrong(c) && pens[c] == pen {
                out.push(' ');
                c += 1;
            }
        }
    }
}

/// Whether the last SGR in `out` sets a background: what a terminal reading `out` fills with next.
fn sets_background(out: &str) -> bool {
    let mut at = out.len();
    while let Some(i) = out[..at].rfind("\x1b[") {
        let body = &out[i + 2..];
        let end = body.find(|c: char| !c.is_ascii_digit() && c != ';');
        if let Some(end) = end.filter(|&e| body[e..].starts_with('m')) {
            let mut background = false;
            let mut ps = body[..end].split(';');
            while let Some(p) = ps.next() {
                match p.parse::<u16>().unwrap_or(0) {
                    0 | 49 => background = false,
                    40..=47 | 100..=107 => background = true,
                    n @ (38 | 48) => {
                        let skip = match ps.next() {
                            Some("5") => 1,
                            Some("2") => 3,
                            _ => 0,
                        };
                        for _ in 0..skip {
                            ps.next();
                        }
                        background |= n == 48;
                    }
                    _ => {}
                }
            }
            return background;
        }
        at = i;
    }
    false
}

/// An absolute SGR for `pen`: a reset, then what it sets.
fn sgr(pen: &Pen) -> String {
    let mut ops = vec!["0".to_string()];
    if pen.is_bold() {
        ops.push("1".into());
    }
    if pen.is_faint() {
        ops.push("2".into());
    }
    if pen.is_italic() {
        ops.push("3".into());
    }
    if pen.is_underline() {
        ops.push("4".into());
    }
    if pen.is_blink() {
        ops.push("5".into());
    }
    if pen.is_inverse() {
        ops.push("7".into());
    }
    if pen.is_strikethrough() {
        ops.push("9".into());
    }
    for (color, base) in [(pen.foreground(), 30u16), (pen.background(), 40)] {
        match color {
            None => {}
            Some(Color::Indexed(c)) if c < 8 => ops.push((base + u16::from(c)).to_string()),
            Some(Color::Indexed(c)) if c < 16 => ops.push((base + 52 + u16::from(c)).to_string()),
            Some(Color::Indexed(c)) => ops.push(format!("{};5;{c}", base + 8)),
            Some(Color::RGB(c)) => ops.push(format!("{};2;{};{};{}", base + 8, c.r, c.g, c.b)),
        }
    }
    format!("\x1b[{}m", ops.join(";"))
}

/// ⛔ **Every row rebuilds the screen in a second terminal, never in `avt`** (module docs): alacritty's,
/// one terminal fed every byte from the start and one fed the screen, compared after it and again after
/// the same bytes follow — so what the bytes carry is measured by what the next bytes do with it.
#[cfg(test)]
mod a_screen_rebuilds_in_another_terminal {
    use std::sync::{Arc, Mutex};

    use alacritty_terminal::event::{Event, EventListener};
    use alacritty_terminal::grid::Dimensions;
    use alacritty_terminal::index::{Column, Line};
    use alacritty_terminal::term::cell::Flags;
    use alacritty_terminal::term::test::TermSize;
    use alacritty_terminal::term::{Config, Term, TermMode};
    use alacritty_terminal::vte::ansi::Processor;

    use super::*;

    #[derive(Clone, Default)]
    struct Titles(Arc<Mutex<Option<String>>>);

    impl EventListener for Titles {
        fn send_event(&self, event: Event) {
            match event {
                Event::Title(t) => *self.0.lock().unwrap() = Some(t),
                Event::ResetTitle => *self.0.lock().unwrap() = None,
                _ => {}
            }
        }
    }

    struct Other {
        term: Term<Titles>,
        parser: Processor,
        titles: Titles,
    }

    impl Other {
        fn new(cols: u16, rows: u16) -> Self {
            let titles = Titles::default();
            let term = Term::new(
                Config::default(),
                &TermSize::new(cols.into(), rows.into()),
                titles.clone(),
            );
            Other {
                term,
                parser: Processor::new(),
                titles,
            }
        }

        fn feed(&mut self, bytes: &[u8]) {
            self.parser.advance(&mut self.term, bytes);
        }

        /// What a person sees and what the next byte depends on: every line held (history first),
        /// each cell's character, colours and attributes; the cursor; the modes 22.5 names; the title.
        fn view(&self) -> View {
            let g = self.term.grid();
            let history = g.total_lines() - g.screen_lines();
            let lines = (-(history as i32)..g.screen_lines() as i32)
                .map(|l| {
                    (0..g.columns())
                        .map(|c| {
                            let cell = &g[Line(l)][Column(c)];
                            let plain = alacritty_terminal::term::cell::Cell::default();
                            // alacritty marks the column a wide character did not fit as a spacer, for
                            // its copy; `avt` keeps a blank there. Shown alike, so not compared.
                            let flags = cell.flags - Flags::LEADING_WIDE_CHAR_SPACER;
                            if (cell.fg, cell.bg, flags) == (plain.fg, plain.bg, plain.flags) {
                                cell.c.to_string()
                            } else {
                                format!("{}[{:?} {:?} {:?}]", cell.c, cell.fg, cell.bg, flags)
                            }
                        })
                        .collect::<String>()
                })
                .collect();
            let modes = TermMode::SHOW_CURSOR
                | TermMode::APP_CURSOR
                | TermMode::APP_KEYPAD
                | TermMode::MOUSE_MODE
                | TermMode::SGR_MOUSE
                | TermMode::UTF8_MOUSE
                | TermMode::BRACKETED_PASTE
                | TermMode::LINE_WRAP
                | TermMode::ORIGIN
                | TermMode::INSERT
                | TermMode::LINE_FEED_NEW_LINE
                | TermMode::ALT_SCREEN;
            View {
                lines,
                cursor: (g.cursor.point.line.0, g.cursor.point.column.0),
                modes: *self.term.mode() & modes,
                title: self.titles.0.lock().unwrap().clone(),
            }
        }
    }

    #[derive(Debug, PartialEq)]
    struct View {
        lines: Vec<String>,
        cursor: (i32, usize),
        modes: TermMode,
        title: Option<String>,
    }

    /// `script` in feeds, then each of `after` in turn: the terminal that read everything and the one
    /// that read the screen agree at every step.
    fn rebuilds(cols: u16, rows: u16, script: &[&[u8]], after: &[&[u8]]) -> Snapshot {
        let mut emulator = Emulator::new(cols, rows, 100);
        let mut whole = Other::new(cols, rows);
        for part in script {
            emulator.feed(part);
            whole.feed(part);
        }
        let snap = emulator.snapshot();
        in_the_named_set(&snap.bytes);
        let mut screen = Other::new(snap.cols, snap.rows);
        screen.feed(&snap.bytes);
        assert_eq!(
            screen.view(),
            whole.view(),
            "the screen as read ({:?})",
            String::from_utf8_lossy(&snap.bytes)
        );
        for (i, next) in after.iter().enumerate() {
            whole.feed(next);
            screen.feed(next);
            assert_eq!(
                screen.view(),
                whole.view(),
                "after follow-up {i} {:?} (screen {:?})",
                String::from_utf8_lossy(next),
                String::from_utf8_lossy(&snap.bytes)
            );
        }
        snap
    }

    /// 22.5's list, set before the screen and exercised after it: alternate screen over a normal one,
    /// cursor, pen, scroll region, modes, mouse, bracketed paste, charsets, tab stops, title.
    #[test]
    fn every_item_of_the_list_survives_the_screen() {
        let script: &[&[u8]] = &[
            b"\x1b]2;a title; with a semicolon\x07",
            "plain \x1b[1;31mred\x1b[0m \x1b[38;5;200m\x1b[48;2;1;2;3mcolour\x1b[0m 日本\r\n"
                .as_bytes(),
            b"\x1b[?1002h\x1b[?1006h\x1b=\x1b[?2004h\x1b[?1h",
            b"\x1b[3g\x1b[7G\x1bH\x1b[13G\x1bH\r",
            b"\x1b)0\x0e",
            b"\x1b[3;6r\x1b[4h\x1b[?6h\x1b[2;3H",
            // The underline before the switch: the alternate buffer is made with its background alone
            // (23.2), where `avt` makes it with the whole pen.
            b"\x1b[4m\x1b[?1049hon the alternate \x1b[44mblue",
        ];
        let after: &[&[u8]] = &[
            b"\r\tX\tY",
            b"qx",
            b"\x1b[24m\r\n\r\n\r\n\r\n\r\nsc",
            b"\x1b[1;1HAB",
            b"\x1b[?1049lback on the normal one",
        ];
        rebuilds(20, 8, script, after);
    }

    /// ⛔ **A cursor waiting to wrap** (22.5 `cursor`): DECRSPS carried it, and a terminal without
    /// DECRSPS needs the last cell printed again — else the next byte overwrites it instead of wrapping.
    #[test]
    fn a_cursor_waiting_to_wrap_still_wraps() {
        rebuilds(10, 4, &[b"0123456789"], &[b"X", b"\r\n0123456789", b"Y"]);
        // A wide character ending the row.
        rebuilds(10, 4, &["01234567日".as_bytes()], &[b"X"]);
        // On the alternate screen, with the normal one waiting beneath it.
        rebuilds(
            10,
            4,
            &[b"below\x1b[?1049h", b"0123456789"],
            &[b"X", b"\x1b[?1049lZ"],
        );
    }

    /// 22.5 `scrollback`: the lines above the screen, in the bytes, scrolled up past it.
    #[test]
    fn the_lines_above_the_screen_are_carried() {
        let mut lines = Vec::new();
        for n in 0..12 {
            lines.push(format!("line \x1b[3{}m{n}\x1b[0m\r\n", n % 8).into_bytes());
        }
        // One long enough to wrap, inside the history.
        lines.insert(3, b"a long line that wraps twice over\r\n".to_vec());
        let script: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
        let snap = rebuilds(10, 4, &script, &[b"more", b"\r\n\r\n\r\n\r\n"]);
        assert!(snap.scrollback >= 9, "{} lines above", snap.scrollback);
    }

    /// The dump ends with a sequence a read cut: the next bytes complete it in the fresh terminal.
    #[test]
    fn a_sequence_a_read_cut_is_completed_by_the_next_bytes() {
        rebuilds(20, 4, &[b"red: \x1b[3"], &[b"1mX\x1b[0m done"]);
        // And a character cut in two.
        let e = "é".as_bytes();
        rebuilds(20, 4, &[b"cut ", &e[..1]], &[&e[1..], b" whole"]);
    }

    /// 22.3: the four questions, each answered once, from the state after the byte that asked.
    #[test]
    fn the_four_questions_are_answered_from_the_screen() {
        let mut e = Emulator::new(80, 24, 0);
        assert_eq!(e.feed(b"abc\x1b[6n"), vec![b"\x1b[1;4R".to_vec()]);
        assert_eq!(e.feed(b"\x1b[c"), vec![PRIMARY_ATTRIBUTES.to_vec()]);
        assert_eq!(e.feed(b"\x1b[0c"), vec![PRIMARY_ATTRIBUTES.to_vec()]);
        assert_eq!(e.feed(b"\x1b[>c"), vec![SECONDARY_ATTRIBUTES.to_vec()]);
        assert_eq!(e.feed(b"\x1b[5n"), vec![STATUS_OK.to_vec()]);
        // Two in one read, each at its own point; the bytes between move the cursor.
        assert_eq!(
            e.feed(b"\x1b[2;2H\x1b[6nxy\x1b[6n"),
            vec![b"\x1b[2;2R".to_vec(), b"\x1b[2;4R".to_vec()]
        );
        // A question a read cut is answered when it completes, once.
        assert!(e.feed(b"\x1b[").is_empty());
        assert_eq!(e.feed(b"6n"), vec![b"\x1b[2;4R".to_vec()]);
        // In origin mode the report is relative to the scroll region (DECOM).
        assert_eq!(
            e.feed(b"\x1b[5;10r\x1b[?6h\x1b[3;2H\x1b[6n"),
            vec![b"\x1b[3;2R".to_vec()]
        );
        // What is not a question is not answered: a private CPR form, a DA with a parameter.
        assert!(e.feed(b"\x1b[?6l\x1b[r\x1b[1c\x1b[7n").is_empty());
    }

    /// ⚠ **`avt` erases, scrolls a line in and makes a buffer with the whole pen; xterm, alacritty and
    /// xterm.js with the background alone** (A-19j-2), and 23.2 makes the second the screen's reading.
    /// Pinned on `avt` itself, so when `avt` changes this row says so; the screen's reading is
    /// [`an_erase_shows_the_background_alone`]'s.
    #[test]
    fn an_erase_carries_the_whole_pen_in_avt_and_the_background_elsewhere() {
        let script = b"\x1b[4;44m\x1b[2J";
        let mut e = Emulator::new(4, 2, 0);
        e.feed(script);
        let cell = e.vt.screen().row(1).unwrap().cells()[0];
        assert!(cell.pen().is_underline(), "`avt` erased with the whole pen");
        assert!(cell.pen().background().is_some());
        let mut whole = Other::new(4, 2);
        whole.feed(script);
        let w = whole.view();
        let w = w.lines.last().unwrap();
        assert!(!w.contains("UNDERLINE") && w.contains("Blue"), "{w:?}");
        let mut screen = Other::new(4, 2);
        screen.feed(&e.snapshot().bytes);
        let s = screen.view();
        assert_eq!(
            s.lines.last(),
            Some(w),
            "the screen shows the background alone"
        );
    }

    /// The pen every arm of [`an_erase_shows_the_background_alone`] fills under: everything an erase
    /// could carry and a blank shows (underline, inverse, strikethrough), over a foreground and a
    /// background.
    const PEN: &[u8] = b"\x1b[1;4;7;9;31;44m";

    /// ⛔ **An erase, a line scrolled in and a buffer made show the background alone** (Am. 12 23.2): a
    /// screen rebuilds, in another terminal, what that terminal shows given every byte — every road that
    /// fills a cell, each under [`PEN`], then exercised after. A blank a program PRINTED keeps its pen.
    ///
    /// **Mutations** (each RED here): the normal buffer's repaint dropped; the alternate's; every blank
    /// read as filled (the printed-blank arms); the history in `avt`'s reading; `fills` with the whole
    /// pen; no [`PRINTED`]; the default paint after a saved background dropped; the waiting cell
    /// printed in `avt`'s pen.
    #[test]
    fn an_erase_shows_the_background_alone() {
        let on = |b: &[u8]| [PEN, b].concat();
        let page = b"one\r\ntwo two\r\nthree\r\nfour four".as_slice();
        let after: &[&[u8]] = &[b"\x1b[0m\x1b[2;2Hx", b"\x1b[3@\x1b[P\x1b[Ly"];
        let roads: &[(&str, Vec<u8>)] = &[
            ("EL to the right", on(b"\x1b[2;3H\x1b[K")),
            ("EL to the left", on(b"\x1b[2;3H\x1b[1K")),
            ("EL the line", on(b"\x1b[2;3H\x1b[2K")),
            ("ED below", on(b"\x1b[2;3H\x1b[J")),
            ("ED above", on(b"\x1b[3;3H\x1b[1J")),
            ("ECH", on(b"\x1b[2;2H\x1b[3X")),
            ("ICH", on(b"\x1b[2;2H\x1b[2@")),
            ("DCH", on(b"\x1b[2;2H\x1b[2P")),
            ("IL", on(b"\x1b[2;1H\x1b[L")),
            ("DL", on(b"\x1b[2;1H\x1b[M")),
            ("SU", on(b"\x1b[2S")),
            ("SD", on(b"\x1b[2T")),
            ("SU in a region", on(b"\x1b[2;3r\x1b[S")),
            ("LF at the bottom", on(b"\x1b[4;1H\n\n")),
            ("RI at the top", on(b"\x1b[1;1H\x1bM")),
            ("a wrap at the bottom", on(b"\x1b[4;8Habcdefgh")),
            ("the alternate made", on(b"\x1b[?1049hon top")),
            (
                "the normal one erased beneath the alternate",
                [on(b"\x1b[2;3H\x1b[K"), b"\x1b[0m\x1b[?1049hon top".to_vec()].concat(),
            ),
            ("a printed blank keeps its pen", on(b"\x1b[2;2H   \x1b[3b")),
            ("printed and erased in one row", on(b"\x1b[2;2H  \x1b[K")),
        ];
        for (road, script) in roads {
            let follow: Vec<&[u8]> = after
                .iter()
                .copied()
                .chain([b"\x1b[?1049lback".as_slice()])
                .collect();
            let snap = std::panic::catch_unwind(|| rebuilds(10, 4, &[page, script], &follow));
            assert!(snap.is_ok(), "{road}");
        }

        // ⛔ A cursor waiting to wrap after a cell an erase filled (`avt` keeps the wait across EL): the
        // cell printed again to make the wait is printed in the floor's pen. ⚠ ECH and ED 1 there are
        // read two ways (`avt`'s cursor past the last column, alacritty's on it), the cursor's, not the
        // pen's: not rows (reported).
        for erase in [b"\x1b[K".as_slice(), b"\x1b[1K", b"\x1b[2K"] {
            let script = [b"\x1b[2;1H0123456789".as_slice(), PEN, erase].concat();
            rebuilds(10, 4, &[page, &script], &[b"X", b"\x1b[0mY"]);
        }

        // Lines filled under the pen that the history holds.
        let mut lines: Vec<Vec<u8>> = (0..8).map(|n| format!("l{n}\r\n").into_bytes()).collect();
        lines.insert(2, on(b"\x1b[K\r\n"));
        lines.insert(5, on(b"x\x1b[K\x1b[0m\r\n"));
        let script: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
        let snap = rebuilds(10, 4, &script, &[b"more"]);
        assert!(snap.scrollback >= 6, "{} lines above", snap.scrollback);

        // ⛔ A saved cursor with a background, and the alternate cleared to the default under it: the
        // 1049 a screen enters by clears with the saved pen, so the default is what it paints there.
        rebuilds(
            10,
            4,
            &[b"below\x1b[44m\x1b[?1049h\x1b[0m\x1b[2Jon top"],
            &[b"\x1b[?1049l", b"x"],
        );
    }

    /// ⛔ **23.1: every control function in `bytes` is the named set's** ([`crate::named_set`], which
    /// knows only the set). Called on every screen [`rebuilds`] takes.
    fn in_the_named_set(bytes: &[u8]) {
        if let Some(what) = crate::named_set::first_outside(bytes) {
            panic!(
                "{what} is not in 23.1's set, in {:?}",
                String::from_utf8_lossy(bytes)
            )
        }
    }

    /// ⛔ **The bytes are 23.1's set and no other**: no C1 control and no DECRSPS, which a terminal
    /// reading 7-bit VT (xterm.js among them) drops; tab stops without CHA; the alternate made without
    /// ED; and LNM in SM's own form, which Am. 13 24.2 adds to the set.
    #[test]
    fn the_bytes_are_seven_bit_and_carry_no_decrsps() {
        let mut e = Emulator::new(20, 6, 10);
        e.feed(b"\x1b[38;5;200m\x1b[48;2;1;2;3mx\x1b[3g\x1b[5G\x1bH\x1b[0m");
        e.feed(b"\x1b]2;t\x07\x1b=\x1b[?1000h\x1b[?1006h\x1b[20h\x1b[4h\x1b[?7l\x1b[?25l");
        e.feed(b"\x1b[?6h\x1b[2;4r\x1bD\x1b7\x1b[?1049h0123456789012345678\x1b[?2004h");
        let bytes = e.snapshot().bytes;
        in_the_named_set(&bytes);
        let s = String::from_utf8(bytes).unwrap();
        assert!(
            !s.chars().any(|c| ('\u{80}'..='\u{9f}').contains(&c)),
            "{s:?}"
        );
        assert!(!s.contains("$t"), "{s:?}");
        // Neither CTC nor mode 1047, which xterm and alacritty lack, nor SGR's colon form; and the
        // forms they read are what carries the state instead.
        assert!(
            !s.contains('W') && !s.contains("1047") && !s.contains(':'),
            "{s:?}"
        );
        assert!(
            s.contains("\x1b[3g") && s.contains("\x1bH") && s.contains("\x1b[?1049h"),
            "{s:?}"
        );
        assert!(s.contains("38;5;200") && s.contains("48;2;1;2;3"), "{s:?}");
        assert!(s.contains("\x1b[20h") && !s.contains("[?20h"), "{s:?}");
    }

    /// ⛔ **New-line mode survives the screen** (Am. 13 24.2, 22.5 `modes`): under LNM a LF returns the
    /// carriage too, so the line after the screen starts at the left, as in the terminal that read every
    /// byte. Falsify: drop `SM 20` from the bytes ⇒ red on the follow-up's cells and on the mode.
    #[test]
    fn new_line_mode_survives_the_screen() {
        rebuilds(20, 4, &[b"\x1b[20hab"], &[b"\ncd", b"\x1b[20l\nef"]);
        // And off again before the screen: nothing written, and a LF keeps the column.
        let snap = rebuilds(20, 4, &[b"\x1b[20hab\x1b[20l"], &[b"\ncd"]);
        assert!(!String::from_utf8_lossy(&snap.bytes).contains("20h"));
    }

    /// 24.1: an `OSC` a read cut ends the bytes, and the log's next bytes complete it in the fresh
    /// terminal, as a cut `CSI` and a cut character do. Falsify: drop a trailing cut `OSC` ⇒ red.
    #[test]
    fn an_osc_a_read_cut_is_completed_by_the_next_bytes() {
        rebuilds(20, 4, &[b"x \x1b]2;a ti"], &[b"tle\x07 y"]);
    }
}
