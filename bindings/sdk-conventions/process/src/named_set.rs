//! **23.1's set, read back** (process Am. 12 23.1, Am. 13 24.1, 24.2, 24.4): the control functions a
//! screen's bytes may hold, checked by a reader that knows only the set — never the emulator that wrote
//! them, which would read its own beliefs back (24.5).
//!
//! Text in UTF-8; C0 CR, LF, SI, SO; `ESC` SCS, HTS, DECSC, DECKPAM; `CSI` CUP, DECSTBM, SGR (`;`), SM/RM
//! 4 and 20, TBC, REP, DECSET/DECRST 1, 6, 7, 25, 1049, 2004 and the mouse modes; `OSC 2` ended by
//! `ESC \`. ⛔ **A character or sequence a read cut ends the bytes** (24.1), and only last: the log's
//! next bytes complete it.

/// The DEC private modes 23.1 names (`CSI ? n h`/`l`).
pub const DEC_MODES: [&str; 15] = [
    "1", "6", "7", "25", "1049", "2004", "9", "1000", "1001", "1002", "1003", "1005", "1006",
    "1015", "1016",
];

/// The ANSI modes 23.1 names (`CSI n h`/`l`): IRM, and LNM since Am. 13 24.2. LNM in its private form
/// (`CSI ? 20 h`) is not it.
pub const ANSI_MODES: [&str; 2] = ["4", "20"];

/// The first thing in `bytes` outside 23.1's set, described, or `None` when every function is the
/// set's, in its 7-bit form, and only a character or sequence a read cut ends them.
pub fn first_outside(bytes: &[u8]) -> Option<String> {
    let all = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        // A character cut last is the log's (24.1); a bad byte anywhere else is not text.
        Err(e) if e.error_len().is_none() => std::str::from_utf8(&bytes[..e.valid_up_to()]).ok()?,
        Err(e) => return Some(format!("not UTF-8 at byte {}", e.valid_up_to())),
    };
    let mut rest = all;
    while let Some(c) = rest.chars().next() {
        rest = match c {
            '\r' | '\n' | '\x0e' | '\x0f' => &rest[1..],
            '\x1b' => {
                let body = &rest[1..];
                if let Some(csi) = body.strip_prefix('[') {
                    let Some(end) = csi.find(|c: char| ('\x40'..='\x7e').contains(&c)) else {
                        return cut_csi(csi);
                    };
                    let (params, f) = (&csi[..end], &csi[end..end + 1]);
                    let numeric = params.bytes().all(|b| b.is_ascii_digit() || b == b';');
                    let named = match (f, params.strip_prefix('?')) {
                        ("H" | "r" | "m" | "g" | "b", None) => numeric,
                        ("h" | "l", Some(modes)) => {
                            modes.split(';').all(|m| DEC_MODES.contains(&m))
                        }
                        ("h" | "l", None) => params.split(';').all(|m| ANSI_MODES.contains(&m)),
                        _ => false,
                    };
                    if !named {
                        return Some(format!("CSI {params}{f}"));
                    }
                    &csi[end + 1..]
                } else if let Some(osc) = body.strip_prefix(']') {
                    let Some(end) = osc.find("\x1b\\") else {
                        return cut_osc(osc);
                    };
                    if !osc.starts_with("2;") || osc[..end].contains(['\x07', '\x1b']) {
                        return Some(format!("OSC {:?}", &osc[..end]));
                    }
                    &osc[end + 2..]
                } else if body.starts_with(['(', ')']) {
                    if body.len() < 2 {
                        return None; // an SCS a read cut, last
                    }
                    &body[2..]
                } else if body.starts_with(['H', '7', '=']) {
                    &body[1..]
                } else if body.is_empty() {
                    return None; // an ESC a read cut, last
                } else {
                    return Some(format!("ESC {:?}", body.chars().next()));
                }
            }
            c if c < ' ' || c == '\x7f' || ('\u{80}'..='\u{9f}').contains(&c) => {
                return Some(format!("{c:?}"));
            }
            c => &rest[c.len_utf8()..],
        };
    }
    None
}

/// A `CSI` with no final byte runs to the end of the bytes: cut, so only parameter and intermediate
/// bytes may follow its introducer.
fn cut_csi(csi: &str) -> Option<String> {
    (!csi.bytes().all(|b| (0x20..=0x3f).contains(&b))).then(|| format!("CSI {csi:?} not ended"))
}

/// An `OSC` with no `ESC \` runs to the end: cut, so it is `OSC 2`'s start and holds no other control.
fn cut_osc(osc: &str) -> Option<String> {
    let begun = osc.starts_with("2;") || "2;".starts_with(osc);
    (!begun || osc.contains(['\x07', '\x1b'])).then(|| format!("OSC {osc:?} not ended"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each named form is in; the forms 24.4's mutations write are out; a cut is allowed last only.
    #[test]
    fn the_set_admits_what_23_1_names_and_a_cut_only_last() {
        for ok in [
            &b"a\r\n\x1b[1;2H\x1b[2;4r\x1b[0;1;38;5;200m\x1b[3g\x1bH\x1b7\x1b=\x1b(0\x0e\x0f"[..],
            b"\x1b[4h\x1b[20h\x1b[20l\x1b[4;20h\x1b[?1049h\x1b[?25l\x1b[?1000;1006h\x1b[3b",
            b"\x1b]2;a title\x1b\\x",
            "cut \u{e9}".as_bytes().split_last().unwrap().1,
            b"red: \x1b[3",
            b"t: \x1b]2;ti",
            b"t: \x1b]",
            b"x\x1b",
            b"x\x1b(",
        ] {
            assert_eq!(first_outside(ok), None, "{:?}", String::from_utf8_lossy(ok));
        }
        for (bad, why) in [
            (&b"\x1b[5G"[..], "CHA"),
            (b"\x1b[?1049h\x1b[2J", "ED after 1049"),
            (b"\x1b[?20h", "LNM's private form"),
            (b"\x1b[?1047h", "1047"),
            (b"\x1b[38:5:1m", "SGR's colon form"),
            (b"\x1b[5W", "CTC"),
            (b"\x1b]2;t\x07", "OSC by BEL"),
            (b"\x1b]0;t\x1b\\", "OSC 0"),
            ("\u{9b}1m".as_bytes(), "C1"),
            (b"\x1b[3\x1b[0m", "a cut CSI not last"),
            (b"\x07", "BEL"),
            (b"\xe9x", "a bad byte not last"),
        ] {
            let found = first_outside(bad);
            assert!(found.is_some(), "{why}: {:?}", String::from_utf8_lossy(bad));
        }
    }
}
