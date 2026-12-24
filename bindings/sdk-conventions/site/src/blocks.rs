//! **Blocks — the container directive** (`APP-CONVENTION-THEME` DRAFT 1 §2, SITE's container half).
//!
//! A block labels a run of a page's content with a name, **for presentation only**: it lowers to no
//! payload and adds no meaning (§2.2). A page body in base format `markdown` is read for fences
//! *before* it is read as CommonMark (§2.1), and the content between two fences is read on its own
//! (rule 5), so a list either side of a fence is two lists.
//!
//! ```text
//! ::::outer          ← a longer fence nests the shorter ones inside it (rule 3)
//! ::: card
//! Some *markdown*.
//! :::                ← closes `card`, the innermost block whose open fence has no more colons
//! ::::
//! ```
//!
//! Two readings, and every renderer has the first:
//! - **The floor** (§2.3, `[MUST]`): every fence line dropped, the contents kept. A fence is never
//!   shown as text. [`project`] with `blocks = false`.
//! - **Laid out** (§4.3 item 2): a block is `<div class="name walk…">` around its contents.
//!   [`project`] with `blocks = true`.
//!
//! Block names are open (§2.4): a site MAY define a name as `extends` another, and a renderer
//! resolves a block's presentation by [`walk`]ing the chain. No vocabulary lives here.
//!
//! Rendering a run of markdown is the host's (`render` is passed in): this module only splits the
//! body and wraps what the host renders.

use std::collections::BTreeMap;

/// The longest a block name may be (§2.1 `block-name`, "at most 64 characters").
pub const BLOCK_NAME_MAX: usize = 64;

/// How many `extends` steps a walk takes before it stops (§2.4: "after eight steps").
pub const WALK_STEPS: usize = 8;

/// Names a leaf directive owns, which are therefore never a block's (§2.1 rule 6). SITE §3.2
/// gives one today.
pub const RESERVED_NAMES: &[&str] = &["embed"];

/// Whether `name` is a block name: lowercase kebab, starting with a letter, at most 64 characters,
/// and not a leaf directive's name (§2.1).
pub fn is_block_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= BLOCK_NAME_MAX
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && !RESERVED_NAMES.contains(&name)
}

/// A site's definition of a block name (§2.4 `block-def`), from its manifest's `blocks`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockDef {
    /// What the block holds, for an author or an editor.
    pub summary: Option<String>,
    /// The name a renderer falls back to when a theme does not style this one.
    pub extends: Option<String>,
}

/// One piece of a page body read for fences: a run of base-format content, or a block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    /// Base-format content between fences, read on its own (rule 5). Kept verbatim.
    Text(String),
    Block(Block),
}

/// A block (§2.2): a name and the content it labels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub name: String,
    /// The open fence's colon count — what rule 3 compares a close fence against.
    pub colons: usize,
    pub children: Vec<Node>,
}

/// A page body read for fences: the top-level content, and what the reading found that an author
/// should hear about. None of the findings stops a page rendering.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parsed {
    pub children: Vec<Node>,
    /// Lines at column 0 that start with `:::` but are neither an open nor a close fence (draft
    /// item 8, F1: `::: Hero`, `::: {.x}`). They are ordinary content, so they show — a renderer
    /// cannot know which block was meant. `(line number, line)`.
    pub lookalikes: Vec<(usize, String)>,
    /// Close fences that closed nothing (rule 3: dropped). Line numbers.
    pub dropped_closes: Vec<usize>,
    /// Blocks closed because a close fence closed a block around them (draft item 8, F2: rule 3
    /// can pick a block that is not the innermost; everything inside it closes with it).
    pub implicit_closes: Vec<(usize, String)>,
    /// Blocks still open at the end of the body (rule 4: they end there).
    pub unclosed: Vec<String>,
}

impl Parsed {
    /// Whether the body held any block at all — a body with none projects to exactly its one run.
    pub fn has_blocks(&self) -> bool {
        self.children.iter().any(|n| matches!(n, Node::Block(_)))
    }
}

/// `3*":" *WSP` and the rest of the line: the colon count, and what follows the colons.
fn colon_run(line: &str) -> Option<(usize, &str)> {
    let n = line.bytes().take_while(|b| *b == b':').count();
    (n >= 3).then(|| (n, &line[n..]))
}

fn is_wsp(c: char) -> bool {
    c == ' ' || c == '\t'
}

/// An open fence: `3*":" *WSP block-name *WSP *":" *WSP` — the colon count and the name.
fn open_fence(line: &str) -> Option<(usize, &str)> {
    let (colons, rest) = colon_run(line)?;
    let rest = rest.trim_start_matches(is_wsp);
    let end = rest
        .find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
        .unwrap_or(rest.len());
    let (name, tail) = rest.split_at(end);
    // Trailing colons on an open fence are ignored (rule 2), and so is whitespace around them.
    let tail = tail
        .trim_matches(is_wsp)
        .trim_end_matches(':')
        .trim_end_matches(is_wsp);
    (is_block_name(name) && tail.is_empty()).then_some((colons, name))
}

/// A close fence: `3*":" *WSP` — the colon count.
fn close_fence(line: &str) -> Option<usize> {
    let (colons, rest) = colon_run(line)?;
    rest.chars().all(is_wsp).then_some(colons)
}

/// A CommonMark code-fence line (` {0,3}` then ```` ``` ```` or `~~~`): the fence char and length.
fn code_fence(line: &str) -> Option<(char, usize, &str)> {
    let indent = line.bytes().take_while(|b| *b == b' ').count();
    if indent > 3 {
        return None;
    }
    let rest = &line[indent..];
    let c = rest.chars().next()?;
    if c != '`' && c != '~' {
        return None;
    }
    let n = rest.chars().take_while(|x| *x == c).count();
    (n >= 3).then(|| (c, n, &rest[n..]))
}

/// Read a page body for fences (§2.1).
///
/// A fence is a whole line at column 0. That one test carries rule 1's exclusions: a list item's
/// content and an indented code block are indented, and a block quote's lines start with `>`, so
/// none of them is ever at column 0 with `:::`. A column-0 fence directly under a list item ends
/// the list (rule 5) rather than continuing it, which is what the draft asks. Inside a fenced code
/// block nothing is a fence.
pub fn parse(body: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut stack: Vec<Block> = Vec::new();
    let mut text = String::new();
    let mut code: Option<(char, usize)> = None;

    fn push(stack: &mut [Block], root: &mut Vec<Node>, node: Node) {
        match stack.last_mut() {
            Some(b) => b.children.push(node),
            None => root.push(node),
        }
    }
    fn flush(stack: &mut [Block], root: &mut Vec<Node>, text: &mut String) {
        if !text.is_empty() {
            push(stack, root, Node::Text(std::mem::take(text)));
        }
    }
    // Close every block above `at` on the stack, each into the one below it.
    fn close_to(stack: &mut Vec<Block>, root: &mut Vec<Node>, at: usize) {
        while stack.len() > at {
            let b = stack.pop().expect("len > at");
            push(stack, root, Node::Block(b));
        }
    }

    for (i, line) in body.split_inclusive('\n').enumerate() {
        let n = i + 1;
        let bare = line.trim_end_matches(['\n', '\r']);
        if let Some((c, len)) = code {
            if let Some((cc, cn, rest)) = code_fence(bare) {
                if cc == c && cn >= len && rest.trim().is_empty() {
                    code = None;
                }
            }
            text.push_str(line);
            continue;
        }
        if let Some((c, len, _)) = code_fence(bare) {
            code = Some((c, len));
            text.push_str(line);
            continue;
        }
        if let Some((colons, name)) = open_fence(bare) {
            flush(&mut stack, &mut out.children, &mut text);
            stack.push(Block {
                name: name.to_string(),
                colons,
                children: Vec::new(),
            });
            continue;
        }
        if let Some(colons) = close_fence(bare) {
            flush(&mut stack, &mut out.children, &mut text);
            // Rule 3: the innermost open block whose open fence has no more colons.
            match stack.iter().rposition(|b| b.colons <= colons) {
                None => out.dropped_closes.push(n),
                Some(at) => {
                    for inner in &stack[at + 1..] {
                        out.implicit_closes.push((n, inner.name.clone()));
                    }
                    close_to(&mut stack, &mut out.children, at);
                }
            }
            continue;
        }
        if bare.starts_with(":::") {
            out.lookalikes.push((n, bare.to_string()));
        }
        text.push_str(line);
    }
    flush(&mut stack, &mut out.children, &mut text);
    out.unclosed = stack.iter().map(|b| b.name.clone()).collect();
    close_to(&mut stack, &mut out.children, 0);
    out
}

/// A block's walk (§2.4): its name, then each `extends` in turn. It stops at a name with no
/// definition, at a name already seen (a cycle), or after eight steps.
pub fn walk(name: &str, defs: &BTreeMap<String, BlockDef>) -> Vec<String> {
    let mut names = vec![name.to_string()];
    let mut cur = name.to_string();
    for _ in 0..WALK_STEPS {
        let Some(next) = defs.get(&cur).and_then(|d| d.extends.clone()) else {
            break;
        };
        if !is_block_name(&next) || names.contains(&next) {
            break;
        }
        names.push(next.clone());
        cur = next;
    }
    names
}

/// Every distinct walk on a page, in reading order — what a renderer writes a block's own values
/// against (§3.4, §11.3).
pub fn block_walks(children: &[Node], defs: &BTreeMap<String, BlockDef>) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = Vec::new();
    fn go(children: &[Node], defs: &BTreeMap<String, BlockDef>, out: &mut Vec<Vec<String>>) {
        for c in children {
            if let Node::Block(b) = c {
                let w = walk(&b.name, defs);
                if !out.contains(&w) {
                    out.push(w);
                }
                go(&b.children, defs, out);
            }
        }
    }
    go(children, defs, &mut out);
    out
}

/// The page body as HTML: each run rendered on its own by `render` (rule 5), and — with `blocks`
/// — each block as `<div class="name walk…">` around its contents (§4.3 item 2); without, its
/// fences dropped and its contents kept (§2.3, the floor).
///
/// A block's values are never written on its `div` (§11.3); a renderer writes them as rules.
pub fn project(
    parsed: &Parsed,
    render: &mut dyn FnMut(&str) -> String,
    defs: &BTreeMap<String, BlockDef>,
    blocks: bool,
) -> String {
    fn emit(
        children: &[Node],
        render: &mut dyn FnMut(&str) -> String,
        defs: &BTreeMap<String, BlockDef>,
        blocks: bool,
        out: &mut String,
    ) {
        for c in children {
            match c {
                Node::Text(t) => {
                    if !t.trim().is_empty() {
                        out.push_str(&render(t));
                    }
                }
                Node::Block(b) if blocks => {
                    // Every name on a walk is a block name, so it needs no escaping in `class`.
                    out.push_str("<div class=\"");
                    out.push_str(&walk(&b.name, defs).join(" "));
                    out.push_str("\">\n");
                    emit(&b.children, render, defs, blocks, out);
                    out.push_str("</div>\n");
                }
                Node::Block(b) => emit(&b.children, render, defs, blocks, out),
            }
        }
    }
    let mut out = String::new();
    emit(&parsed.children, render, defs, blocks, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(nodes: &[Node]) -> Vec<String> {
        nodes
            .iter()
            .map(|n| match n {
                Node::Text(t) => format!("t:{}", t.trim()),
                Node::Block(b) => format!("{}[{}]", b.name, names(&b.children).join(",")),
            })
            .collect()
    }

    fn defs(pairs: &[(&str, &str)]) -> BTreeMap<String, BlockDef> {
        pairs
            .iter()
            .map(|(n, e)| {
                (
                    n.to_string(),
                    BlockDef {
                        summary: None,
                        extends: Some(e.to_string()),
                    },
                )
            })
            .collect()
    }

    /// TH-1: nested fences by length, equal fences in order, a fence in a code block, an unclosed
    /// block at the end, and a close fence that closes nothing.
    #[test]
    fn th1_nesting_code_unclosed_and_a_close_that_closes_nothing() {
        let p = parse("::::outer\n:::inner\na\n:::\nb\n::::\n");
        assert_eq!(names(&p.children), ["outer[inner[t:a],t:b]"]);

        let p = parse(":::a\n:::b\nx\n:::\ny\n:::\n");
        assert_eq!(
            names(&p.children),
            ["a[b[t:x],t:y]"],
            "equal fences nest in order"
        );

        let p = parse("```\n:::not\n```\n");
        assert_eq!(names(&p.children), ["t:```\n:::not\n```"]);
        assert!(!p.has_blocks());

        let p = parse(":::open\nstill here\n");
        assert_eq!(names(&p.children), ["open[t:still here]"]);
        assert_eq!(p.unclosed, ["open"]);

        let p = parse("x\n:::\ny\n");
        assert_eq!(names(&p.children), ["t:x", "t:y"]);
        assert_eq!(p.dropped_closes, [2]);
    }

    /// A close fence that closes a block around an inner one closes both (F2).
    #[test]
    fn a_close_that_skips_an_open_block_closes_it_too() {
        let p = parse(":::a\n::::b\nx\n:::\n");
        assert_eq!(names(&p.children), ["a[b[t:x]]"]);
        assert_eq!(p.implicit_closes, [(4, "b".to_string())]);
    }

    /// TH-2: a fence directly under a paragraph or between two list items ends them, and the floor
    /// shows the lists with no fence text.
    #[test]
    fn th2_a_fence_ends_what_is_before_it_and_the_floor_drops_it() {
        let body = "- one\n- two\n::: band\n- three\n:::\n";
        let p = parse(body);
        assert_eq!(names(&p.children), ["t:- one\n- two", "band[t:- three]"]);
        let mut runs = Vec::new();
        let floor = project(
            &p,
            &mut |md| {
                runs.push(md.to_string());
                format!("<ul>{}</ul>", md.trim())
            },
            &BTreeMap::new(),
            false,
        );
        assert_eq!(runs.len(), 2, "two runs, so two lists");
        assert!(!floor.contains(":::"), "a fence is never shown as text");
        assert!(!floor.contains("<div"));
    }

    /// TH-3: `::: embed` is not a block.
    #[test]
    fn th3_embed_is_reserved() {
        let p = parse("::: embed\nx\n");
        assert!(!p.has_blocks());
        assert_eq!(p.lookalikes, [(1, "::: embed".to_string())]);
        assert!(!is_block_name("embed"));
    }

    /// TH-4: a walk through `extends`; a cycle and a ninth step end it.
    #[test]
    fn th4_the_walk_ends_at_a_cycle_and_after_eight_steps() {
        assert_eq!(
            walk("pricing", &defs(&[("pricing", "features")])),
            ["pricing", "features"]
        );
        assert_eq!(walk("a", &defs(&[("a", "b"), ("b", "a")])), ["a", "b"]);
        let chain: Vec<(String, String)> = (0..12)
            .map(|i| (format!("n{i}"), format!("n{}", i + 1)))
            .collect();
        let d: BTreeMap<_, _> = chain
            .iter()
            .map(|(n, e)| {
                (
                    n.clone(),
                    BlockDef {
                        summary: None,
                        extends: Some(e.clone()),
                    },
                )
            })
            .collect();
        assert_eq!(walk("n0", &d).len(), 1 + WALK_STEPS);
        assert_eq!(
            walk("plain", &BTreeMap::new()),
            ["plain"],
            "no definition is still a block"
        );
    }

    /// TH-10: `pricing` extending `features` projects to `<div class="pricing features">`.
    #[test]
    fn th10_a_block_projects_to_its_walk() {
        let p = parse("::: pricing\nx\n:::\n");
        let html = project(
            &p,
            &mut |md| format!("<p>{}</p>\n", md.trim()),
            &defs(&[("pricing", "features")]),
            true,
        );
        assert_eq!(html, "<div class=\"pricing features\">\n<p>x</p>\n</div>\n");
    }

    #[test]
    fn open_fence_grammar() {
        // `.unwrap()` against a bare pair, never `Some((n, "name"))`: core/handler's
        // status-code scan reads that shape as a refusal tuple (`StepRefusal`).
        assert_eq!(open_fence("::: hero").unwrap(), (3, "hero"));
        assert_eq!(
            open_fence(":::hero :::").unwrap(),
            (3, "hero"),
            "trailing colons are ignored"
        );
        assert_eq!(open_fence("::::  card-2  ").unwrap(), (4, "card-2"));
        assert_eq!(
            open_fence("::: Hero"),
            None,
            "F1: an uppercase name is a lookalike"
        );
        assert_eq!(open_fence("::: {.x}"), None);
        assert_eq!(open_fence(":: hero"), None);
        assert_eq!(open_fence("::: hero extra"), None);
        assert_eq!(close_fence(":::  "), Some(3));
        assert_eq!(close_fence("::: x"), None);
        assert!(!is_block_name(&"a".repeat(65)));
    }

    #[test]
    fn an_indented_or_quoted_fence_is_content() {
        let p = parse("- item\n  ::: x\n> ::: y\n    ::: z\n");
        assert!(!p.has_blocks());
        assert!(
            p.lookalikes.is_empty(),
            "not at column 0, so not even a lookalike"
        );
    }

    #[test]
    fn walks_are_listed_once_in_reading_order() {
        let p = parse("::: a\n::: b\n:::\n:::\n::: a\n:::\n");
        assert_eq!(
            block_walks(&p.children, &BTreeMap::new()),
            [vec!["a".to_string()], vec!["b".to_string()]]
        );
    }
}
