//! **A themed page as a web document** (`APP-CONVENTION-THEME` DRAFT 1 §4.2, §4.3, §11.3) — what a
//! web renderer, live or exporting, hands a browser.
//!
//! **The page is its own document** (§4.3 item 3): `html`, `body` and `:root` select the page and
//! nothing outside it, the page body is the content of `body > main`, and beneath the sheet are the
//! user agent's defaults and nothing else (§11.3). A renderer's frame — its navigation, the site's
//! title — is another document around it (an `iframe`), styled by values only (§5.1).
//!
//! ## Confinement — what Gate G3 audits (§4.2)
//!
//! A `text/css` sheet may reach **only the site's own page document** and **only the site's own
//! assets**. Two mechanisms hold that, and the second is the one that does not depend on parsing:
//!
//! 1. [`compile_sheet`] inlines every `@import` that names an asset of the site (into the layer it
//!    names) and rewrites every `url(…)` that names one to a `data:` URL of its bytes. Anything
//!    else a sheet names — another host, another site, a `..` out of the site — becomes an empty
//!    `data:` URL and loads nothing. This is what makes a sheet that *follows* the rules work.
//! 2. **The document carries a Content-Security-Policy** ([`PAGE_CSP`]) that permits no fetch at
//!    all except `data:` images and fonts (and, exporting, the site's own files beside the page).
//!    So a sheet that *breaks* the rules — a CSS escape that spells `url` past the scanner, an
//!    `image-set("…")` string — still loads nothing, whatever the parser missed.
//!
//! No sheet runs anything: the document is mounted without scripts (the live renderer's sandbox
//! has no `allow-scripts`; an exported page carries `script-src 'none'`).

use crate::blocks::{self, BlockDef, Parsed};
use crate::theme::{css, Scheme, Theme, CSS_MEDIA_TYPE};
use std::collections::BTreeMap;

/// The policy a live page document carries: nothing is fetched; styles are the document's own;
/// images and fonts only as `data:`.
pub const PAGE_CSP: &str =
    "default-src 'none'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; script-src 'none'; base-uri 'none'; form-action 'none'";

/// The policy an **exported** page document carries: as [`PAGE_CSP`], and the page's own figures
/// load from the site's files beside it (`'self'`). A sheet's `url()` is already inlined as
/// `data:`, so `'self'` only ever serves the body's images.
pub const EXPORT_PAGE_CSP: &str =
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; font-src data:; script-src 'none'; base-uri 'none'; form-action 'none'";

/// How deep `@import`s may nest before the rest are dropped.
pub const IMPORT_DEPTH: usize = 8;

/// The media types a sheet may load through `url()` as `data:` (§4.2: fonts and images are site
/// assets). Fonts are deferred by the operator, so a font is allowed to load and nothing ships one.
fn loadable(media_type: &str) -> bool {
    media_type.starts_with("image/") || media_type.starts_with("font/")
}

/// Resolve `reference` (as written in a sheet at `from`, a site-relative path) to a site-relative
/// path, or `None` when it names anything that is not a path inside the site.
pub fn resolve_in_site(from: &str, reference: &str) -> Option<String> {
    let r = reference.trim();
    if r.is_empty()
        || r.contains("://")
        || r.starts_with("//")
        || r.contains(':')
        || r.starts_with('#')
        || r.contains('\\')
    {
        return None;
    }
    let r = r.split(['?', '#']).next().unwrap_or(r);
    let mut parts: Vec<&str> = if let Some(abs) = r.strip_prefix('/') {
        abs.split('/').collect()
    } else {
        let dir = from.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        dir.split('/').chain(r.split('/')).collect()
    };
    let mut out: Vec<&str> = Vec::new();
    for p in parts.drain(..) {
        match p {
            "" | "." => {}
            ".." => {
                out.pop()?;
            }
            seg => out.push(seg),
        }
    }
    (!out.is_empty()).then(|| out.join("/"))
}

/// A site's assets by site-relative path: `(media_type, bytes)`.
pub type AssetLookup<'a> = dyn Fn(&str) -> Option<(String, Vec<u8>)> + 'a;

/// What [`compile_sheet`] reports about a sheet: everything it would not let the sheet reach.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SheetReport {
    /// `(sheet, reference)` — an `@import` or `url()` naming something outside the site, or an
    /// asset of the wrong kind; it loads nothing.
    pub refused: Vec<(String, String)>,
    /// `(sheet, reference)` — named a path in the site that holds no asset.
    pub missing: Vec<(String, String)>,
    /// Every site-relative path the sheet asked for that the lookup did not hold, the sheet itself
    /// included — what a renderer fetching a site's closure over the network fetches next.
    pub wanted: Vec<String>,
}

/// Whether `s` starts with the ASCII `word`, ignoring case — on bytes, so a sheet's non-ASCII text
/// (`content: "→"`) is never sliced inside a character.
fn starts_with_ci(s: &str, word: &str) -> bool {
    s.as_bytes()
        .get(..word.len())
        .is_some_and(|b| b.eq_ignore_ascii_case(word.as_bytes()))
}

/// One quoted string or the raw contents of `url( … )`, unquoted.
fn unquote(s: &str) -> &str {
    let t = s.trim();
    t.strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .or_else(|| t.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')))
        .unwrap_or(t)
}

/// Compile the sheet at site-relative `path` for a page document: `@import`s of the site's own
/// sheets inlined into the layer they name, `url()`s of the site's own images and fonts as `data:`,
/// everything else neutralised. `asset(path)` returns `(media_type, bytes)` for a site asset.
pub fn compile_sheet(
    path: &str,
    asset: &AssetLookup<'_>,
    report: &mut SheetReport,
) -> Option<String> {
    fn go(
        path: &str,
        asset: &AssetLookup<'_>,
        report: &mut SheetReport,
        depth: usize,
        seen: &mut Vec<String>,
    ) -> Option<String> {
        let Some((media, bytes)) = asset(path) else {
            if !report.wanted.iter().any(|w| w == path) {
                report.wanted.push(path.to_string());
            }
            return None;
        };
        if media != CSS_MEDIA_TYPE {
            report
                .refused
                .push((path.to_string(), format!("{media} is not a sheet")));
            return None;
        }
        let text = String::from_utf8_lossy(&bytes).into_owned();
        seen.push(path.to_string());
        let mut out = String::with_capacity(text.len());
        let mut rest = text.as_str();
        // A single pass over the sheet, copying comments verbatim and acting on two things only:
        // an `@import` statement and a `url(` function.
        while !rest.is_empty() {
            if let Some(after) = rest.strip_prefix("/*") {
                let end = after.find("*/").map(|i| i + 2).unwrap_or(after.len());
                out.push_str("/*");
                out.push_str(&after[..end]);
                rest = &after[end..];
                continue;
            }
            if starts_with_ci(rest, "@import") {
                let end = rest.find(';').map(|i| i + 1).unwrap_or(rest.len());
                let stmt = &rest[7..end].trim_end_matches(';');
                rest = &rest[end..];
                let stmt = stmt.trim();
                // `"x"` or `url(x)`, then optionally `layer(name)` (or a bare `layer`).
                let (target, tail) = if let Some(u) = stmt.strip_prefix("url(") {
                    let close = u.find(')').unwrap_or(u.len());
                    (
                        unquote(&u[..close]).to_string(),
                        u.get(close + 1..).unwrap_or("").trim(),
                    )
                } else if let Some(q) = stmt.chars().next().filter(|c| *c == '"' || *c == '\'') {
                    let body = &stmt[1..];
                    let close = body.find(q).unwrap_or(body.len());
                    (
                        body[..close].to_string(),
                        body.get(close + 1..).unwrap_or("").trim(),
                    )
                } else {
                    (String::new(), stmt)
                };
                let layer = tail
                    .strip_prefix("layer(")
                    .and_then(|l| l.split_once(')'))
                    .map(|(n, _)| n.trim().to_string())
                    .filter(|n| {
                        n.bytes().all(|c| {
                            c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.'
                        })
                    });
                let Some(resolved) = resolve_in_site(path, &target) else {
                    report.refused.push((path.to_string(), target));
                    continue;
                };
                if depth >= IMPORT_DEPTH || seen.contains(&resolved) {
                    report.refused.push((path.to_string(), resolved));
                    continue;
                }
                match go(&resolved, asset, report, depth + 1, seen) {
                    Some(inner) => match layer {
                        Some(l) => out.push_str(&format!("@layer {l} {{\n{inner}\n}}\n")),
                        None => {
                            out.push_str(&inner);
                            out.push('\n');
                        }
                    },
                    None => report.missing.push((path.to_string(), resolved)),
                }
                continue;
            }
            if starts_with_ci(rest, "url(") {
                let after = &rest[4..];
                let close = after.find(')').unwrap_or(after.len());
                let target = unquote(&after[..close]).to_string();
                rest = after.get(close + 1..).unwrap_or("");
                let resolved = resolve_in_site(path, &target);
                let held = resolved.as_ref().and_then(|p| asset(p));
                if let (Some(p), None) = (&resolved, &held) {
                    if !report.wanted.contains(p) {
                        report.wanted.push(p.clone());
                    }
                }
                let data = held.filter(|(m, _)| loadable(m));
                match data {
                    Some((m, b)) => out.push_str(&format!("url(\"{}\")", data_url(&m, &b))),
                    None => {
                        report.refused.push((path.to_string(), target));
                        out.push_str("url(\"data:,\")");
                    }
                }
                continue;
            }
            let c = rest.chars().next().expect("non-empty");
            out.push(c);
            rest = &rest[c.len_utf8()..];
        }
        seen.pop();
        Some(out)
    }
    go(path, asset, report, 0, &mut Vec::new())
}

/// A site's look, read from a tree: its theme record, and the first sheet this renderer applies,
/// compiled for the page document.
#[derive(Debug, Clone, PartialEq)]
pub struct SiteLook {
    pub theme: Theme,
    /// The compiled `text/css` sheet, or `None`: the theme ranks none, or it could not be read —
    /// the values alone apply (§4.1).
    pub sheet: Option<String>,
    pub report: SheetReport,
}

/// The tree path the manifest's `theme` names, under `site_prefix` (`/{peer}/sites/{site}/`), or
/// `None` when it names nothing inside the site (§6.2: such a theme is ignored).
pub fn theme_path(
    manifest: &crate::site_format::SiteManifest,
    site_prefix: &str,
) -> Option<String> {
    let link = manifest.theme.as_deref()?;
    resolve_in_site("", link).map(|rel| format!("{site_prefix}{rel}"))
}

/// Read the site's look through `read` (an entity at a full tree path): the `app/theme` the
/// manifest names (§6.2), and its first `text/css` sheet compiled against the site's own assets.
/// A sheet asset held as a pointer is not read here (every sheet measured is far under EMBED §3's
/// inline ceiling); it is reported `wanted`, and the values still apply.
pub fn site_look(
    manifest: &crate::site_format::SiteManifest,
    site_prefix: &str,
    read: &dyn Fn(&str) -> Option<entity_entity::Entity>,
) -> Option<SiteLook> {
    let entity = read(&theme_path(manifest, site_prefix)?)?;
    if entity.entity_type != crate::theme::THEME_TYPE {
        return None;
    }
    let theme = Theme::from_entity(&entity);
    let asset = |rel: &str| {
        let e = read(&format!("{site_prefix}{rel}"))?;
        (e.entity_type == crate::site_format::SITE_ASSET_TYPE).then_some(())?;
        let a = crate::site_format::SiteAsset::from_entity(&e);
        Some((a.media_type.clone(), a.inline_bytes()?.to_vec()))
    };
    let mut report = SheetReport::default();
    let sheet = theme
        .sheet_for(&[CSS_MEDIA_TYPE])
        .and_then(|s| compile_sheet(&s.href, &asset, &mut report));
    Some(SiteLook {
        theme,
        sheet,
        report,
    })
}

/// `data:<media>;base64,<bytes>`.
pub fn data_url(media_type: &str, bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(bytes.len() * 4 / 3 + 32);
    s.push_str("data:");
    s.push_str(media_type);
    s.push_str(";base64,");
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                s.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// The values layer for a page (§3.3, §3.4, §11.3): `values` and the default scheme on `:root`,
/// each scheme the theme gives under the reader's `prefers-color-scheme`, and each block's own
/// values on its exact walk.
pub fn value_layer(
    theme: &Theme,
    renderer: &crate::theme::Values,
    parsed: &Parsed,
    defs: &BTreeMap<String, BlockDef>,
) -> String {
    let mut root = renderer.clone();
    root.extend(theme.values_in_force(None));
    let walks: Vec<(Vec<String>, crate::theme::Values)> =
        blocks::block_walks(&parsed.children, defs)
            .into_iter()
            .map(|w| {
                let own = theme.block_values(&w);
                (w, own)
            })
            .collect();
    let mut out = css::value_rules(&root, &walks);
    for scheme in [Scheme::Light, Scheme::Dark] {
        if theme.schemes.contains_key(&scheme) && theme.default_scheme != Some(scheme) {
            let set = theme.values_in_force(Some(scheme));
            out.push_str(&format!(
                "\n@media (prefers-color-scheme: {}) {{ @layer {} {{ :root {{ {} }} }} }}",
                scheme.as_str(),
                css::VALUES_LAYER,
                css::custom_properties(&set)
            ));
        }
    }
    out
}

/// What goes into a page document.
pub struct PageDocument<'a> {
    pub lang: &'a str,
    pub title: &'a str,
    /// [`value_layer`]'s output.
    pub values_css: &'a str,
    /// The compiled sheet, or the renderer's own page look where the theme has none it can apply
    /// (§4.1: the values alone; the renderer's page look reads them).
    pub sheet_css: &'a str,
    /// The page body as [`blocks::project`] made it.
    pub body_html: &'a str,
    /// [`PAGE_CSP`] or [`EXPORT_PAGE_CSP`].
    pub csp: &'a str,
    /// Links leave the frame for the window above it (`<base target="_top">`): an exported page,
    /// whose frame is a document of its own. The live renderer routes links itself.
    pub links_to_top: bool,
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

impl PageDocument<'_> {
    /// The document §4.3 fixes. A `</style` inside a sheet would end the element and let the rest
    /// be markup, so it is broken up; nothing else of the sheet is touched here.
    pub fn render(&self) -> String {
        let guard = |s: &str| {
            s.replace("</style", "<\\/style")
                .replace("</STYLE", "<\\/STYLE")
        };
        format!(
            "<!DOCTYPE html>\n<html lang=\"{lang}\">\n<head>\n<meta charset=\"utf-8\">\n\
             <meta http-equiv=\"Content-Security-Policy\" content=\"{csp}\">\n\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n{base}\
             <title>{title}</title>\n<style>\n{values}\n</style>\n<style>\n{sheet}\n</style>\n\
             </head>\n<body>\n<main>\n{body}</main>\n</body>\n</html>\n",
            lang = esc(self.lang),
            csp = esc(self.csp),
            base = if self.links_to_top {
                "<base target=\"_top\">\n"
            } else {
                ""
            },
            title = esc(self.title),
            values = guard(self.values_css),
            sheet = guard(self.sheet_css),
            body = self.body_html,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn site(files: &[(&str, &str, &str)]) -> HashMap<String, (String, Vec<u8>)> {
        files
            .iter()
            .map(|(p, m, b)| (p.to_string(), (m.to_string(), b.as_bytes().to_vec())))
            .collect()
    }

    #[test]
    fn a_reference_resolves_only_inside_the_site() {
        assert_eq!(
            resolve_in_site("assets/theme/rubric/theme.css", "../base.css").as_deref(),
            Some("assets/theme/base.css")
        );
        assert_eq!(
            resolve_in_site("assets/theme/a.css", "/assets/x.png").as_deref(),
            Some("assets/x.png")
        );
        assert_eq!(resolve_in_site("assets/a.css", "../../../etc"), None);
        for bad in [
            "https://x/y.png",
            "//x/y",
            "data:image/png;base64,AA",
            "javascript:x",
            "a\\b",
        ] {
            assert_eq!(resolve_in_site("assets/a.css", bad), None, "{bad}");
        }
    }

    /// TH-9 and G3's second bullet: a `url()` outside the site loads nothing; one inside it is
    /// inlined; an `@import` of the site's own sheet lands in its layer.
    #[test]
    fn th9_a_sheet_reaches_only_the_sites_own_assets() {
        let files = site(&[
            ("assets/theme/s/theme.css", "text/css",
             "@layer base, theme;\n@import \"../base.css\" layer(base);\n@import url(https://evil/x.css);\n\
              body { background: url(https://evil/track.png), url('dot.png'); }\n/* url(kept) */"),
            ("assets/theme/base.css", "text/css", "main { margin: 0 }"),
            ("assets/theme/s/dot.png", "image/png", "PNG"),
        ]);
        let get = |p: &str| files.get(p).cloned();
        let mut r = SheetReport::default();
        let css = compile_sheet("assets/theme/s/theme.css", &get, &mut r).unwrap();
        assert!(
            css.contains("@layer base {\nmain { margin: 0 }\n}"),
            "{css}"
        );
        assert!(!css.contains("evil"), "{css}");
        assert!(css.contains("url(\"data:,\")"));
        assert!(css.contains(&format!("url(\"{}\")", data_url("image/png", b"PNG"))));
        assert!(
            css.contains("/* url(kept) */"),
            "comments are copied, not acted on"
        );
        assert_eq!(r.refused.len(), 2, "{r:?}");
    }

    /// Measured on a real sheet: `content: "→"` put a multi-byte character where the scanner
    /// sliced, and the publish panicked.
    #[test]
    fn a_sheet_with_non_ascii_text_compiles() {
        let files = site(&[(
            "a.css",
            "text/css",
            "a::after { content: \"→\"; } b { content: \"é·url\" }",
        )]);
        let get = |p: &str| files.get(p).cloned();
        let mut r = SheetReport::default();
        assert_eq!(
            compile_sheet("a.css", &get, &mut r).as_deref(),
            Some("a::after { content: \"→\"; } b { content: \"é·url\" }")
        );
    }

    #[test]
    fn an_import_cycle_and_a_missing_sheet_are_reported_not_followed() {
        let files = site(&[
            ("a.css", "text/css", "@import \"b.css\";"),
            ("b.css", "text/css", "@import \"a.css\";"),
        ]);
        let get = |p: &str| files.get(p).cloned();
        let mut r = SheetReport::default();
        assert!(compile_sheet("a.css", &get, &mut r).is_some());
        assert_eq!(r.refused, [("b.css".to_string(), "a.css".to_string())]);
        let mut r = SheetReport::default();
        assert!(compile_sheet("none.css", &get, &mut r).is_none());
    }

    #[test]
    fn the_document_is_the_page_and_a_sheet_cannot_close_its_style() {
        let doc = PageDocument {
            lang: "en",
            title: "T <x>",
            values_css: ":root{}",
            sheet_css: "body{} </style><script>x</script>",
            body_html: "<p>hi</p>\n",
            csp: PAGE_CSP,
            links_to_top: true,
        }
        .render();
        assert!(doc.contains("<body>\n<main>\n<p>hi</p>\n</main>\n</body>"));
        assert!(!doc.contains("</style><script>"));
        assert!(doc.contains("Content-Security-Policy"));
        assert!(doc.contains("<base target=\"_top\">"));
        assert!(doc.contains("<title>T &lt;x&gt;</title>"));
    }

    /// TH-12's reading half: the theme the manifest names resolves inside the site, its sheet and
    /// imports from the site's assets; a sheet not yet held is `wanted`.
    #[test]
    fn th12_a_sites_look_is_read_from_its_own_subgraph() {
        use crate::site_format::{SiteAsset, SiteManifest};
        let pre = "/p/sites/s/";
        let mut theme = Theme {
            title: "t".into(),
            ..Default::default()
        };
        theme.sheets.push(crate::theme::SheetRef {
            media_type: CSS_MEDIA_TYPE.into(),
            href: "assets/theme/a.css".into(),
        });
        let mut tree: HashMap<String, entity_entity::Entity> = HashMap::new();
        tree.insert(format!("{pre}theme"), theme.to_entity());
        let mut m = SiteManifest::new("s", "S", "index", vec![]);
        m.theme = Some("/theme".into());
        let read = |p: &str| tree.get(p).cloned();
        let look = site_look(&m, pre, &read).unwrap();
        assert_eq!(look.sheet, None);
        assert_eq!(look.report.wanted, ["assets/theme/a.css"]);

        tree.insert(
            format!("{pre}assets/theme/a.css"),
            SiteAsset::inline("text/css", b"@import \"b.css\" layer(x); p{}".to_vec()).to_entity(),
        );
        tree.insert(
            format!("{pre}assets/theme/b.css"),
            SiteAsset::inline("text/css", b"main{}".to_vec()).to_entity(),
        );
        let read = |p: &str| tree.get(p).cloned();
        let look = site_look(&m, pre, &read).unwrap();
        assert_eq!(look.sheet.as_deref(), Some("@layer x {\nmain{}\n}\n p{}"));
        assert!(look.report.wanted.is_empty());

        m.theme = Some("../other/theme".into());
        assert!(
            site_look(&m, pre, &read).is_none(),
            "a theme outside the site is ignored"
        );
    }

    #[test]
    fn base64_matches_the_standard_alphabet() {
        assert_eq!(data_url("a/b", b"Man"), "data:a/b;base64,TWFu");
        assert_eq!(data_url("a/b", b"Ma"), "data:a/b;base64,TWE=");
        assert_eq!(data_url("a/b", b"M"), "data:a/b;base64,TQ==");
    }
}
