//! **The theme record** (`APP-CONVENTION-THEME` DRAFT 1 §3, with Amendment 1 §11) — a site's look,
//! as data every renderer can read.
//!
//! A theme is an `app/theme` record: **theme values** first (named, typed, format-neutral: a colour,
//! a font list, a number, a length), light and dark sets over them, per-block values, and ranked
//! **sheets** after. A renderer with native controls reads the values; a web renderer also applies
//! the first sheet it declares and can confine (§4). The page must read with neither (§1).
//!
//! **Each value has a form, and a value that misses its form is ignored** (§3.2). The form is what
//! makes a value safe to hand to any renderer: a colour cannot carry `url(…)`, and a family name
//! cannot close a declaration (§11.1). So the record is kept **as authored** ([`RawValue`]), and
//! [`clean`] is the one place a value becomes a [`ThemeValue`] a renderer may write.
//!
//! [`css`] is the web projection: the values as custom properties in a cascade layer declared
//! before any sheet's (§4.3 item 4, §11.3).
//!
//! Say *theme value*, never *token*: in this corpus a token is the capability token.

use std::collections::BTreeMap;

use entity_entity::Entity;

/// Entity type for a theme record (§3.1).
pub const THEME_TYPE: &str = "app/theme";

/// The one sheet format defined so far (§4.1).
pub const CSS_MEDIA_TYPE: &str = "text/css";

/// A value's form (§3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Color,
    Font,
    Number,
    Length,
}

/// The core names (§3.2) and their forms. A theme MAY set any of them; a name not here is the
/// theme's own, `snake_case`, and its form is read from its value.
pub const CORE: &[(&str, Form)] = &[
    ("background", Form::Color),
    ("surface", Form::Color),
    ("text", Form::Color),
    ("text_muted", Form::Color),
    ("border", Form::Color),
    ("accent", Form::Color),
    ("on_accent", Form::Color),
    ("link", Form::Color),
    ("font_body", Form::Font),
    ("font_heading", Form::Font),
    ("font_mono", Form::Font),
    ("type_scale", Form::Number),
    ("line_height", Form::Number),
    ("measure", Form::Length),
    ("radius", Form::Length),
    ("space", Form::Length),
];

/// The form a core name must take, or `None` for a theme's own name.
pub fn core_form(name: &str) -> Option<Form> {
    CORE.iter().find(|(n, _)| *n == name).map(|(_, f)| *f)
}

/// The generic families a `font`'s last name may be (§11.2).
pub const GENERICS: &[&str] = &[
    "serif",
    "sans-serif",
    "monospace",
    "system-ui",
    "ui-serif",
    "ui-sans-serif",
    "ui-monospace",
];

/// The plain generic a system generic falls to where the renderer has no system face (§11.2).
/// A table, not a `match … => Some("…")`: core/handler's status-code scan reads that shape as an
/// error enum's wire-code map.
pub fn plain_generic(generic: &str) -> Option<&'static str> {
    const PLAIN: &[(&str, &str)] = &[
        ("system-ui", "sans-serif"),
        ("ui-sans-serif", "sans-serif"),
        ("ui-serif", "serif"),
        ("ui-monospace", "monospace"),
    ];
    PLAIN
        .iter()
        .find(|(g, _)| *g == generic)
        .map(|(_, plain)| *plain)
}

/// A value as authored — kept so the record round-trips byte-for-byte, and so a value that misses
/// its form is *ignored* by a reader rather than lost by a store.
#[derive(Debug, Clone, PartialEq)]
pub enum RawValue {
    Text(String),
    Number(f64),
    List(Vec<String>),
    /// Anything else the author wrote (a map, a bool, a mixed list). Matches no form.
    Other,
}

/// A value that matched its form — the only thing a renderer writes (§3.2).
#[derive(Debug, Clone, PartialEq)]
pub enum ThemeValue {
    /// `#rrggbb` or `#rrggbbaa`.
    Color(String),
    /// Family names, each matching §11.1's form, the last a generic (§11.2).
    Font(Vec<String>),
    Number(f64),
    /// A decimal number and `px` or `em`.
    Length(String),
}

impl ThemeValue {
    pub fn form(&self) -> Form {
        match self {
            ThemeValue::Color(_) => Form::Color,
            ThemeValue::Font(_) => Form::Font,
            ThemeValue::Number(_) => Form::Number,
            ThemeValue::Length(_) => Form::Length,
        }
    }

    pub fn as_color(&self) -> Option<&str> {
        match self {
            ThemeValue::Color(c) => Some(c),
            _ => None,
        }
    }
}

/// The values of one set, as authored.
pub type RawValues = BTreeMap<String, RawValue>;

/// The values that apply, after [`clean`].
pub type Values = BTreeMap<String, ThemeValue>;

fn is_color(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() == 7 || b.len() == 9) && b[0] == b'#' && b[1..].iter().all(u8::is_ascii_hexdigit)
}

fn is_length(s: &str) -> bool {
    let Some(num) = s.strip_suffix("px").or_else(|| s.strip_suffix("em")) else {
        return false;
    };
    let (int, frac) = num.split_once('.').unwrap_or((num, "0"));
    !int.is_empty()
        && !frac.is_empty()
        && int.bytes().all(|c| c.is_ascii_digit())
        && frac.bytes().all(|c| c.is_ascii_digit())
}

/// §11.1: a family name matches `[A-Za-z0-9 ._-]`, one to sixty-four characters.
pub fn is_family_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b" ._-".contains(&c))
}

/// §3.2: a value name is `snake_case`.
pub fn is_value_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
        && !s.ends_with('_')
        && !s.contains("__")
}

/// The form a raw value matches, as the typed value — or `None`.
pub fn typed(raw: &RawValue) -> Option<ThemeValue> {
    match raw {
        RawValue::Number(n) if n.is_finite() => Some(ThemeValue::Number(*n)),
        RawValue::Text(s) if is_color(s) => Some(ThemeValue::Color(s.to_ascii_lowercase())),
        RawValue::Text(s) if is_length(s) => Some(ThemeValue::Length(s.clone())),
        RawValue::List(names) => {
            let (last, families) = names.split_last()?;
            (GENERICS.contains(&last.as_str()) && families.iter().all(|f| is_family_name(f)))
                .then(|| ThemeValue::Font(names.clone()))
        }
        _ => None,
    }
}

/// Why `name = raw` is ignored, or `None` when it applies.
pub fn why_ignored(name: &str, raw: &RawValue) -> Option<String> {
    if !is_value_name(name) {
        return Some(format!("{name}: not a snake_case name"));
    }
    let Some(v) = typed(raw) else {
        return Some(format!("{name}: matches no form"));
    };
    match core_form(name) {
        Some(want) if want != v.form() => Some(format!("{name}: is not a {want:?}")),
        Some(Form::Number)
            if name == "type_scale" && matches!(v, ThemeValue::Number(n) if n < 1.0) =>
        {
            Some(format!("{name}: is below 1"))
        }
        _ => None,
    }
}

/// The values that apply, and why each other one is ignored (TH-5).
pub fn clean(raw: &RawValues) -> (Values, Vec<String>) {
    let mut good = Values::new();
    let mut why = Vec::new();
    for (k, r) in raw {
        match why_ignored(k, r) {
            Some(w) => why.push(w),
            None => {
                good.insert(k.clone(), typed(r).expect("why_ignored passed it"));
            }
        }
    }
    (good, why)
}

/// A scheme (§3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scheme {
    Light,
    Dark,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Light => "light",
            Scheme::Dark => "dark",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "light" => Some(Scheme::Light),
            "dark" => Some(Scheme::Dark),
            _ => None,
        }
    }
}

/// A ranked sheet (§3.1 `sheet-ref`): its format, and a link to an `app/site-asset` of the site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SheetRef {
    pub media_type: String,
    pub href: String,
}

/// An `app/theme` record (§3.1), as authored.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Theme {
    pub title: String,
    pub values: RawValues,
    pub schemes: BTreeMap<Scheme, RawValues>,
    pub default_scheme: Option<Scheme>,
    pub blocks: BTreeMap<String, RawValues>,
    pub sheets: Vec<SheetRef>,
}

impl Theme {
    /// The values in force (§3.3): `values`, then the scheme in force over it — the reader's
    /// preference where there is one and the theme gives that set, else `default_scheme`.
    pub fn values_in_force(&self, preferred: Option<Scheme>) -> Values {
        let mut vs = clean(&self.values).0;
        let pick = preferred
            .filter(|s| self.schemes.contains_key(s))
            .or(self.default_scheme);
        if let Some(set) = pick.and_then(|s| self.schemes.get(&s)) {
            vs.extend(clean(set).0);
        }
        vs
    }

    /// A block's own values (§3.4): those of the first name on its walk the theme gives values
    /// for, applied over the values in force.
    pub fn block_values(&self, walk: &[String]) -> Values {
        walk.iter()
            .find_map(|n| self.blocks.get(n))
            .map(|raw| clean(raw).0)
            .unwrap_or_default()
    }

    /// The first sheet of a format the renderer declares (§4.1) — the renderer still has to be able
    /// to confine it (§4.2) before applying it.
    pub fn sheet_for(&self, media_types: &[&str]) -> Option<&SheetRef> {
        self.sheets
            .iter()
            .find(|s| media_types.contains(&s.media_type.as_str()))
    }

    /// Everything a reader of this record ignores, and what breaks a MUST — for an author, a
    /// publish check, or a log line. Empty means conformant.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.title.is_empty() {
            out.push("title: missing".into());
        }
        out.extend(
            clean(&self.values)
                .1
                .into_iter()
                .map(|w| format!("values.{w}")),
        );
        for (s, set) in &self.schemes {
            out.extend(
                clean(set)
                    .1
                    .into_iter()
                    .map(|w| format!("schemes.{}.{w}", s.as_str())),
            );
        }
        for (b, set) in &self.blocks {
            if !crate::blocks::is_block_name(b) {
                out.push(format!("blocks.{b}: not a block name"));
            }
            out.extend(clean(set).1.into_iter().map(|w| format!("blocks.{b}.{w}")));
        }
        out.extend(self.contrast_failures(4.5));
        out
    }

    /// §3.2's MUST: `text` on `background` and on `surface` at 4.5:1 or more, in `values` and in
    /// each scheme over it (TH-6).
    pub fn contrast_failures(&self, floor: f64) -> Vec<String> {
        let base = clean(&self.values).0;
        let mut sets = vec![("values".to_string(), base.clone())];
        for (s, set) in &self.schemes {
            let mut vs = base.clone();
            vs.extend(clean(set).0);
            sets.push((format!("schemes.{}", s.as_str()), vs));
        }
        let mut out = Vec::new();
        for (where_, vs) in sets {
            let Some(text) = vs.get("text").and_then(ThemeValue::as_color) else {
                continue;
            };
            let page = vs.get("background").and_then(ThemeValue::as_color);
            for ground in ["background", "surface"] {
                if let Some(g) = vs.get(ground).and_then(ThemeValue::as_color) {
                    let r = contrast(text, g, page);
                    if r < floor {
                        out.push(format!(
                            "{where_}: text on {ground} is {r:.2}:1, under {floor}:1"
                        ));
                    }
                }
            }
        }
        out
    }

    // -- codec ----------------------------------------------------------------------------------

    /// Read a record from its JSON form — how an author writes one in a site's source directory.
    pub fn from_json(text: &str) -> Result<Self, String> {
        let v: serde_json::Value =
            serde_json::from_str(text).map_err(|e| format!("theme: not JSON: {e}"))?;
        let obj = v.as_object().ok_or("theme: not a JSON object")?;
        fn raw(v: &serde_json::Value) -> RawValue {
            match v {
                serde_json::Value::String(s) => RawValue::Text(s.clone()),
                serde_json::Value::Number(n) => {
                    n.as_f64().map(RawValue::Number).unwrap_or(RawValue::Other)
                }
                serde_json::Value::Array(a) => a
                    .iter()
                    .map(|x| x.as_str().map(str::to_string))
                    .collect::<Option<Vec<_>>>()
                    .map(RawValue::List)
                    .unwrap_or(RawValue::Other),
                _ => RawValue::Other,
            }
        }
        fn set(v: Option<&serde_json::Value>) -> RawValues {
            v.and_then(|v| v.as_object())
                .map(|m| m.iter().map(|(k, x)| (k.clone(), raw(x))).collect())
                .unwrap_or_default()
        }
        fn sets<K: Ord>(
            v: Option<&serde_json::Value>,
            key: impl Fn(&str) -> Option<K>,
        ) -> BTreeMap<K, RawValues> {
            v.and_then(|v| v.as_object())
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, x)| Some((key(k)?, set(Some(x)))))
                        .collect()
                })
                .unwrap_or_default()
        }
        Ok(Theme {
            title: obj
                .get("title")
                .and_then(|t| t.as_str())
                .unwrap_or_default()
                .to_string(),
            values: set(obj.get("values")),
            schemes: sets(obj.get("schemes"), Scheme::parse),
            default_scheme: obj
                .get("default_scheme")
                .and_then(|s| s.as_str())
                .and_then(Scheme::parse),
            blocks: sets(obj.get("blocks"), |k| Some(k.to_string())),
            sheets: obj
                .get("sheets")
                .and_then(|s| s.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|s| {
                            Some(SheetRef {
                                media_type: s.get("media_type")?.as_str()?.to_string(),
                                href: s.get("ref")?.as_str()?.to_string(),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    pub fn from_entity(entity: &Entity) -> Self {
        let Ok(value) = ciborium::from_reader::<ciborium::Value, _>(entity.data.as_slice()) else {
            return Self::default();
        };
        let Some(map) = value.as_map() else {
            return Self::default();
        };
        fn raw(v: &ciborium::Value) -> RawValue {
            match v {
                ciborium::Value::Text(s) => RawValue::Text(s.clone()),
                ciborium::Value::Float(f) => RawValue::Number(*f),
                ciborium::Value::Integer(i) => i64::try_from(*i)
                    .map(|n| RawValue::Number(n as f64))
                    .unwrap_or(RawValue::Other),
                ciborium::Value::Array(a) => a
                    .iter()
                    .map(|x| x.as_text().map(str::to_string))
                    .collect::<Option<Vec<_>>>()
                    .map(RawValue::List)
                    .unwrap_or(RawValue::Other),
                _ => RawValue::Other,
            }
        }
        fn set(v: &ciborium::Value) -> RawValues {
            v.as_map()
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, x)| Some((k.as_text()?.to_string(), raw(x))))
                        .collect()
                })
                .unwrap_or_default()
        }
        let mut out = Self::default();
        for (k, v) in map {
            match k.as_text() {
                Some("title") => out.title = v.as_text().unwrap_or_default().to_string(),
                Some("values") => out.values = set(v),
                Some("schemes") => {
                    if let Some(m) = v.as_map() {
                        out.schemes = m
                            .iter()
                            .filter_map(|(k, x)| Some((Scheme::parse(k.as_text()?)?, set(x))))
                            .collect();
                    }
                }
                Some("default_scheme") => out.default_scheme = v.as_text().and_then(Scheme::parse),
                Some("blocks") => {
                    if let Some(m) = v.as_map() {
                        out.blocks = m
                            .iter()
                            .filter_map(|(k, x)| Some((k.as_text()?.to_string(), set(x))))
                            .collect();
                    }
                }
                Some("sheets") => {
                    if let Some(a) = v.as_array() {
                        out.sheets = a
                            .iter()
                            .filter_map(|s| {
                                let m = s.as_map()?;
                                let get = |key: &str| {
                                    m.iter()
                                        .find(|(k, _)| k.as_text() == Some(key))
                                        .and_then(|(_, v)| v.as_text())
                                };
                                Some(SheetRef {
                                    media_type: get("media_type")?.to_string(),
                                    href: get("ref")?.to_string(),
                                })
                            })
                            .collect();
                    }
                }
                // MUST-ignore an unknown field (draft item 8, F15).
                _ => {}
            }
        }
        out
    }

    pub fn to_entity(&self) -> Entity {
        use entity_ecf::Value as V;
        fn raw(r: &RawValue) -> Option<V> {
            Some(match r {
                RawValue::Text(s) => V::Text(s.clone()),
                RawValue::Number(n) if n.fract() == 0.0 && n.abs() < 9.0e15 => {
                    entity_ecf::integer(*n as i64)
                }
                RawValue::Number(n) => V::Float(*n),
                RawValue::List(l) => V::Array(l.iter().map(|s| V::Text(s.clone())).collect()),
                RawValue::Other => return None,
            })
        }
        fn set(s: &RawValues) -> V {
            V::Map(
                s.iter()
                    .filter_map(|(k, r)| Some((V::Text(k.clone()), raw(r)?)))
                    .collect(),
            )
        }
        let mut pairs = vec![(V::Text("title".into()), V::Text(self.title.clone()))];
        if !self.values.is_empty() {
            pairs.push((V::Text("values".into()), set(&self.values)));
        }
        if !self.schemes.is_empty() {
            pairs.push((
                V::Text("schemes".into()),
                V::Map(
                    self.schemes
                        .iter()
                        .map(|(s, v)| (V::Text(s.as_str().into()), set(v)))
                        .collect(),
                ),
            ));
        }
        if let Some(s) = self.default_scheme {
            pairs.push((V::Text("default_scheme".into()), V::Text(s.as_str().into())));
        }
        if !self.blocks.is_empty() {
            pairs.push((
                V::Text("blocks".into()),
                V::Map(
                    self.blocks
                        .iter()
                        .map(|(b, v)| (V::Text(b.clone()), set(v)))
                        .collect(),
                ),
            ));
        }
        if !self.sheets.is_empty() {
            pairs.push((
                V::Text("sheets".into()),
                V::Array(
                    self.sheets
                        .iter()
                        .map(|s| {
                            V::Map(vec![
                                (V::Text("media_type".into()), V::Text(s.media_type.clone())),
                                (V::Text("ref".into()), V::Text(s.href.clone())),
                            ])
                        })
                        .collect(),
                ),
            ));
        }
        Entity::new(THEME_TYPE, entity_ecf::to_ecf(&V::Map(pairs))).unwrap()
    }
}

impl entity_sdk_records::obtained::Encodes for Theme {
    fn to_entity(&self) -> Entity {
        Theme::to_entity(self)
    }
}

// -- contrast (§3.2) -------------------------------------------------------------------------------

fn rgba(c: &str) -> (f64, f64, f64, f64) {
    let h = |i: usize| u8::from_str_radix(&c[i..i + 2], 16).unwrap_or(0) as f64 / 255.0;
    let a = if c.len() == 9 { h(7) } else { 1.0 };
    (h(1), h(3), h(5), a)
}

fn over(fg: (f64, f64, f64, f64), bg: (f64, f64, f64)) -> (f64, f64, f64) {
    let (r, g, b, a) = fg;
    (
        r * a + bg.0 * (1.0 - a),
        g * a + bg.1 * (1.0 - a),
        b * a + bg.2 * (1.0 - a),
    )
}

fn luminance((r, g, b): (f64, f64, f64)) -> f64 {
    let lin = |x: f64| {
        if x <= 0.04045 {
            x / 12.92
        } else {
            ((x + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
}

/// The contrast ratio of `fg` on `bg`, by relative luminance. A translucent colour is measured
/// composited over what it sits on (draft item 8, F9): `bg` over `page` (else white), `fg` over
/// the result.
pub fn contrast(fg: &str, bg: &str, page: Option<&str>) -> f64 {
    let ground = page
        .filter(|p| is_color(p))
        .map(|p| over(rgba(p), (1.0, 1.0, 1.0)))
        .unwrap_or((1.0, 1.0, 1.0));
    let b = over(rgba(bg), ground);
    let f = over(rgba(fg), b);
    let (x, y) = (luminance(f), luminance(b));
    (x.max(y) + 0.05) / (x.min(y) + 0.05)
}

/// The web projection (§4.3 item 4, §11.3).
pub mod css {
    use super::{plain_generic, ThemeValue, Values};

    /// The cascade layer the renderer declares before any sheet's (§11.3).
    pub const VALUES_LAYER: &str = "theme-values";

    /// `text_muted` is `--text-muted` (§4.3 item 4).
    pub fn property_name(value_name: &str) -> String {
        format!("--{}", value_name.replace('_', "-"))
    }

    /// A value as CSS. A font is its family names quoted, then the generic unquoted, then the
    /// plain generic after a system one (§11.1, §11.2).
    pub fn value(v: &ThemeValue) -> String {
        match v {
            ThemeValue::Color(c) | ThemeValue::Length(c) => c.clone(),
            ThemeValue::Number(n) => format!("{n}"),
            ThemeValue::Font(names) => {
                let (last, families) = names.split_last().expect("a font has a generic");
                let mut parts: Vec<String> = families.iter().map(|f| format!("\"{f}\"")).collect();
                parts.push(last.clone());
                if let Some(p) = plain_generic(last) {
                    parts.push(p.to_string());
                }
                parts.join(", ")
            }
        }
    }

    /// `--a: v; --b: w` — sorted, so the projection is byte-stable.
    pub fn custom_properties(values: &Values) -> String {
        values
            .iter()
            .map(|(k, v)| format!("{}: {}", property_name(k), value(v)))
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// The values as rules in the values layer: the values in force on `:root`, and each block's
    /// own on a selector matching its exact walk, so a block takes the values of the first name on
    /// its walk and nothing from a shorter walk's rule (TH-14: a sheet's rule over a block's value
    /// wins, which a `style` attribute would not allow).
    pub fn value_rules(root: &Values, blocks: &[(Vec<String>, Values)]) -> String {
        let mut rules = vec![format!(":root {{ {} }}", custom_properties(root))];
        for (walk, own) in blocks {
            if !own.is_empty() {
                rules.push(format!(
                    "div[class=\"{}\"] {{ {} }}",
                    walk.join(" "),
                    custom_properties(own)
                ));
            }
        }
        format!("@layer {VALUES_LAYER} {{\n{}\n}}", rules.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> RawValue {
        RawValue::Text(s.into())
    }

    fn theme(values: &[(&str, RawValue)]) -> Theme {
        Theme {
            title: "t".into(),
            values: values
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
            ..Default::default()
        }
    }

    /// TH-5: a colour holding `url(x)`, a length with an unknown unit and an unknown name are each
    /// ignored, and the rest applies.
    #[test]
    fn th5_a_value_that_misses_its_form_is_ignored_and_the_rest_applies() {
        let t = theme(&[
            ("accent", text("url(x)")),
            ("space", text("4rem")),
            ("Not-Snake", text("#000000")),
            ("text", text("#111111")),
            ("measure", text("38em")),
        ]);
        let (good, why) = clean(&t.values);
        assert_eq!(good.keys().collect::<Vec<_>>(), ["measure", "text"]);
        assert_eq!(why.len(), 3);
    }

    /// TH-6: `text` on `background` at 3:1 is non-conformant.
    #[test]
    fn th6_low_contrast_is_reported() {
        let t = theme(&[("text", text("#949494")), ("background", text("#ffffff"))]);
        let f = t.contrast_failures(4.5);
        assert_eq!(f.len(), 1, "{f:?}");
        let ok = theme(&[("text", text("#222222")), ("background", text("#ffffff"))]);
        assert!(ok.contrast_failures(4.5).is_empty());
        assert!((contrast("#000000", "#ffffff", None) - 21.0).abs() < 0.01);
    }

    /// TH-7: a block's value is the block's override, over the scheme's, over `values`.
    #[test]
    fn th7_block_over_scheme_over_values() {
        let mut t = theme(&[("surface", text("#111111")), ("text", text("#eeeeee"))]);
        t.schemes.insert(
            Scheme::Light,
            [("surface".to_string(), text("#f0f0f0"))].into(),
        );
        t.blocks.insert(
            "hero".into(),
            [("surface".to_string(), text("#000000"))].into(),
        );
        let in_force = t.values_in_force(Some(Scheme::Light));
        assert_eq!(in_force["surface"], ThemeValue::Color("#f0f0f0".into()));
        assert_eq!(
            t.values_in_force(Some(Scheme::Dark))["surface"],
            ThemeValue::Color("#111111".into())
        );
        let walk = vec!["pricing".to_string(), "hero".to_string()];
        assert_eq!(
            t.block_values(&walk)["surface"],
            ThemeValue::Color("#000000".into())
        );
    }

    /// TH-13: a family name with `;`, `}` or a quote — the font is ignored, never written.
    #[test]
    fn th13_a_family_name_that_could_close_a_declaration_is_ignored() {
        for bad in ["A; } body { x", "A\"B", "A}"] {
            let t = theme(&[(
                "font_body",
                RawValue::List(vec![bad.into(), "serif".into()]),
            )]);
            assert!(clean(&t.values).0.is_empty(), "{bad}");
        }
        let ok = theme(&[(
            "font_body",
            RawValue::List(vec!["Iowan Old Style".into(), "ui-serif".into()]),
        )]);
        let v = &clean(&ok.values).0["font_body"];
        assert_eq!(css::value(v), "\"Iowan Old Style\", ui-serif, serif");
        let no_generic = theme(&[("font_body", RawValue::List(vec!["Georgia".into()]))]);
        assert!(clean(&no_generic.values).0.is_empty());
    }

    /// TH-14 (the projection half): block values are rules in the values layer, never attributes.
    #[test]
    fn th14_values_are_layered_rules() {
        let root: Values = [(
            "text_muted".to_string(),
            ThemeValue::Color("#777777".into()),
        )]
        .into();
        let block: Values = [("surface".to_string(), ThemeValue::Color("#000000".into()))].into();
        let css = css::value_rules(&root, &[(vec!["pricing".into(), "features".into()], block)]);
        assert!(css.starts_with("@layer theme-values {"));
        assert!(css.contains(":root { --text-muted: #777777 }"));
        assert!(css.contains("div[class=\"pricing features\"] { --surface: #000000 }"));
    }

    #[test]
    fn the_record_round_trips_through_json_and_cbor() {
        let json = r##"{
          "title": "Rubric",
          "values": { "background": "#f3ead6", "text": "#241c14", "type_scale": 1.25, "space": "16px",
                      "font_body": ["Iowan Old Style", "Georgia", "serif"], "gold": "#b08a3e" },
          "schemes": { "dark": { "background": "#1a140e", "text": "#f3ead6" } },
          "default_scheme": "light",
          "blocks": { "callout": { "surface": "#e8dcbd" } },
          "intensity": { "signature": [] },
          "sheets": [{ "media_type": "text/css", "ref": "theme.css" }]
        }"##;
        let t = Theme::from_json(json).unwrap();
        assert_eq!(t.title, "Rubric");
        assert_eq!(t.sheets[0].href, "theme.css");
        assert!(t.problems().is_empty(), "{:?}", t.problems());
        let e = t.to_entity();
        assert_eq!(e.entity_type, THEME_TYPE);
        assert_eq!(Theme::from_entity(&e), t);
        assert_eq!(t.sheet_for(&["text/css"]).unwrap().href, "theme.css");
        assert!(
            t.sheet_for(&[]).is_none(),
            "TH-8: a renderer that declares none applies the values alone"
        );
    }

    #[test]
    fn value_forms() {
        assert!(
            is_color("#a3231b") && is_color("#a3231bcc") && !is_color("#abc") && !is_color("red")
        );
        assert!(
            is_length("16px")
                && is_length("1.5em")
                && !is_length(".5em")
                && !is_length("16 px")
                && !is_length("2rem")
        );
        assert!(is_value_name("text_muted") && !is_value_name("textMuted") && !is_value_name("_x"));
        assert_eq!(css::value(&ThemeValue::Number(1.25)), "1.25");
        assert_eq!(css::value(&ThemeValue::Number(2.0)), "2");
    }
}
