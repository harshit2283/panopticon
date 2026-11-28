//! Decoded views of a field for PII scanning, each byte mapped back to the
//! bytes of the field it came from.
//!
//! Values are often encoded where they are carried: form bodies and URLs
//! percent-encode `@` and `+` (`alice%40example.com`), JSON writers escape
//! them as `\u` escapes (.NET does for `+` by default), HTML writes `&#64;`, and a
//! URL inside a query is encoded twice (`%2540`). The regexes see none of
//! these. Each round decodes JSON escapes, HTML character references and
//! percent-encoding (`+` as a space) once, up to [`ROUNDS`] rounds; the
//! scanner reads the field as captured and the view after every step that
//! changed it (a step can also destroy a value: form decoding reads a raw
//! `+91…` as ` 91…`). A value
//! found in a view is masked in the field as captured, over the bytes it
//! was decoded from (`alice%40example.com` becomes `<EMAIL>`), so the rest
//! of the field is exported as it was sent.

use zeroize::Zeroize;

/// Most decoding rounds (one encoding revealed by another is decoded too).
pub const ROUNDS: usize = 3;

/// A decoded view: its text, and for each byte of it the span
/// (`start..end`) of the captured field it was decoded from.
pub struct View {
    pub text: String,
    map: Vec<(u32, u32)>,
}

impl Drop for View {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}

impl View {
    /// The span of the captured field that the view's bytes `start..end`
    /// (non-empty) came from.
    pub fn source(&self, start: usize, end: usize) -> (usize, usize) {
        (self.map[start].0 as usize, self.map[end - 1].1 as usize)
    }
}

/// Characters a decoding step acts on. `+` alone is not one: it only reads
/// as a space inside form encoding, and the field as captured is scanned
/// too.
pub fn may_decode(text: &str) -> bool {
    text.contains(['%', '\\', '&'])
}

/// The decoded views of `text` after each decoding step that changed it,
/// in order, over at most [`ROUNDS`] rounds. Empty when nothing decodes.
/// Each step's view is kept: the next one can destroy a value the step
/// revealed (`\u002B91…` is `+91…`, which form decoding then reads as
/// ` 91…`).
pub fn views(text: &str) -> Vec<View> {
    let mut out: Vec<View> = Vec::new();
    if !may_decode(text) || u32::try_from(text.len()).is_err() {
        return out;
    }
    for _ in 0..ROUNDS {
        let before = out.len();
        for step in [json_step, html_step, percent_step] {
            let prev = out.last();
            if let Some((bytes, spans)) = step(prev.map_or(text, |v| v.text.as_str())) {
                let next = to_view(bytes, spans, prev);
                out.push(next);
            }
        }
        if out.len() == before || out.last().is_some_and(|v| !may_decode(&v.text)) {
            break;
        }
    }
    out
}

/// One round of percent-decoding alone, mapped (`%XX`, `+` as a space):
/// the view of a query string that the PII corpus labels refer to.
#[cfg(test)]
pub fn percent_view(text: &str) -> View {
    match percent_step(text) {
        Some((bytes, spans)) => to_view(bytes, spans, None),
        None => to_view(
            text.as_bytes().to_vec(),
            (0..text.len()).map(|i| (i, i + 1)).collect(),
            None,
        ),
    }
}

/// A step's output (bytes, each with its span in the step's input) as a
/// view of the captured field: spans composed through `prev` (the view the
/// step read, None for the field itself), invalid UTF-8 replaced by U+FFFD
/// mapped to the invalid bytes.
fn to_view(mut bytes: Vec<u8>, spans: Vec<(usize, usize)>, prev: Option<&View>) -> View {
    let compose = |(s, e): (usize, usize)| -> (u32, u32) {
        match prev {
            Some(p) => (p.map[s].0, p.map[e - 1].1),
            None => (s as u32, e as u32),
        }
    };
    let mut text = String::with_capacity(bytes.len());
    let mut map = Vec::with_capacity(bytes.len());
    let mut at = 0;
    for chunk in bytes.utf8_chunks() {
        let valid = chunk.valid();
        text.push_str(valid);
        map.extend(spans[at..at + valid.len()].iter().copied().map(compose));
        at += valid.len();
        let invalid = chunk.invalid();
        if !invalid.is_empty() {
            let (s, _) = spans[at];
            let (_, e) = spans[at + invalid.len() - 1];
            let src = compose((s, e));
            text.push('\u{FFFD}');
            map.extend([src; 3]);
            at += invalid.len();
        }
    }
    bytes.zeroize();
    View { text, map }
}

/// A decoding step's output: its bytes, each with the span of the step's
/// input it came from.
type Decoded = (Vec<u8>, Vec<(usize, usize)>);

/// Pushes `c` as UTF-8, every byte mapped to `span`.
fn push_char(out: &mut Vec<u8>, spans: &mut Vec<(usize, usize)>, c: char, span: (usize, usize)) {
    let mut buf = [0u8; 4];
    for &b in c.encode_utf8(&mut buf).as_bytes() {
        out.push(b);
        spans.push(span);
    }
}

/// JSON string escapes (`\uXXXX` with surrogate pairs, `\"`, `\\`, `\/`;
/// `\b`, `\f`, `\n`, `\r`, `\t` as a space), or None when there are none.
/// An escape that is not one is kept as it is.
fn json_step(text: &str) -> Option<Decoded> {
    if !text.contains('\\') {
        return None;
    }
    let b = text.as_bytes();
    let hex4 = |i: usize| -> Option<u32> {
        let h = text.get(i..i + 4)?;
        h.bytes()
            .all(|c| c.is_ascii_hexdigit())
            .then(|| u32::from_str_radix(h, 16).ok())
            .flatten()
    };
    let mut out = Vec::with_capacity(b.len());
    let mut spans = Vec::with_capacity(b.len());
    let mut changed = false;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            let simple = match b[i + 1] {
                b'"' => Some('"'),
                b'\\' => Some('\\'),
                b'/' => Some('/'),
                b'b' | b'f' | b'n' | b'r' | b't' => Some(' '),
                _ => None,
            };
            if let Some(c) = simple {
                push_char(&mut out, &mut spans, c, (i, i + 2));
                i += 2;
                changed = true;
                continue;
            }
            if b[i + 1] == b'u'
                && let Some(hi) = hex4(i + 2)
            {
                let mut end = i + 6;
                let mut code = hi;
                if (0xD800..0xDC00).contains(&hi)
                    && b.get(end) == Some(&b'\\')
                    && b.get(end + 1) == Some(&b'u')
                    && let Some(lo) = hex4(end + 2)
                    && (0xDC00..0xE000).contains(&lo)
                {
                    code = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                    end += 6;
                }
                let c = char::from_u32(code).unwrap_or('\u{FFFD}');
                push_char(&mut out, &mut spans, c, (i, end));
                i = end;
                changed = true;
                continue;
            }
        }
        out.push(b[i]);
        spans.push((i, i + 1));
        i += 1;
    }
    changed.then_some((out, spans))
}

/// HTML character references (`&#64;`, `&#x40;`, and the named ones that
/// spell the characters of an address or number: `&amp;`, `&quot;`,
/// `&apos;`, `&lt;`, `&gt;`, `&nbsp;`, `&commat;`, `&plus;`, `&period;`,
/// `&lowbar;`, `&hyphen;`, `&colon;`, `&sol;`), or None when there are
/// none.
fn html_step(text: &str) -> Option<Decoded> {
    if !text.contains('&') {
        return None;
    }
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut spans = Vec::with_capacity(b.len());
    let mut changed = false;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'&'
            && let Some(semi) = b[i + 1..(i + 12).min(b.len())]
                .iter()
                .position(|&c| c == b';')
                .map(|p| i + 1 + p)
        {
            let body = &text[i + 1..semi];
            let c = if let Some(num) = body.strip_prefix('#') {
                match num.strip_prefix(['x', 'X']) {
                    Some(hex) => u32::from_str_radix(hex, 16).ok(),
                    None => num.parse().ok(),
                }
                .and_then(char::from_u32)
            } else {
                match body {
                    "amp" => Some('&'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "nbsp" => Some(' '),
                    "commat" => Some('@'),
                    "plus" => Some('+'),
                    "period" => Some('.'),
                    "lowbar" => Some('_'),
                    "hyphen" => Some('-'),
                    "colon" => Some(':'),
                    "sol" => Some('/'),
                    _ => None,
                }
            };
            if let Some(c) = c {
                push_char(&mut out, &mut spans, c, (i, semi + 1));
                i = semi + 1;
                changed = true;
                continue;
            }
        }
        out.push(b[i]);
        spans.push((i, i + 1));
        i += 1;
    }
    changed.then_some((out, spans))
}

/// `%XX` escapes and `+` (form encoding) decoded, or None when there is
/// nothing to decode. An invalid escape is kept as it is.
fn percent_step(text: &str) -> Option<Decoded> {
    if !text.contains(['%', '+']) {
        return None;
    }
    let b = text.as_bytes();
    let hex = |c: u8| (c as char).to_digit(16);
    let mut out = Vec::with_capacity(b.len());
    let mut spans = Vec::with_capacity(b.len());
    let mut changed = false;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                    out.push((h * 16 + l) as u8);
                    spans.push((i, i + 3));
                    i += 3;
                    changed = true;
                    continue;
                }
                out.push(b'%');
                spans.push((i, i + 1));
            }
            b'+' => {
                out.push(b' ');
                spans.push((i, i + 1));
                changed = true;
            }
            c => {
                out.push(c);
                spans.push((i, i + 1));
            }
        }
        i += 1;
    }
    changed.then_some((out, spans))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(s: &str) -> Vec<String> {
        views(s).iter().map(|v| v.text.clone()).collect()
    }

    #[test]
    fn decodes_each_encoding_and_maps_back() {
        assert_eq!(texts("a%40b.com"), ["a@b.com"]);
        assert_eq!(texts("x%2540y.org"), ["x%40y.org", "x@y.org"]);
        assert_eq!(texts(r"c\u0040d.io"), ["c@d.io"]);
        assert_eq!(texts("e&#64;f.io &#x40; &commat;"), ["e@f.io @ @"]);
        assert_eq!(texts(r#"\"q\" \ud83d\ude00"#), ["\"q\" \u{1F600}"]);
        // `%2B` is a `+`, a raw `+` a space, in the same round.
        assert_eq!(texts("%2B91+1"), ["+91 1"]);
        let v = &views("p=%2B91&e=a%40b.c")[0];
        let at = v.text.find('@').unwrap();
        assert_eq!(v.source(at, at + 1), (11, 14));
        let e = v.text.len();
        assert_eq!(v.source(at - 1, e), (10, 17));
        assert_eq!(v.source(2, 5), (2, 7));
    }

    #[test]
    fn malformed_escapes_are_kept() {
        assert!(views("bad%zz %4 \\q &nope; &#xZZ;").is_empty());
        assert!(views("plain text").is_empty());
        assert!(views("%").is_empty());
        assert_eq!(texts("%"), Vec::<String>::new());
        assert_eq!(texts("ab%4"), Vec::<String>::new());
    }

    #[test]
    fn invalid_utf8_maps_to_its_bytes() {
        let v = &views("x%FFy%C3%A9")[0];
        assert_eq!(v.text, "x\u{FFFD}y\u{e9}");
        assert_eq!(v.source(1, 4), (1, 4));
        assert_eq!(v.source(5, 7), (5, 11));
    }

    #[test]
    fn rounds_are_bounded() {
        // Four rounds of encoding: three are decoded.
        assert_eq!(texts("%25252540"), ["%252540", "%2540", "%40"]);
    }
}
