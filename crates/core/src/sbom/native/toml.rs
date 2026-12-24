//! A small TOML reader for lockfiles whose nested tables a line-based parser would misread.

use serde_json::{Map, Value};

/// Most levels one key or value may nest; real lockfiles need three. Bounds the recursion here and
/// when the result is dropped.
const MAX_DEPTH: usize = 16;

/// Parse a TOML document. Numbers and dates are kept as the text they are written in.
pub(super) fn parse(text: &str) -> Result<Map<String, Value>, String> {
    let mut reader = Reader { text, at: 0 };
    reader.document().map_err(|reason| {
        let line = text[..reader.at].matches('\n').count() + 1;
        format!("{reason} on line {line}")
    })
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
}

type Read<T> = Result<T, &'static str>;

/// The table at `path`, created if needed. An array of tables stands for its last element.
fn table_at<'t>(
    mut table: &'t mut Map<String, Value>,
    path: &[String],
) -> Read<&'t mut Map<String, Value>> {
    for part in path {
        let value = table
            .entry(part.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        let value = match value {
            Value::Array(items) => items.last_mut().ok_or("a key of an empty array")?,
            other => other,
        };
        table = value.as_object_mut().ok_or("a key of something no table")?;
    }
    Ok(table)
}

/// Set `key` in `table`, which must not have it yet.
fn assign(table: &mut Map<String, Value>, key: &[String], value: Value) -> Read<()> {
    let (last, parents) = key.split_last().ok_or("no key")?;
    let table = table_at(table, parents)?;
    match table.insert(last.clone(), value) {
        Some(_) => Err("duplicate key"),
        None => Ok(()),
    }
}

impl<'a> Reader<'a> {
    fn rest(&self) -> &'a str {
        &self.text[self.at..]
    }

    fn eat(&mut self, token: &str) -> bool {
        let found = self.rest().starts_with(token);
        if found {
            self.at += token.len();
        }
        found
    }

    fn take_while(&mut self, wanted: impl Fn(char) -> bool) -> &'a str {
        let rest = self.rest();
        let taken = &rest[..rest.find(|c| !wanted(c)).unwrap_or(rest.len())];
        self.at += taken.len();
        taken
    }

    fn skip_spaces(&mut self) {
        self.take_while(|c| c == ' ' || c == '\t');
    }

    /// Skip white space, line ends and comments.
    fn skip_blank(&mut self) {
        loop {
            self.take_while(char::is_whitespace);
            if !self.rest().starts_with('#') {
                return;
            }
            self.take_while(|c| c != '\n');
        }
    }

    fn document(&mut self) -> Read<Map<String, Value>> {
        let mut root = Map::new();
        let mut section: Vec<String> = Vec::new();
        loop {
            self.skip_blank();
            if self.rest().is_empty() {
                return Ok(root);
            }
            if self.eat("[[") {
                section = self.key()?;
                if !self.eat("]]") {
                    return Err("unclosed table header");
                }
                let (last, parents) = section.split_last().ok_or("no key")?;
                let list = table_at(&mut root, parents)?
                    .entry(last.clone())
                    .or_insert_with(|| Value::Array(Vec::new()));
                let list = list.as_array_mut().ok_or("a table is no array")?;
                list.push(Value::Object(Map::new()));
            } else if self.eat("[") {
                section = self.key()?;
                if !self.eat("]") {
                    return Err("unclosed table header");
                }
                table_at(&mut root, &section)?;
            } else {
                let (key, value) = self.assignment(0)?;
                assign(table_at(&mut root, &section)?, &key, value)?;
            }
            self.skip_spaces();
            if !(self.rest().is_empty() || self.rest().starts_with(['\n', '\r', '#'])) {
                return Err("unexpected content");
            }
        }
    }

    fn assignment(&mut self, depth: usize) -> Read<(Vec<String>, Value)> {
        let key = self.key()?;
        if !self.eat("=") {
            return Err("expected `=`");
        }
        self.skip_spaces();
        Ok((key, self.value(depth)?))
    }

    /// A dotted key and the spaces around it.
    fn key(&mut self) -> Read<Vec<String>> {
        let mut parts = Vec::new();
        loop {
            self.skip_spaces();
            parts.push(match self.rest().chars().next() {
                Some('"' | '\'') => self.string()?,
                _ => {
                    let bare =
                        self.take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
                    if bare.is_empty() {
                        return Err("expected a key");
                    }
                    bare.to_string()
                }
            });
            if parts.len() > MAX_DEPTH {
                return Err("too deeply nested");
            }
            self.skip_spaces();
            if !self.eat(".") {
                return Ok(parts);
            }
        }
    }

    fn value(&mut self, depth: usize) -> Read<Value> {
        if depth > MAX_DEPTH {
            return Err("too deeply nested");
        }
        if self.rest().starts_with(['"', '\'']) {
            return self.string().map(Value::String);
        }
        if self.eat("[") {
            let mut items = Vec::new();
            loop {
                self.skip_blank();
                if self.eat("]") {
                    return Ok(Value::Array(items));
                }
                items.push(self.value(depth + 1)?);
                self.skip_blank();
                if !self.eat(",") && !self.rest().starts_with(']') {
                    return Err("unclosed array");
                }
            }
        }
        if self.eat("{") {
            let mut table = Map::new();
            loop {
                self.skip_blank();
                if self.eat("}") {
                    return Ok(Value::Object(table));
                }
                let (key, value) = self.assignment(depth + 1)?;
                assign(&mut table, &key, value)?;
                self.skip_blank();
                if !self.eat(",") && !self.rest().starts_with('}') {
                    return Err("unclosed inline table");
                }
            }
        }
        // A date may have a space in front of its time.
        let bare = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '_' | '.' | ':');
        match self.take_while(bare) {
            "" => Err("expected a value"),
            "true" => Ok(Value::Bool(true)),
            "false" => Ok(Value::Bool(false)),
            text => {
                let after = self.rest().strip_prefix(' ').unwrap_or("");
                let is_date = text.len() == 10 && text.as_bytes()[4] == b'-';
                if is_date && after.starts_with(|c: char| c.is_ascii_digit()) {
                    self.at += 1;
                    let time = self.take_while(bare);
                    return Ok(Value::String(format!("{text} {time}")));
                }
                Ok(Value::String(text.to_string()))
            }
        }
    }

    fn string(&mut self) -> Read<String> {
        let quote = if self.rest().starts_with('"') {
            "\""
        } else {
            "'"
        };
        let triple = quote.repeat(3);
        let multiline = self.eat(&triple);
        if multiline {
            let _ = self.eat("\r\n") || self.eat("\n");
        } else {
            self.eat(quote);
        }
        let mut out = String::new();
        loop {
            if multiline && self.rest().starts_with(&triple) {
                // Up to two quotes may stand in front of the closing three.
                while self.rest()[3..].starts_with(quote) {
                    self.at += 1;
                    out.push_str(quote);
                }
                self.at += 3;
                return Ok(out);
            }
            if !multiline && self.eat(quote) {
                return Ok(out);
            }
            let c = self.rest().chars().next().ok_or("unterminated string")?;
            if c == '\n' && !multiline {
                return Err("unterminated string");
            }
            self.at += c.len_utf8();
            if c == '\\' && quote == "\"" {
                self.escape(&mut out)?;
            } else {
                out.push(c);
            }
        }
    }

    fn escape(&mut self, out: &mut String) -> Read<()> {
        let c = self.rest().chars().next().ok_or("unterminated string")?;
        if c.is_whitespace() {
            // The end of a line in a multi-line string: the text goes on at the next word.
            self.take_while(char::is_whitespace);
            return Ok(());
        }
        self.at += c.len_utf8();
        let digits = match c {
            'x' => 2,
            'u' => 4,
            'U' => 8,
            _ => {
                out.push(match c {
                    'b' => '\u{8}',
                    't' => '\t',
                    'n' => '\n',
                    'f' => '\u{c}',
                    'r' => '\r',
                    'e' => '\u{1b}',
                    '"' | '\\' => c,
                    _ => return Err("unknown escape"),
                });
                return Ok(());
            }
        };
        let hex = self.rest().get(..digits).ok_or("unknown escape")?;
        let code = u32::from_str_radix(hex, 16).ok().and_then(char::from_u32);
        out.push(code.ok_or("unknown escape")?);
        self.at += digits;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_arrays_and_strings_are_read_as_toml_defines_them() {
        let text = r##"
# comment
top = 'a\b' # comment
"quoted.key".sub = "x\u0041\t"
[[package]]
name = "a"
deps = [
  "b; python_version < \"3\"", # ]
  {name = 'c', on = true},
]
  [[package.wheels]]
  hashes = {sha256 = "1"}
  at = 2024-01-02 03:04:05Z
[package.source]
url = """
one \
   two""""
[[package]]
name = "b"
"##;
        let value = Value::Object(parse(text).expect("TOML"));
        assert_eq!(
            value,
            serde_json::json!({
                "top": "a\\b", "quoted.key": {"sub": "xA\t"},
                "package": [
                    {"name": "a", "deps": ["b; python_version < \"3\"", {"name": "c", "on": true}],
                     "wheels": [{"hashes": {"sha256": "1"}, "at": "2024-01-02 03:04:05Z"}],
                     "source": {"url": "one two\""}},
                    {"name": "b"}
                ]
            })
        );
    }

    #[test]
    fn damaged_and_hostile_documents_are_errors() {
        for text in [
            "a",
            "a = ",
            "a = [1",
            "a = \"x",
            "a = \"x\ny\"",
            "[a",
            "a = 1 2",
            "a = 1\na = 2",
            "a = 1\n[a.b]",
            "a = []\n[a.b]",
            "a = \"\\q\"",
            "a = \"\\u00\u{e9}\"",
            "<html>",
        ] {
            assert!(parse(text).is_err(), "{text}");
        }
        assert!(parse(&format!("a = {}", "[".repeat(100_000))).is_err());
        assert!(parse(&format!("a = {}", "{a=".repeat(100_000))).is_err());
        assert!(parse(&format!("[{}a]", "a.".repeat(100_000))).is_err());
        assert_eq!(parse("a\nb").unwrap_err(), "expected `=` on line 1");
    }
}
