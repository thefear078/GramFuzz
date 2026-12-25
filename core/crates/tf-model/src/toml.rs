//! Minimal zero-dependency TOML parser for `manifest.toml` and `plugin.toml`.
//! Supports comments, `[table]` headers, string literals/basic strings, booleans,
//! integers, and single- or multi-line string arrays.

use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Debug, PartialEq)]
pub enum TomlValue {
    String(String),
    Bool(bool),
    Int(i64),
    Array(Vec<String>),
}

impl TomlValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            TomlValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            TomlValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[String]> {
        match self {
            TomlValue::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TomlDoc {
    pub values: BTreeMap<String, TomlValue>,
}

impl TomlDoc {
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.values.get(key)?.as_str()
    }

    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.values.get(key)?.as_bool()
    }

    pub fn get_string_array(&self, key: &str) -> Vec<String> {
        self.values
            .get(key)
            .and_then(TomlValue::as_array)
            .map(|a| a.to_vec())
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone)]
pub struct TomlError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for TomlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TOML error on line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for TomlError {}

pub fn parse_toml(input: &str) -> Result<TomlDoc, TomlError> {
    let mut doc = TomlDoc::default();
    let mut current_table = String::new();
    let lines: Vec<&str> = input.lines().collect();
    let mut i = 0usize;

    while i < lines.len() {
        let line_no = i + 1;
        let stripped = strip_comment(lines[i]).trim();
        i += 1;

        if stripped.is_empty() {
            continue;
        }

        if stripped.starts_with('[') && stripped.ends_with(']') {
            let name = stripped[1..stripped.len() - 1].trim();
            if name.is_empty() {
                return Err(TomlError {
                    line: line_no,
                    message: "empty table header".into(),
                });
            }
            current_table = name.to_string();
            continue;
        }

        let Some(eq_idx) = stripped.find('=') else {
            return Err(TomlError {
                line: line_no,
                message: format!("expected key = value, got '{stripped}'"),
            });
        };

        let raw_key = stripped[..eq_idx].trim();
        let mut raw_val = stripped[eq_idx + 1..].trim().to_string();

        if raw_val.starts_with('[') && !raw_val.ends_with(']') {
            while i < lines.len() {
                let cont = strip_comment(lines[i]).trim();
                i += 1;
                raw_val.push(' ');
                raw_val.push_str(cont);
                if cont.ends_with(']') {
                    break;
                }
            }
        }

        let full_key = if current_table.is_empty() {
            raw_key.to_string()
        } else {
            format!("{current_table}.{raw_key}")
        };

        let value = parse_toml_value(&raw_val, line_no)?;
        doc.values.insert(full_key, value);
    }

    Ok(doc)
}

fn strip_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut prev_escape = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if ch == '\\' && !prev_escape {
                prev_escape = true;
                continue;
            }
            if ch == '"' && !prev_escape {
                in_double = false;
            }
            prev_escape = false;
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn parse_toml_value(raw: &str, line: usize) -> Result<TomlValue, TomlError> {
    if raw == "true" {
        return Ok(TomlValue::Bool(true));
    }
    if raw == "false" {
        return Ok(TomlValue::Bool(false));
    }
    if raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2 {
        return Ok(TomlValue::String(unescape_basic(&raw[1..raw.len() - 1])));
    }
    if raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2 {
        return Ok(TomlValue::String(raw[1..raw.len() - 1].to_string()));
    }
    if raw.starts_with('[') && raw.ends_with(']') {
        return parse_string_array(&raw[1..raw.len() - 1], line);
    }
    raw.parse::<i64>()
        .map(TomlValue::Int)
        .map_err(|_| TomlError {
            line,
            message: format!("unsupported TOML value '{raw}'"),
        })
}

fn unescape_basic(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_string_array(inner: &str, line: usize) -> Result<TomlValue, TomlError> {
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut prev_escape = false;

    for ch in inner.chars() {
        if in_double {
            if ch == '\\' && !prev_escape {
                prev_escape = true;
                cur.push(ch);
                continue;
            }
            if ch == '"' && !prev_escape {
                in_double = false;
            }
            prev_escape = false;
            cur.push(ch);
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
            cur.push(ch);
        } else {
            match ch {
                '"' => {
                    in_double = true;
                    cur.push(ch);
                }
                '\'' => {
                    in_single = true;
                    cur.push(ch);
                }
                ',' => {
                    let t = cur.trim();
                    if !t.is_empty() {
                        items.push(extract_array_elem(t, line)?);
                    }
                    cur.clear();
                }
                _ => cur.push(ch),
            }
        }
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        items.push(extract_array_elem(tail, line)?);
    }
    Ok(TomlValue::Array(items))
}

fn extract_array_elem(token: &str, line: usize) -> Result<String, TomlError> {
    if token.starts_with('"') && token.ends_with('"') && token.len() >= 2 {
        Ok(unescape_basic(&token[1..token.len() - 1]))
    } else if token.starts_with('\'') && token.ends_with('\'') && token.len() >= 2 {
        Ok(token[1..token.len() - 1].to_string())
    } else {
        Err(TomlError {
            line,
            message: format!("expected quoted string in array, got '{token}'"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_toml_multiline_and_tables() {
        let src = r#"
id = "secrets-scanner" # inline comment
dry_run = true
cwe = [
    "CWE-798",
    "CWE-312",
]

[plugin]
sha256 = "abc123"
"#;
        let doc = parse_toml(src).expect("valid toml");
        assert_eq!(doc.get_str("id"), Some("secrets-scanner"));
        assert_eq!(doc.get_bool("dry_run"), Some(true));
        assert_eq!(doc.get_string_array("cwe"), vec!["CWE-798", "CWE-312"]);
        assert_eq!(doc.get_str("plugin.sha256"), Some("abc123"));
    }

    #[test]
    fn test_parse_toml_rejects_bad_syntax() {
        assert!(parse_toml("not a kv line").is_err());
        assert!(parse_toml("[]").is_err());
    }
}
