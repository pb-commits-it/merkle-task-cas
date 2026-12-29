use std::collections::BTreeMap;

use crate::error::{ErrorCode, MtcError};
use crate::limits::ResourceLimits;

/// Strict RFC 8259 JSON AST with UTF-8-sorted object keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(JsonNumber),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

/// Exact RFC 8259 numeric representation preserving integer precision without float drift.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonNumber {
    U64(u64),
    I64(i64),
    Raw(String),
}

impl JsonValue {
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(arr) => Some(arr),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(JsonNumber::U64(n)) => Some(*n),
            _ => None,
        }
    }
}

enum Container {
    Array(Vec<JsonValue>),
    Object {
        map: BTreeMap<String, JsonValue>,
        pending_key: Option<String>,
    },
}

enum Expect {
    Value,
    AfterValue,
    ObjectKeyOrEnd,
    ObjectKey,
    ObjectColon,
    ArrayValueOrEnd,
}

/// Parses strict RFC 8259 JSON iteratively with hard depth, node, and string byte bounds.
///
/// Rejects invalid UTF-8, leading UTF-8 BOM, lone UTF-16 surrogates, unescaped control chars,
/// trailing commas, trailing tokens, and duplicate decoded object keys at every nesting level.
pub fn parse(bytes: &[u8], limits: &ResourceLimits) -> Result<JsonValue, MtcError> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(MtcError::new(
            ErrorCode::JsonSyntax,
            "leading UTF-8 BOM is forbidden in JSON input",
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|e| MtcError::new(ErrorCode::JsonSyntax, format!("invalid UTF-8: {e}")))?;

    let raw = text.as_bytes();
    let mut pos: usize = 0;
    let mut nodes: usize = 0;
    let mut stack: Vec<Container> = Vec::new();
    let mut expect = Expect::Value;
    let mut root: Option<JsonValue> = None;

    loop {
        skip_ws(raw, &mut pos);

        match expect {
            Expect::Value => {
                let b = match raw.get(pos).copied() {
                    Some(b) => b,
                    None => {
                        return Err(MtcError::new(
                            ErrorCode::JsonSyntax,
                            "unexpected end of JSON input while expecting value",
                        ));
                    }
                };
                count_node(&mut nodes, limits)?;
                match b {
                    b'{' => {
                        if stack.len() + 1 > limits.max_json_depth {
                            return Err(MtcError::new(
                                ErrorCode::JsonDepthLimit,
                                format!("JSON nesting depth exceeds {}", limits.max_json_depth),
                            ));
                        }
                        pos += 1;
                        stack.push(Container::Object {
                            map: BTreeMap::new(),
                            pending_key: None,
                        });
                        expect = Expect::ObjectKeyOrEnd;
                    }
                    b'[' => {
                        if stack.len() + 1 > limits.max_json_depth {
                            return Err(MtcError::new(
                                ErrorCode::JsonDepthLimit,
                                format!("JSON nesting depth exceeds {}", limits.max_json_depth),
                            ));
                        }
                        pos += 1;
                        stack.push(Container::Array(Vec::new()));
                        expect = Expect::ArrayValueOrEnd;
                    }
                    b'"' => {
                        let s = parse_string(raw, &mut pos, limits.max_json_string_bytes)?;
                        attach_value(JsonValue::String(s), &mut stack, &mut root)?;
                        expect = Expect::AfterValue;
                    }
                    b't' => {
                        consume_literal(raw, &mut pos, b"true")?;
                        attach_value(JsonValue::Bool(true), &mut stack, &mut root)?;
                        expect = Expect::AfterValue;
                    }
                    b'f' => {
                        consume_literal(raw, &mut pos, b"false")?;
                        attach_value(JsonValue::Bool(false), &mut stack, &mut root)?;
                        expect = Expect::AfterValue;
                    }
                    b'n' => {
                        consume_literal(raw, &mut pos, b"null")?;
                        attach_value(JsonValue::Null, &mut stack, &mut root)?;
                        expect = Expect::AfterValue;
                    }
                    b'-' | b'0'..=b'9' => {
                        let num = parse_number(raw, &mut pos)?;
                        attach_value(JsonValue::Number(num), &mut stack, &mut root)?;
                        expect = Expect::AfterValue;
                    }
                    _ => {
                        return Err(MtcError::new(
                            ErrorCode::JsonSyntax,
                            format!("unexpected byte 0x{b:02x} at offset {pos}"),
                        ));
                    }
                }
            }

            Expect::ArrayValueOrEnd => {
                if raw.get(pos) == Some(&b']') {
                    pos += 1;
                    let completed = pop_array(&mut stack)?;
                    attach_value(JsonValue::Array(completed), &mut stack, &mut root)?;
                    expect = Expect::AfterValue;
                } else {
                    expect = Expect::Value;
                }
            }

            Expect::ObjectKeyOrEnd => {
                if raw.get(pos) == Some(&b'}') {
                    pos += 1;
                    let completed = pop_object(&mut stack)?;
                    attach_value(JsonValue::Object(completed), &mut stack, &mut root)?;
                    expect = Expect::AfterValue;
                } else {
                    expect = Expect::ObjectKey;
                }
            }

            Expect::ObjectKey => {
                if raw.get(pos) != Some(&b'"') {
                    return Err(MtcError::new(
                        ErrorCode::JsonSyntax,
                        format!("expected object key string at offset {pos}"),
                    ));
                }
                let key = parse_string(raw, &mut pos, limits.max_json_string_bytes)?;
                match stack.last_mut() {
                    Some(Container::Object { map, pending_key }) => {
                        if map.contains_key(&key) {
                            return Err(MtcError::new(
                                ErrorCode::JsonDuplicateKey,
                                format!("duplicate JSON object key {key:?}"),
                            ));
                        }
                        *pending_key = Some(key);
                    }
                    _ => {
                        return Err(MtcError::new(
                            ErrorCode::JsonSyntax,
                            "internal parser state mismatch while reading object key",
                        ));
                    }
                }
                expect = Expect::ObjectColon;
            }

            Expect::ObjectColon => {
                if raw.get(pos) != Some(&b':') {
                    return Err(MtcError::new(
                        ErrorCode::JsonSyntax,
                        format!("expected ':' after object key at offset {pos}"),
                    ));
                }
                pos += 1;
                expect = Expect::Value;
            }

            Expect::AfterValue => match stack.last() {
                None => break,
                Some(Container::Array(_)) => match raw.get(pos).copied() {
                    Some(b',') => {
                        pos += 1;
                        expect = Expect::Value;
                    }
                    Some(b']') => {
                        pos += 1;
                        let completed = pop_array(&mut stack)?;
                        attach_value(JsonValue::Array(completed), &mut stack, &mut root)?;
                        expect = Expect::AfterValue;
                    }
                    _ => {
                        return Err(MtcError::new(
                            ErrorCode::JsonSyntax,
                            format!("expected ',' or ']' in JSON array at offset {pos}"),
                        ));
                    }
                },
                Some(Container::Object { .. }) => match raw.get(pos).copied() {
                    Some(b',') => {
                        pos += 1;
                        expect = Expect::ObjectKey;
                    }
                    Some(b'}') => {
                        pos += 1;
                        let completed = pop_object(&mut stack)?;
                        attach_value(JsonValue::Object(completed), &mut stack, &mut root)?;
                        expect = Expect::AfterValue;
                    }
                    _ => {
                        return Err(MtcError::new(
                            ErrorCode::JsonSyntax,
                            format!("expected ',' or '}}' in JSON object at offset {pos}"),
                        ));
                    }
                },
            },
        }
    }

    skip_ws(raw, &mut pos);
    if pos != raw.len() {
        return Err(MtcError::new(
            ErrorCode::JsonSyntax,
            format!("trailing characters after JSON root at offset {pos}"),
        ));
    }

    root.ok_or_else(|| MtcError::new(ErrorCode::JsonSyntax, "empty JSON document"))
}

fn count_node(nodes: &mut usize, limits: &ResourceLimits) -> Result<(), MtcError> {
    *nodes = nodes.saturating_add(1);
    if *nodes > limits.max_json_nodes {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!("JSON node count exceeds {}", limits.max_json_nodes),
        ));
    }
    Ok(())
}

fn attach_value(
    val: JsonValue,
    stack: &mut [Container],
    root: &mut Option<JsonValue>,
) -> Result<(), MtcError> {
    match stack.last_mut() {
        None => {
            if root.is_some() {
                return Err(MtcError::new(
                    ErrorCode::JsonSyntax,
                    "multiple root JSON values",
                ));
            }
            *root = Some(val);
            Ok(())
        }
        Some(Container::Array(arr)) => {
            arr.push(val);
            Ok(())
        }
        Some(Container::Object { map, pending_key }) => {
            let key = pending_key.take().ok_or_else(|| {
                MtcError::new(ErrorCode::JsonSyntax, "missing pending JSON object key")
            })?;
            if map.contains_key(&key) {
                return Err(MtcError::new(
                    ErrorCode::JsonDuplicateKey,
                    format!("duplicate JSON object key {key:?}"),
                ));
            }
            map.insert(key, val);
            Ok(())
        }
    }
}

fn pop_array(stack: &mut Vec<Container>) -> Result<Vec<JsonValue>, MtcError> {
    match stack.pop() {
        Some(Container::Array(arr)) => Ok(arr),
        _ => Err(MtcError::new(
            ErrorCode::JsonSyntax,
            "mismatched closing ']'",
        )),
    }
}

fn pop_object(stack: &mut Vec<Container>) -> Result<BTreeMap<String, JsonValue>, MtcError> {
    match stack.pop() {
        Some(Container::Object {
            map,
            pending_key: None,
        }) => Ok(map),
        _ => Err(MtcError::new(
            ErrorCode::JsonSyntax,
            "mismatched closing '}'",
        )),
    }
}

fn skip_ws(raw: &[u8], pos: &mut usize) {
    while let Some(&b) = raw.get(*pos) {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            *pos += 1;
        } else {
            break;
        }
    }
}

fn consume_literal(raw: &[u8], pos: &mut usize, lit: &[u8]) -> Result<(), MtcError> {
    if raw.get(*pos..*pos + lit.len()) == Some(lit) {
        *pos += lit.len();
        Ok(())
    } else {
        Err(MtcError::new(
            ErrorCode::JsonSyntax,
            format!("invalid JSON literal at offset {}", *pos),
        ))
    }
}

fn parse_string(raw: &[u8], pos: &mut usize, max_bytes: usize) -> Result<String, MtcError> {
    if raw.get(*pos) != Some(&b'"') {
        return Err(MtcError::new(
            ErrorCode::JsonSyntax,
            format!("expected '\"' at offset {}", *pos),
        ));
    }
    *pos += 1;
    let mut out = String::new();

    while let Some(&b) = raw.get(*pos) {
        if b == b'"' {
            *pos += 1;
            return Ok(out);
        }
        if b < 0x20 {
            return Err(MtcError::new(
                ErrorCode::JsonSyntax,
                format!("unescaped control character 0x{b:02x} in JSON string"),
            ));
        }
        if b == b'\\' {
            *pos += 1;
            let esc = raw.get(*pos).copied().ok_or_else(|| {
                MtcError::new(ErrorCode::JsonSyntax, "unterminated escape in JSON string")
            })?;
            *pos += 1;
            let ch = match esc {
                b'"' => '"',
                b'\\' => '\\',
                b'/' => '/',
                b'b' => '\u{0008}',
                b'f' => '\u{000C}',
                b'n' => '\n',
                b'r' => '\r',
                b't' => '\t',
                b'u' => {
                    let u1 = parse_hex4(raw, pos)?;
                    if (0xD800..=0xDBFF).contains(&u1) {
                        if raw.get(*pos..*pos + 2) != Some(b"\\u") {
                            return Err(MtcError::new(
                                ErrorCode::JsonSyntax,
                                "unpaired high UTF-16 surrogate in JSON string",
                            ));
                        }
                        *pos += 2;
                        let u2 = parse_hex4(raw, pos)?;
                        if !(0xDC00..=0xDFFF).contains(&u2) {
                            return Err(MtcError::new(
                                ErrorCode::JsonSyntax,
                                "invalid low UTF-16 surrogate in JSON string",
                            ));
                        }
                        let scalar =
                            0x1_0000 + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
                        char::from_u32(scalar).ok_or_else(|| {
                            MtcError::new(ErrorCode::JsonSyntax, "invalid Unicode scalar value")
                        })?
                    } else if (0xDC00..=0xDFFF).contains(&u1) {
                        return Err(MtcError::new(
                            ErrorCode::JsonSyntax,
                            "unpaired low UTF-16 surrogate in JSON string",
                        ));
                    } else {
                        char::from_u32(u1 as u32).ok_or_else(|| {
                            MtcError::new(ErrorCode::JsonSyntax, "invalid Unicode scalar value")
                        })?
                    }
                }
                _ => {
                    return Err(MtcError::new(
                        ErrorCode::JsonSyntax,
                        format!("invalid escape '\\{}' in JSON string", esc as char),
                    ));
                }
            };
            if out.len() + ch.len_utf8() > max_bytes {
                return Err(MtcError::new(
                    ErrorCode::ResourceLimit,
                    format!("JSON string length exceeds {max_bytes} bytes"),
                ));
            }
            out.push(ch);
        } else if b < 0x80 {
            if out.len() + 1 > max_bytes {
                return Err(MtcError::new(
                    ErrorCode::ResourceLimit,
                    format!("JSON string length exceeds {max_bytes} bytes"),
                ));
            }
            out.push(b as char);
            *pos += 1;
        } else {
            // Input was already validated as UTF-8, so decode the next UTF-8 scalar cleanly.
            let slice = std::str::from_utf8(&raw[*pos..]).map_err(|_| {
                MtcError::new(ErrorCode::JsonSyntax, "invalid UTF-8 in JSON string")
            })?;
            let ch = slice
                .chars()
                .next()
                .ok_or_else(|| MtcError::new(ErrorCode::JsonSyntax, "unterminated JSON string"))?;
            if out.len() + ch.len_utf8() > max_bytes {
                return Err(MtcError::new(
                    ErrorCode::ResourceLimit,
                    format!("JSON string length exceeds {max_bytes} bytes"),
                ));
            }
            out.push(ch);
            *pos += ch.len_utf8();
        }
    }

    Err(MtcError::new(
        ErrorCode::JsonSyntax,
        "unterminated JSON string",
    ))
}

fn parse_hex4(raw: &[u8], pos: &mut usize) -> Result<u16, MtcError> {
    let slice = raw.get(*pos..*pos + 4).ok_or_else(|| {
        MtcError::new(
            ErrorCode::JsonSyntax,
            "truncated \\uXXXX escape in JSON string",
        )
    })?;
    let mut val: u16 = 0;
    for &b in slice {
        let digit = match b {
            b'0'..=b'9' => (b - b'0') as u16,
            b'a'..=b'f' => (b - b'a' + 10) as u16,
            b'A'..=b'F' => (b - b'A' + 10) as u16,
            _ => {
                return Err(MtcError::new(
                    ErrorCode::JsonSyntax,
                    "invalid hex digit in \\uXXXX escape",
                ));
            }
        };
        val = (val << 4) | digit;
    }
    *pos += 4;
    Ok(val)
}

fn parse_number(raw: &[u8], pos: &mut usize) -> Result<JsonNumber, MtcError> {
    let start = *pos;
    let mut is_neg = false;
    let mut is_float = false;

    if raw.get(*pos) == Some(&b'-') {
        is_neg = true;
        *pos += 1;
    }

    match raw.get(*pos).copied() {
        Some(b'0') => {
            *pos += 1;
            if matches!(raw.get(*pos), Some(b'0'..=b'9')) {
                return Err(MtcError::new(
                    ErrorCode::JsonSyntax,
                    "leading zeros are forbidden in JSON numbers",
                ));
            }
        }
        Some(b'1'..=b'9') => {
            *pos += 1;
            while matches!(raw.get(*pos), Some(b'0'..=b'9')) {
                *pos += 1;
            }
        }
        _ => {
            return Err(MtcError::new(
                ErrorCode::JsonSyntax,
                format!("invalid JSON number at offset {start}"),
            ));
        }
    }

    if raw.get(*pos) == Some(&b'.') {
        is_float = true;
        *pos += 1;
        if !matches!(raw.get(*pos), Some(b'0'..=b'9')) {
            return Err(MtcError::new(
                ErrorCode::JsonSyntax,
                format!(
                    "expected fractional digit in JSON number at offset {}",
                    *pos
                ),
            ));
        }
        while matches!(raw.get(*pos), Some(b'0'..=b'9')) {
            *pos += 1;
        }
    }

    if matches!(raw.get(*pos), Some(b'e' | b'E')) {
        is_float = true;
        *pos += 1;
        if matches!(raw.get(*pos), Some(b'+' | b'-')) {
            *pos += 1;
        }
        if !matches!(raw.get(*pos), Some(b'0'..=b'9')) {
            return Err(MtcError::new(
                ErrorCode::JsonSyntax,
                format!("expected exponent digit in JSON number at offset {}", *pos),
            ));
        }
        while matches!(raw.get(*pos), Some(b'0'..=b'9')) {
            *pos += 1;
        }
    }

    let token = std::str::from_utf8(&raw[start..*pos])
        .map_err(|_| MtcError::new(ErrorCode::JsonSyntax, "invalid UTF-8 in JSON number"))?;

    if !is_float {
        if !is_neg {
            if let Ok(u) = token.parse::<u64>() {
                return Ok(JsonNumber::U64(u));
            }
        } else if let Ok(i) = token.parse::<i64>() {
            return Ok(JsonNumber::I64(i));
        }
    }
    Ok(JsonNumber::Raw(token.to_owned()))
}

/// Serializes a `JsonValue` canonically (compact, UTF-8 sorted object keys, no trailing newline).
pub fn to_canonical_string(val: &JsonValue) -> String {
    let mut out = String::new();
    write_canonical_value(val, &mut out);
    out
}

/// Serializes a `JsonValue` canonically as a single line terminated with `\n`.
pub fn to_canonical_line(val: &JsonValue) -> String {
    let mut out = to_canonical_string(val);
    out.push('\n');
    out
}

/// Appends a JSON-escaped string literal (including surrounding quotes) to `out`.
pub fn write_escaped_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

enum SerTask<'a> {
    Val(&'a JsonValue),
    Raw(&'static str),
    Key(&'a str),
}

fn write_canonical_value(root: &JsonValue, out: &mut String) {
    let mut stack: Vec<SerTask<'_>> = vec![SerTask::Val(root)];
    while let Some(task) = stack.pop() {
        match task {
            SerTask::Raw(s) => out.push_str(s),
            SerTask::Key(k) => {
                write_escaped_string(k, out);
                out.push(':');
            }
            SerTask::Val(v) => match v {
                JsonValue::Null => out.push_str("null"),
                JsonValue::Bool(true) => out.push_str("true"),
                JsonValue::Bool(false) => out.push_str("false"),
                JsonValue::Number(JsonNumber::U64(n)) => {
                    use std::fmt::Write;
                    let _ = write!(out, "{n}");
                }
                JsonValue::Number(JsonNumber::I64(n)) => {
                    use std::fmt::Write;
                    let _ = write!(out, "{n}");
                }
                JsonValue::Number(JsonNumber::Raw(r)) => out.push_str(r),
                JsonValue::String(s) => write_escaped_string(s, out),
                JsonValue::Array(items) => {
                    out.push('[');
                    stack.push(SerTask::Raw("]"));
                    for (idx, item) in items.iter().enumerate().rev() {
                        stack.push(SerTask::Val(item));
                        if idx > 0 {
                            stack.push(SerTask::Raw(","));
                        }
                    }
                }
                JsonValue::Object(map) => {
                    out.push('{');
                    stack.push(SerTask::Raw("}"));
                    for (idx, (k, val)) in map.iter().enumerate().rev() {
                        stack.push(SerTask::Val(val));
                        stack.push(SerTask::Key(k.as_str()));
                        if idx > 0 {
                            stack.push(SerTask::Raw(","));
                        }
                    }
                }
            },
        }
    }
}
