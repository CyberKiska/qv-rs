use std::cmp::Ordering;
use std::collections::HashSet;
use std::fmt::Write;

use serde_json::{Map, Number, Value};

use super::{DecoderError, DecoderErrorCode, DecoderLimits, DecoderResult};

fn fail<T>(code: DecoderErrorCode) -> DecoderResult<T> {
    Err(DecoderError::new(code))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JsonDecoderLimits {
    pub maximum_bytes: usize,
    pub maximum_depth: usize,
    pub maximum_object_members: usize,
    pub maximum_array_items: usize,
    pub maximum_string_utf8_bytes: usize,
}

impl Default for JsonDecoderLimits {
    fn default() -> Self {
        let profile = DecoderLimits::PROPOSED_DISABLED;
        Self {
            maximum_bytes: profile.control_object_maximum_bytes,
            maximum_depth: profile.json_maximum_depth,
            maximum_object_members: profile.object_maximum_members,
            maximum_array_items: profile.array_maximum_items,
            maximum_string_utf8_bytes: profile.text_maximum_utf8_bytes,
        }
    }
}

impl JsonDecoderLimits {
    fn validate(self) -> DecoderResult<Self> {
        let ceiling = Self::default();
        if self.maximum_bytes > ceiling.maximum_bytes
            || self.maximum_depth > ceiling.maximum_depth
            || self.maximum_object_members > ceiling.maximum_object_members
            || self.maximum_array_items > ceiling.maximum_array_items
            || self.maximum_string_utf8_bytes > ceiling.maximum_string_utf8_bytes
        {
            return fail(DecoderErrorCode::ResourceLimit);
        }
        Ok(self)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CanonicalJsonMetrics {
    pub source_bytes: usize,
    pub maximum_depth: usize,
    pub maximum_string_utf8_bytes: usize,
    pub object_count: usize,
    pub object_member_count: usize,
    pub array_count: usize,
    pub array_item_count: usize,
    pub string_count: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedCanonicalJson {
    pub value: Value,
    pub canonical_bytes: Vec<u8>,
    pub metrics: CanonicalJsonMetrics,
}

struct StrictJsonParser<'a> {
    text: &'a str,
    position: usize,
    limits: JsonDecoderLimits,
    metrics: CanonicalJsonMetrics,
}

impl<'a> StrictJsonParser<'a> {
    fn new(text: &'a str, limits: JsonDecoderLimits) -> Self {
        Self {
            text,
            position: 0,
            limits,
            metrics: CanonicalJsonMetrics {
                source_bytes: text.len(),
                ..CanonicalJsonMetrics::default()
            },
        }
    }

    fn parse(mut self) -> DecoderResult<(Value, CanonicalJsonMetrics)> {
        let value = self.parse_value(0)?;
        if self.position != self.text.len() {
            return fail(DecoderErrorCode::FormatInvalid);
        }
        Ok((value, self.metrics))
    }

    fn bytes(&self) -> &[u8] {
        self.text.as_bytes()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes().get(self.position).copied()
    }

    fn parse_value(&mut self, parent_depth: usize) -> DecoderResult<Value> {
        match self.peek() {
            Some(b'{') => self.parse_object(parent_depth + 1),
            Some(b'[') => self.parse_array(parent_depth + 1),
            Some(b'"') => self.parse_string().map(Value::String),
            Some(b't') => self.parse_literal(b"true", Value::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", Value::Bool(false)),
            Some(b'n') => self.parse_literal(b"null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_integer(),
            _ => fail(DecoderErrorCode::FormatInvalid),
        }
    }

    fn parse_literal(&mut self, token: &[u8], value: Value) -> DecoderResult<Value> {
        let end = self
            .position
            .checked_add(token.len())
            .ok_or_else(|| DecoderError::new(DecoderErrorCode::ResourceLimit))?;
        if self.bytes().get(self.position..end) != Some(token) {
            return fail(DecoderErrorCode::FormatInvalid);
        }
        self.position = end;
        Ok(value)
    }

    fn parse_integer(&mut self) -> DecoderResult<Value> {
        const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

        let start = self.position;
        let negative = self.peek() == Some(b'-');
        if negative {
            self.position += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.position += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return fail(DecoderErrorCode::FormatInvalid);
                }
            }
            Some(b'1'..=b'9') => {
                self.position += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.position += 1;
                }
            }
            _ => return fail(DecoderErrorCode::FormatInvalid),
        }
        if negative || matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return fail(DecoderErrorCode::FormatInvalid);
        }
        let integer = self.text[start..self.position]
            .parse::<u64>()
            .map_err(|_| DecoderError::new(DecoderErrorCode::FormatInvalid))?;
        if integer > MAX_SAFE_INTEGER {
            return fail(DecoderErrorCode::FormatInvalid);
        }
        Ok(Value::Number(Number::from(integer)))
    }

    fn parse_hex4(&mut self) -> DecoderResult<u16> {
        let end = self
            .position
            .checked_add(4)
            .ok_or_else(|| DecoderError::new(DecoderErrorCode::ResourceLimit))?;
        let digits = self
            .bytes()
            .get(self.position..end)
            .ok_or_else(|| DecoderError::new(DecoderErrorCode::FormatInvalid))?;
        let mut value = 0_u16;
        for digit in digits {
            let nibble = match digit {
                b'0'..=b'9' => u16::from(digit - b'0'),
                b'a'..=b'f' => u16::from(digit - b'a' + 10),
                b'A'..=b'F' => u16::from(digit - b'A' + 10),
                _ => return fail(DecoderErrorCode::FormatInvalid),
            };
            value = (value << 4) | nibble;
        }
        self.position = end;
        Ok(value)
    }

    fn parse_unicode_escape(&mut self) -> DecoderResult<char> {
        let high = self.parse_hex4()?;
        let code_point = if (0xd800..=0xdbff).contains(&high) {
            let end = self
                .position
                .checked_add(2)
                .ok_or_else(|| DecoderError::new(DecoderErrorCode::ResourceLimit))?;
            if self.bytes().get(self.position..end) != Some(b"\\u") {
                return fail(DecoderErrorCode::FormatInvalid);
            }
            self.position = end;
            let low = self.parse_hex4()?;
            if !(0xdc00..=0xdfff).contains(&low) {
                return fail(DecoderErrorCode::FormatInvalid);
            }
            ((u32::from(high) - 0xd800) * 0x400) + (u32::from(low) - 0xdc00) + 0x10000
        } else {
            if (0xdc00..=0xdfff).contains(&high) {
                return fail(DecoderErrorCode::FormatInvalid);
            }
            u32::from(high)
        };
        char::from_u32(code_point).ok_or_else(|| DecoderError::new(DecoderErrorCode::FormatInvalid))
    }

    fn append_char(&self, output: &mut String, value: char) -> DecoderResult<()> {
        let next_length = output
            .len()
            .checked_add(value.len_utf8())
            .ok_or_else(|| DecoderError::new(DecoderErrorCode::ResourceLimit))?;
        if next_length > self.limits.maximum_string_utf8_bytes {
            return fail(DecoderErrorCode::ResourceLimit);
        }
        output.push(value);
        Ok(())
    }

    fn parse_string(&mut self) -> DecoderResult<String> {
        if self.peek() != Some(b'"') {
            return fail(DecoderErrorCode::FormatInvalid);
        }
        self.position += 1;
        let mut output = String::new();
        while self.position < self.text.len() {
            match self.peek() {
                Some(b'"') => {
                    self.position += 1;
                    self.metrics.string_count += 1;
                    self.metrics.maximum_string_utf8_bytes =
                        self.metrics.maximum_string_utf8_bytes.max(output.len());
                    return Ok(output);
                }
                Some(b'\\') => {
                    self.position += 1;
                    let escaped = self
                        .peek()
                        .ok_or_else(|| DecoderError::new(DecoderErrorCode::FormatInvalid))?;
                    self.position += 1;
                    let value = match escaped {
                        b'"' => '"',
                        b'/' => '/',
                        b'\\' => '\\',
                        b'b' => '\u{0008}',
                        b'f' => '\u{000c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.parse_unicode_escape()?,
                        _ => return fail(DecoderErrorCode::FormatInvalid),
                    };
                    self.append_char(&mut output, value)?;
                }
                Some(0x00..=0x1f) => return fail(DecoderErrorCode::FormatInvalid),
                Some(_) => {
                    let value = self.text[self.position..]
                        .chars()
                        .next()
                        .ok_or_else(|| DecoderError::new(DecoderErrorCode::FormatInvalid))?;
                    self.position += value.len_utf8();
                    self.append_char(&mut output, value)?;
                }
                None => return fail(DecoderErrorCode::FormatInvalid),
            }
        }
        fail(DecoderErrorCode::FormatInvalid)
    }

    fn assert_depth(&mut self, depth: usize) -> DecoderResult<()> {
        if depth > self.limits.maximum_depth {
            return fail(DecoderErrorCode::ResourceLimit);
        }
        self.metrics.maximum_depth = self.metrics.maximum_depth.max(depth);
        Ok(())
    }

    fn parse_array(&mut self, depth: usize) -> DecoderResult<Value> {
        self.assert_depth(depth)?;
        self.metrics.array_count += 1;
        self.position += 1;
        let mut values = Vec::new();
        if self.peek() == Some(b']') {
            self.position += 1;
            return Ok(Value::Array(values));
        }
        loop {
            if values.len() >= self.limits.maximum_array_items {
                return fail(DecoderErrorCode::ResourceLimit);
            }
            values.push(self.parse_value(depth)?);
            self.metrics.array_item_count += 1;
            match self.peek() {
                Some(b',') => self.position += 1,
                Some(b']') => {
                    self.position += 1;
                    return Ok(Value::Array(values));
                }
                _ => return fail(DecoderErrorCode::FormatInvalid),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> DecoderResult<Value> {
        self.assert_depth(depth)?;
        self.metrics.object_count += 1;
        self.position += 1;
        let mut fields = Map::new();
        let mut seen = HashSet::new();
        if self.peek() == Some(b'}') {
            self.position += 1;
            return Ok(Value::Object(fields));
        }
        loop {
            if seen.len() >= self.limits.maximum_object_members {
                return fail(DecoderErrorCode::ResourceLimit);
            }
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return fail(DecoderErrorCode::FormatInvalid);
            }
            if self.peek() != Some(b':') {
                return fail(DecoderErrorCode::FormatInvalid);
            }
            self.position += 1;
            fields.insert(key, self.parse_value(depth)?);
            self.metrics.object_member_count += 1;
            match self.peek() {
                Some(b',') => self.position += 1,
                Some(b'}') => {
                    self.position += 1;
                    return Ok(Value::Object(fields));
                }
                _ => return fail(DecoderErrorCode::FormatInvalid),
            }
        }
    }
}

fn compare_utf16(left: &str, right: &str) -> Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

fn write_json_string(output: &mut String, value: &str) -> DecoderResult<()> {
    let encoded = serde_json::to_string(value)
        .map_err(|_| DecoderError::new(DecoderErrorCode::FormatInvalid))?;
    output.push_str(&encoded);
    Ok(())
}

fn write_canonical_json(output: &mut String, value: &Value) -> DecoderResult<()> {
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(true) => output.push_str("true"),
        Value::Bool(false) => output.push_str("false"),
        Value::Number(number) => {
            let integer = number
                .as_u64()
                .ok_or_else(|| DecoderError::new(DecoderErrorCode::FormatInvalid))?;
            write!(output, "{integer}")
                .map_err(|_| DecoderError::new(DecoderErrorCode::ResourceLimit))?;
        }
        Value::String(value) => write_json_string(output, value)?,
        Value::Array(values) => {
            output.push('[');
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    output.push(',');
                }
                write_canonical_json(output, value)?;
            }
            output.push(']');
        }
        Value::Object(fields) => {
            let mut ordered = fields.iter().collect::<Vec<_>>();
            ordered.sort_by(|(left, _), (right, _)| compare_utf16(left, right));
            output.push('{');
            for (index, (key, value)) in ordered.iter().enumerate() {
                if index != 0 {
                    output.push(',');
                }
                write_json_string(output, key)?;
                output.push(':');
                write_canonical_json(output, value)?;
            }
            output.push('}');
        }
    }
    Ok(())
}

pub fn decode_canonical_json(
    bytes: &[u8],
    limits: JsonDecoderLimits,
) -> DecoderResult<DecodedCanonicalJson> {
    let limits = limits.validate()?;
    if bytes.len() > limits.maximum_bytes {
        return fail(DecoderErrorCode::ResourceLimit);
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| DecoderError::new(DecoderErrorCode::FormatInvalid))?;
    let (value, metrics) = StrictJsonParser::new(text, limits).parse()?;
    let mut canonical = String::with_capacity(bytes.len());
    write_canonical_json(&mut canonical, &value)?;
    if canonical.as_bytes() != bytes {
        return fail(DecoderErrorCode::FormatInvalid);
    }
    Ok(DecodedCanonicalJson {
        value,
        canonical_bytes: canonical.into_bytes(),
        metrics,
    })
}

pub fn assert_closed_object(
    value: &Value,
    required: &[&str],
    optional: &[&str],
) -> DecoderResult<()> {
    let fields = value
        .as_object()
        .ok_or_else(|| DecoderError::new(DecoderErrorCode::FormatInvalid))?;
    if required.iter().any(|field| optional.contains(field))
        || fields
            .keys()
            .any(|field| !required.contains(&field.as_str()) && !optional.contains(&field.as_str()))
        || required.iter().any(|field| !fields.contains_key(*field))
    {
        return fail(DecoderErrorCode::FormatInvalid);
    }
    Ok(())
}

pub fn assert_supported_generation(value: &Value, schema: &str, version: u64) -> DecoderResult<()> {
    let actual_schema = value
        .get("schema")
        .and_then(Value::as_str)
        .ok_or_else(|| DecoderError::new(DecoderErrorCode::FormatInvalid))?;
    let actual_version = value
        .get("version")
        .and_then(Value::as_u64)
        .ok_or_else(|| DecoderError::new(DecoderErrorCode::FormatInvalid))?;
    if actual_schema != schema || actual_version != version {
        return fail(DecoderErrorCode::UnsupportedGeneration);
    }
    Ok(())
}

pub fn assert_supported_suite(actual: &Value, expected: &str) -> DecoderResult<()> {
    let actual = actual
        .as_str()
        .ok_or_else(|| DecoderError::new(DecoderErrorCode::FormatInvalid))?;
    if actual != expected {
        return fail(DecoderErrorCode::UnsupportedSuite);
    }
    Ok(())
}
