//! Versioned contract layer implementing:
//! 1. Proto3 binary wire encoder/decoder matching `proto/v1/engine.proto` field numbers.
//! 2. JSON-RPC 2.0 request/response framing over newline-delimited stdio.

use std::collections::BTreeMap;
use tf_model::json::{parse_json, JsonValue};
use tf_model::{Confidence, DefenseMapping, Finding, Remediation, Severity};

pub const PROTOCOL_VERSION: &str = "1.0";
pub const JSONRPC_VERSION: &str = "2.0";

/// Minimal Proto3 wire-format encoder (varint, 64-bit fixed, length-delimited).
#[derive(Default, Debug)]
pub struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    fn write_varint(&mut self, mut value: u64) {
        while value >= 0x80 {
            self.buf.push(((value as u8) & 0x7f) | 0x80);
            value >>= 7;
        }
        self.buf.push(value as u8);
    }

    fn write_tag(&mut self, field_number: u32, wire_type: u32) {
        self.write_varint(((field_number as u64) << 3) | (wire_type as u64));
    }

    pub fn write_string(&mut self, field_number: u32, value: &str) {
        if value.is_empty() {
            return;
        }
        self.write_tag(field_number, 2);
        self.write_varint(value.len() as u64);
        self.buf.extend_from_slice(value.as_bytes());
    }

    pub fn write_bool(&mut self, field_number: u32, value: bool) {
        if !value {
            return;
        }
        self.write_tag(field_number, 0);
        self.write_varint(1);
    }

    pub fn write_u32(&mut self, field_number: u32, value: u32) {
        if value == 0 {
            return;
        }
        self.write_tag(field_number, 0);
        self.write_varint(value as u64);
    }

    pub fn write_f64(&mut self, field_number: u32, value: f64) {
        if value == 0.0 {
            return;
        }
        self.write_tag(field_number, 1);
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn write_message(&mut self, field_number: u32, encoded: &[u8]) {
        if encoded.is_empty() {
            return;
        }
        self.write_tag(field_number, 2);
        self.write_varint(encoded.len() as u64);
        self.buf.extend_from_slice(encoded);
    }
}

/// Minimal Proto3 wire-format decoder.
pub struct WireReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn is_eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    pub fn read_varint(&mut self) -> Result<u64, String> {
        let mut result = 0u64;
        let mut shift = 0u32;
        loop {
            if self.pos >= self.data.len() {
                return Err("truncated varint".into());
            }
            let b = self.data[self.pos];
            self.pos += 1;
            result |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift >= 64 {
                return Err("varint overflow".into());
            }
        }
    }

    pub fn read_tag(&mut self) -> Result<(u32, u32), String> {
        let raw = self.read_varint()?;
        Ok(((raw >> 3) as u32, (raw & 0x07) as u32))
    }

    pub fn read_bytes(&mut self) -> Result<&'a [u8], String> {
        let raw_len = self.read_varint()?;
        let rem = (self.data.len() - self.pos) as u64;
        if raw_len > rem {
            return Err("truncated length-delimited field".into());
        }
        let len = raw_len as usize;
        let slice = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    pub fn read_string(&mut self) -> Result<String, String> {
        let bytes = self.read_bytes()?;
        String::from_utf8(bytes.to_vec()).map_err(|e| e.to_string())
    }

    pub fn read_f64(&mut self) -> Result<f64, String> {
        if self.pos + 8 > self.data.len() {
            return Err("truncated 64-bit field".into());
        }
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&self.data[self.pos..self.pos + 8]);
        self.pos += 8;
        Ok(f64::from_le_bytes(arr))
    }

    pub fn skip_field(&mut self, wire_type: u32) -> Result<(), String> {
        match wire_type {
            0 => {
                self.read_varint()?;
            }
            1 => {
                self.read_f64()?;
            }
            2 => {
                self.read_bytes()?;
            }
            5 => {
                if self.pos + 4 > self.data.len() {
                    return Err("truncated 32-bit field".into());
                }
                self.pos += 4;
            }
            other => return Err(format!("unsupported wire type {other}")),
        }
        Ok(())
    }
}

/// Proto3 encoding of `HandshakeResponse` matching `proto/v1/engine.proto`.
pub fn encode_handshake_response(
    server_name: &str,
    engine_version: &str,
    protocol_version: &str,
    compatible: bool,
    capabilities: &[String],
) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.write_string(1, server_name);
    w.write_string(2, engine_version);
    w.write_string(3, protocol_version);
    w.write_bool(4, compatible);
    for cap in capabilities {
        w.write_string(5, cap);
    }
    w.into_bytes()
}

/// Proto3 encoding of `Finding` matching `proto/v1/engine.proto`.
pub fn encode_finding_proto(f: &Finding) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.write_string(1, &f.id);
    w.write_string(2, &f.rule_id);
    w.write_string(3, &f.module_id);
    w.write_string(4, &f.title);
    w.write_string(5, &f.description);
    w.write_string(6, f.severity.as_str());
    w.write_f64(7, f.severity.score());
    w.write_string(8, f.confidence.as_str());
    w.write_string(9, &f.file_path);
    w.write_u32(10, f.line);
    w.write_string(11, &f.evidence_redacted);
    w.write_string(12, &f.fingerprint);

    let mut rem_w = WireWriter::new();
    rem_w.write_string(1, &f.remediation.summary);
    rem_w.write_string(2, &f.remediation.fix_example);
    for r in &f.remediation.references {
        rem_w.write_string(3, r);
    }
    w.write_message(13, &rem_w.into_bytes());

    let mut def_w = WireWriter::new();
    for c in &f.defense.cwe {
        def_w.write_string(1, c);
    }
    for c in &f.defense.cve_refs {
        def_w.write_string(2, c);
    }
    for c in &f.defense.framework_refs {
        def_w.write_string(3, c);
    }
    for c in &f.defense.mitigation_refs {
        def_w.write_string(4, c);
    }
    for c in &f.defense.d3fend_refs {
        def_w.write_string(5, c);
    }
    for c in &f.defense.sigma_refs {
        def_w.write_string(6, c);
    }
    w.write_message(14, &def_w.into_bytes());

    w.into_bytes()
}

/// Proto3 decoding of `Finding` matching `proto/v1/engine.proto`.
pub fn decode_finding_proto(bytes: &[u8]) -> Result<Finding, String> {
    let mut r = WireReader::new(bytes);
    let mut f = Finding {
        id: String::new(),
        rule_id: String::new(),
        module_id: String::new(),
        title: String::new(),
        description: String::new(),
        severity: Severity::Info,
        confidence: Confidence::Medium,
        file_path: String::new(),
        line: 0,
        evidence_redacted: String::new(),
        fingerprint: String::new(),
        remediation: Remediation {
            summary: String::new(),
            fix_example: String::new(),
            references: Vec::new(),
        },
        defense: DefenseMapping {
            cwe: Vec::new(),
            cve_refs: Vec::new(),
            framework_refs: Vec::new(),
            mitigation_refs: Vec::new(),
            d3fend_refs: Vec::new(),
            sigma_refs: Vec::new(),
        },
    };

    while !r.is_eof() {
        let (field, wt) = r.read_tag()?;
        match field {
            1 => f.id = r.read_string()?,
            2 => f.rule_id = r.read_string()?,
            3 => f.module_id = r.read_string()?,
            4 => f.title = r.read_string()?,
            5 => f.description = r.read_string()?,
            6 => f.severity = Severity::parse(&r.read_string()?),
            7 => {
                let _score = r.read_f64()?;
            }
            8 => {
                f.confidence = match r.read_string()?.as_str() {
                    "confirmed" => Confidence::Confirmed,
                    "high" => Confidence::High,
                    "low" => Confidence::Low,
                    _ => Confidence::Medium,
                };
            }
            9 => f.file_path = r.read_string()?,
            10 => f.line = r.read_varint()? as u32,
            11 => f.evidence_redacted = r.read_string()?,
            12 => f.fingerprint = r.read_string()?,
            13 => {
                let sub = r.read_bytes()?;
                let mut sr = WireReader::new(sub);
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match sf {
                        1 => f.remediation.summary = sr.read_string()?,
                        2 => f.remediation.fix_example = sr.read_string()?,
                        3 => f.remediation.references.push(sr.read_string()?),
                        _ => sr.skip_field(swt)?,
                    }
                }
            }
            14 => {
                let sub = r.read_bytes()?;
                let mut sr = WireReader::new(sub);
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match sf {
                        1 => f.defense.cwe.push(sr.read_string()?),
                        2 => f.defense.cve_refs.push(sr.read_string()?),
                        3 => f.defense.framework_refs.push(sr.read_string()?),
                        4 => f.defense.mitigation_refs.push(sr.read_string()?),
                        5 => f.defense.d3fend_refs.push(sr.read_string()?),
                        6 => f.defense.sigma_refs.push(sr.read_string()?),
                        _ => sr.skip_field(swt)?,
                    }
                }
            }
            _ => r.skip_field(wt)?,
        }
    }

    Ok(f)
}

#[derive(Clone, Debug)]
pub struct RpcRequest {
    pub id: u64,
    pub method: String,
    pub params: JsonValue,
}

impl RpcRequest {
    pub fn parse(line: &str) -> Result<Self, String> {
        let val = parse_json(line).map_err(|e| e.to_string())?;
        let id = val
            .get("id")
            .and_then(JsonValue::as_f64)
            .map(|n| n as u64)
            .unwrap_or(0);
        let method = val
            .get_str("method")
            .ok_or_else(|| "missing 'method' field".to_string())?
            .to_string();
        let params = val
            .get("params")
            .cloned()
            .unwrap_or_else(|| JsonValue::Object(BTreeMap::new()));
        Ok(Self { id, method, params })
    }
}

pub fn format_rpc_result(id: u64, result: JsonValue) -> String {
    let mut m = BTreeMap::new();
    m.insert("jsonrpc".into(), JsonValue::String(JSONRPC_VERSION.into()));
    m.insert("id".into(), JsonValue::Number(id as f64));
    m.insert("result".into(), result);
    JsonValue::Object(m).to_json_string()
}

pub fn format_rpc_error(id: u64, code: i32, message: &str) -> String {
    let mut err = BTreeMap::new();
    err.insert("code".into(), JsonValue::Number(code as f64));
    err.insert("message".into(), JsonValue::String(message.into()));
    let mut m = BTreeMap::new();
    m.insert("jsonrpc".into(), JsonValue::String(JSONRPC_VERSION.into()));
    m.insert("id".into(), JsonValue::Number(id as f64));
    m.insert("error".into(), JsonValue::Object(err));
    JsonValue::Object(m).to_json_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_proto3_finding_roundtrip() {
        let original = Finding {
            id: "TF-001".into(),
            rule_id: "SEC-001".into(),
            module_id: "secrets-scanner".into(),
            title: "Hardcoded token".into(),
            description: "Synthetic token detected".into(),
            severity: Severity::Critical,
            confidence: Confidence::Confirmed,
            file_path: "samples/config/bot.env".into(),
            line: 12,
            evidence_redacted: "AKIA***REDACTED***LE".into(),
            fingerprint: "deadbeef01234567".into(),
            remediation: Remediation {
                summary: "Move secret to vault".into(),
                fix_example: "os.Getenv(\"API_TOKEN\")".into(),
                references: vec!["https://owasp.org".into()],
            },
            defense: DefenseMapping {
                cwe: vec!["CWE-798".into()],
                cve_refs: vec![],
                framework_refs: vec!["OWASP-A07".into()],
                mitigation_refs: vec!["M1027".into()],
                d3fend_refs: vec!["D3-CH".into()],
                sigma_refs: vec!["tf-sigma-secrets-001".into()],
            },
        };

        let wire = encode_finding_proto(&original);
        assert!(!wire.is_empty());
        let decoded = decode_finding_proto(&wire).expect("decode proto3 finding");
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_rpc_parse_and_format() {
        let req = RpcRequest::parse(r#"{"jsonrpc":"2.0","id":7,"method":"engine.handshake","params":{"protocol_version":"1.0"}}"#)
            .expect("valid rpc");
        assert_eq!(req.id, 7);
        assert_eq!(req.method, "engine.handshake");
        let resp = format_rpc_result(7, JsonValue::Bool(true));
        let parsed = parse_json(&resp).expect("valid response json");
        assert_eq!(parsed.get_str("jsonrpc"), Some("2.0"));
        assert_eq!(parsed.get_bool("result"), Some(true));
    }

    #[test]
    fn test_proto3_unknown_fields_skipped_for_forward_compat() {
        let mut w = WireWriter::new();
        w.write_string(1, "ID-99");
        w.write_u32(10, 424242); // multi-byte varint
        w.write_string(99, "future-v2-field"); // unknown string field
        w.write_u32(100, 777); // unknown varint field
        w.write_f64(101, 42.5); // unknown fixed64 field
        let decoded = decode_finding_proto(&w.into_bytes()).expect("forward-compatible decode");
        assert_eq!(decoded.id, "ID-99");
        assert_eq!(decoded.line, 424242);
    }

    #[test]
    fn test_proto3_malformed_wire_rejected() {
        // Truncated string claiming length 50 with only 2 bytes following
        let bad = [0x0a_u8, 50, b'a', b'b'];
        assert!(decode_finding_proto(&bad).is_err());
    }

    #[test]
    fn test_handshake_proto_encode_and_rpc_error() {
        let bytes = encode_handshake_response(
            "gramfuzz-core",
            "1.1.0",
            PROTOCOL_VERSION,
            true,
            &["secrets-scanner".into()],
        );
        assert!(!bytes.is_empty());
        let err_str = format_rpc_error(9, -32601, "not found");
        let parsed = parse_json(&err_str).expect("valid error json");
        assert_eq!(
            parsed.get("error").and_then(|e| e.get_str("message")),
            Some("not found")
        );
    }
}
