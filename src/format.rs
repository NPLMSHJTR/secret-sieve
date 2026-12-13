//! Production JSON and OASIS SARIF 2.1.0 Formatters (Zero External Dependencies).

use std::fmt::Write as _;

use crate::scanner::Finding;

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

pub fn format_json(
    findings: &[Finding],
    files_scanned: usize,
    bytes_scanned: usize,
    elapsed_ms: f64,
) -> String {
    let mut out = String::with_capacity(256 + findings.len() * 180);
    let _ = write!(
        out,
        "{{\"files_scanned\":{files_scanned},\"bytes_scanned\":{bytes_scanned},\"elapsed_ms\":{elapsed_ms:.3},\"count\":{},\"findings\":[",
        findings.len()
    );
    for (i, f) in findings.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"rule_id\":\"{}\",\"title\":\"{}\",\"severity\":\"{}\",\"file\":\"{}\",\"line\":{},\"col\":{},\"redacted\":\"{}\",\"entropy\":{:.2}}}",
            json_escape(f.rule_id),
            json_escape(f.title),
            f.severity.as_str(),
            json_escape(&f.file),
            f.line,
            f.col,
            json_escape(&f.redacted),
            f.entropy
        );
    }
    out.push_str("]}");
    out
}

/// Emit standard OASIS SARIF 2.1.0 report ready for GitHub Code Scanning (`upload-sarif`).
pub fn format_sarif(findings: &[Finding]) -> String {
    let mut out = String::with_capacity(512 + findings.len() * 260);
    out.push_str(
        "{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"secret-sieve\",\"version\":\"1.0.0\",\"informationUri\":\"https://github.com/NPLMSHJTR/secret-sieve\"}},\"results\":[",
    );
    for (i, f) in findings.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"ruleId\":\"{}\",\"level\":\"{}\",\"message\":{{\"text\":\"{} detected ({}, entropy {:.2} bits/char)\"}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":\"{}\"}},\"region\":{{\"startLine\":{},\"startColumn\":{}}}}}}}]}}",
            json_escape(f.rule_id),
            f.severity.sarif_level(),
            json_escape(f.title),
            json_escape(&f.redacted),
            f.entropy,
            json_escape(&f.file.replace('\\', "/")),
            f.line,
            f.col
        );
    }
    out.push_str("]}]}");
    out
}
