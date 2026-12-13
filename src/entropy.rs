//! Shannon Entropy, Base64URL JWT Header Validation, Placeholder Filtering, and Safe Redaction.

/// Compute exact Shannon information entropy in bits per byte.
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0_f64;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Count distinct character classes (lower, upper, digit, symbol) in `s`.
pub fn char_classes(bytes: &[u8]) -> u32 {
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_sym = false;
    for &b in bytes {
        if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_uppercase() {
            has_upper = true;
        } else if b.is_ascii_digit() {
            has_digit = true;
        } else {
            has_sym = true;
        }
    }
    u32::from(has_lower) + u32::from(has_upper) + u32::from(has_digit) + u32::from(has_sym)
}

/// Filter common non-secret documentation placeholders to keep false positives near zero.
pub fn is_obvious_placeholder(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    for needle in [
        "example",
        "placeholder",
        "changeme",
        "your_api_key",
        "your-api-key",
        "your_token",
        "your_secret",
        "replace_me",
        "insert_here",
        "dummy",
        "xxxxxxxx",
        "00000000",
        "12345678",
        "abcdefgh",
    ] {
        if lower.contains(needle) {
            return true;
        }
    }
    false
}

/// Safely mask a secret token while retaining small prefix/suffix hints for triage.
pub fn redact_token(token: &str) -> String {
    let bytes = token.as_bytes();
    if bytes.len() <= 8 {
        return String::from("********");
    }
    if token.starts_with("-----BEGIN ") {
        return String::from("-----BEGIN [REDACTED PRIVATE KEY]-----");
    }
    let head = 4.min(bytes.len() / 3);
    let tail = 4.min(bytes.len() / 3);
    let mut start = head;
    while start > 0 && !token.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = bytes.len() - tail;
    while end < bytes.len() && !token.is_char_boundary(end) {
        end += 1;
    }
    format!("{}****{}", &token[..start], &token[end..])
}

/// Minimal zero-dependency RFC 4648 Base64URL decoder used to verify JWT JSON headers.
pub fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => continue,
            _ => return None,
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0;
    while i + 1 < vals.len() {
        let a = vals[i];
        let b = vals[i + 1];
        out.push((a << 2) | (b >> 4));
        if i + 2 < vals.len() {
            let c = vals[i + 2];
            out.push((b << 4) | (c >> 2));
            if i + 3 < vals.len() {
                let d = vals[i + 3];
                out.push((c << 6) | d);
            }
        }
        i += 4;
    }
    Some(out)
}

/// Verify whether a candidate `eyJ...` Base64URL segment decodes to a genuine JWT JSON header.
pub fn is_valid_jwt_header(segment: &str) -> bool {
    let Some(decoded) = decode_base64url(segment) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&decoded) else {
        return false;
    };
    let trimmed = text.trim();
    trimmed.starts_with('{')
        && trimmed.ends_with('}')
        && (trimmed.contains("\"alg\"") || trimmed.contains("\"typ\""))
}
