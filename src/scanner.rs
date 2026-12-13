//! High-Speed Zero-Regex Secret & Credential Scanner Engine.
//! Scans raw UTF-8 text in a single pass with 20+ structural detectors + Shannon entropy analysis.

use crate::entropy::{
    char_classes, is_obvious_placeholder, is_valid_jwt_header, redact_token, shannon_entropy,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Medium = 1,
    High = 2,
    Critical = 3,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            Self::Medium => "warning",
            Self::High | Self::Critical => "error",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub rule_id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub col: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    pub redacted: String,
    pub entropy: f64,
}

struct PrefixRule {
    id: &'static str,
    title: &'static str,
    severity: Severity,
    prefix: &'static str,
    min_suffix: usize,
    max_suffix: usize,
    allow_dash: bool,
    allow_underscore: bool,
    min_entropy: f64,
}

const PREFIX_RULES: &[PrefixRule] = &[
    PrefixRule {
        id: "github-classic-pat",
        title: "GitHub Personal Access Token",
        severity: Severity::Critical,
        prefix: "ghp_",
        min_suffix: 30,
        max_suffix: 64,
        allow_dash: false,
        allow_underscore: true,
        min_entropy: 3.4,
    },
    PrefixRule {
        id: "github-oauth-token",
        title: "GitHub OAuth / App Token",
        severity: Severity::Critical,
        prefix: "gho_",
        min_suffix: 30,
        max_suffix: 64,
        allow_dash: false,
        allow_underscore: true,
        min_entropy: 3.4,
    },
    PrefixRule {
        id: "github-user-token",
        title: "GitHub User-to-Server Token",
        severity: Severity::Critical,
        prefix: "ghu_",
        min_suffix: 30,
        max_suffix: 64,
        allow_dash: false,
        allow_underscore: true,
        min_entropy: 3.4,
    },
    PrefixRule {
        id: "github-server-token",
        title: "GitHub Server-to-Server Token",
        severity: Severity::Critical,
        prefix: "ghs_",
        min_suffix: 30,
        max_suffix: 64,
        allow_dash: false,
        allow_underscore: true,
        min_entropy: 3.4,
    },
    PrefixRule {
        id: "github-fine-grained-pat",
        title: "GitHub Fine-Grained PAT",
        severity: Severity::Critical,
        prefix: "github_pat_",
        min_suffix: 30,
        max_suffix: 96,
        allow_dash: false,
        allow_underscore: true,
        min_entropy: 3.4,
    },
    PrefixRule {
        id: "aws-access-key",
        title: "AWS Access Key ID",
        severity: Severity::Critical,
        prefix: "AKIA",
        min_suffix: 16,
        max_suffix: 16,
        allow_dash: false,
        allow_underscore: false,
        min_entropy: 2.5,
    },
    PrefixRule {
        id: "aws-temp-key",
        title: "AWS Temporary Session Access Key",
        severity: Severity::High,
        prefix: "ASIA",
        min_suffix: 16,
        max_suffix: 16,
        allow_dash: false,
        allow_underscore: false,
        min_entropy: 2.5,
    },
    PrefixRule {
        id: "gcp-api-key",
        title: "Google Cloud / Gemini API Key",
        severity: Severity::High,
        prefix: "AIza",
        min_suffix: 33,
        max_suffix: 42,
        allow_dash: true,
        allow_underscore: true,
        min_entropy: 3.3,
    },
    PrefixRule {
        id: "anthropic-api-key",
        title: "Anthropic Claude API Key",
        severity: Severity::Critical,
        prefix: "sk-ant-",
        min_suffix: 24,
        max_suffix: 120,
        allow_dash: true,
        allow_underscore: true,
        min_entropy: 3.5,
    },
    PrefixRule {
        id: "openai-project-key",
        title: "OpenAI Project API Key",
        severity: Severity::Critical,
        prefix: "sk-proj-",
        min_suffix: 24,
        max_suffix: 160,
        allow_dash: true,
        allow_underscore: true,
        min_entropy: 3.5,
    },
    PrefixRule {
        id: "stripe-live-secret",
        title: "Stripe Live Secret API Key",
        severity: Severity::Critical,
        prefix: "sk_live_",
        min_suffix: 20,
        max_suffix: 100,
        allow_dash: false,
        allow_underscore: false,
        min_entropy: 3.3,
    },
    PrefixRule {
        id: "stripe-restricted-key",
        title: "Stripe Restricted Live Key",
        severity: Severity::Critical,
        prefix: "rk_live_",
        min_suffix: 20,
        max_suffix: 100,
        allow_dash: false,
        allow_underscore: false,
        min_entropy: 3.3,
    },
    PrefixRule {
        id: "slack-bot-token",
        title: "Slack Bot Token",
        severity: Severity::High,
        prefix: "xoxb-",
        min_suffix: 20,
        max_suffix: 96,
        allow_dash: true,
        allow_underscore: false,
        min_entropy: 3.0,
    },
    PrefixRule {
        id: "slack-user-token",
        title: "Slack User Token",
        severity: Severity::High,
        prefix: "xoxp-",
        min_suffix: 20,
        max_suffix: 96,
        allow_dash: true,
        allow_underscore: false,
        min_entropy: 3.0,
    },
    PrefixRule {
        id: "gitlab-pat",
        title: "GitLab Personal Access Token",
        severity: Severity::Critical,
        prefix: "glpat-",
        min_suffix: 18,
        max_suffix: 64,
        allow_dash: true,
        allow_underscore: true,
        min_entropy: 3.2,
    },
    PrefixRule {
        id: "huggingface-token",
        title: "Hugging Face Access Token",
        severity: Severity::High,
        prefix: "hf_",
        min_suffix: 28,
        max_suffix: 64,
        allow_dash: false,
        allow_underscore: false,
        min_entropy: 3.4,
    },
    PrefixRule {
        id: "npm-access-token",
        title: "npm Registry Access Token",
        severity: Severity::Critical,
        prefix: "npm_",
        min_suffix: 32,
        max_suffix: 48,
        allow_dash: false,
        allow_underscore: false,
        min_entropy: 3.4,
    },
    PrefixRule {
        id: "pypi-api-token",
        title: "PyPI Upload API Token",
        severity: Severity::Critical,
        prefix: "pypi-AgEI",
        min_suffix: 32,
        max_suffix: 200,
        allow_dash: true,
        allow_underscore: true,
        min_entropy: 3.5,
    },
    PrefixRule {
        id: "sendgrid-api-key",
        title: "SendGrid API Key",
        severity: Severity::High,
        prefix: "SG.",
        min_suffix: 40,
        max_suffix: 80,
        allow_dash: true,
        allow_underscore: true,
        min_entropy: 3.5,
    },
];

const PEM_HEADERS: &[&str] = &[
    "-----BEGIN RSA PRIVATE KEY-----", // secret-sieve:ignore
    "-----BEGIN EC PRIVATE KEY-----", // secret-sieve:ignore
    "-----BEGIN OPENSSH PRIVATE KEY-----", // secret-sieve:ignore
    "-----BEGIN PRIVATE KEY-----", // secret-sieve:ignore
    "-----BEGIN ENCRYPTED PRIVATE KEY-----", // secret-sieve:ignore
    "-----BEGIN PGP PRIVATE KEY BLOCK-----", // secret-sieve:ignore
];

const DB_SCHEMES: &[&str] = &[
    "postgres://",
    "postgresql://",
    "mysql://",
    "mongodb://",
    "mongodb+srv://",
    "redis://",
    "rediss://",
    "amqp://",
];

const WEBHOOK_PREFIXES: &[(&str, &str, &str)] = &[
    (
        "slack-webhook",
        "Slack Incoming Webhook URL",
        "https://hooks.slack.com/services/",
    ),
    (
        "discord-webhook",
        "Discord Webhook URL",
        "https://discord.com/api/webhooks/",
    ),
    (
        "discord-webhook",
        "Discord Webhook URL",
        "https://discordapp.com/api/webhooks/",
    ),
];

const SENSITIVE_KEYS: &[&str] = &[
    "api_key",
    "apikey",
    "api_secret",
    "secret_key",
    "client_secret",
    "access_token",
    "auth_token",
    "private_key",
    "password",
    "passwd",
    "db_pass",
    "jwt_secret",
    "signing_key",
    "bearer_token",
];

#[inline]
fn is_ident_boundary_before(bytes: &[u8], pos: usize) -> bool {
    if pos == 0 {
        return true;
    }
    let prev = bytes[pos - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_')
}

#[inline]
fn is_token_char(b: u8, allow_dash: bool, allow_underscore: bool, allow_dot: bool) -> bool {
    b.is_ascii_alphanumeric()
        || (allow_dash && b == b'-')
        || (allow_underscore && b == b'_')
        || (allow_dot && b == b'.')
}

fn overlaps_existing(findings: &[Finding], start: usize, end: usize) -> bool {
    findings
        .iter()
        .any(|f| start < f.byte_end && end > f.byte_start)
}

fn scan_prefix_rules(
    file: &str,
    line: &str,
    line_no: usize,
    line_offset: usize,
    findings: &mut Vec<Finding>,
) {
    let bytes = line.as_bytes();
    for rule in PREFIX_RULES {
        let mut search_from = 0;
        while let Some(rel) = line[search_from..].find(rule.prefix) {
            let start = search_from + rel;
            search_from = start + rule.prefix.len();
            if !is_ident_boundary_before(bytes, start) {
                continue;
            }
            let allow_dot = rule.id == "sendgrid-api-key";
            let mut end = start + rule.prefix.len();
            while end < bytes.len()
                && is_token_char(bytes[end], rule.allow_dash, rule.allow_underscore, allow_dot)
            {
                end += 1;
            }
            let suffix_len = end - (start + rule.prefix.len());
            if suffix_len < rule.min_suffix || suffix_len > rule.max_suffix {
                continue;
            }
            if rule.id.starts_with("aws-")
                && !bytes[start + 4..end]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                continue;
            }
            let token = &line[start..end];
            if is_obvious_placeholder(token) {
                continue;
            }
            let ent = shannon_entropy(token.as_bytes());
            if ent < rule.min_entropy {
                continue;
            }
            let abs_start = line_offset + start;
            let abs_end = line_offset + end;
            if overlaps_existing(findings, abs_start, abs_end) {
                continue;
            }
            findings.push(Finding {
                rule_id: rule.id,
                title: rule.title,
                severity: rule.severity,
                file: file.to_string(),
                line: line_no,
                col: start + 1,
                byte_start: abs_start,
                byte_end: abs_end,
                redacted: redact_token(token),
                entropy: ent,
            });
        }
    }
}

fn scan_structural_rules(
    file: &str,
    line: &str,
    line_no: usize,
    line_offset: usize,
    findings: &mut Vec<Finding>,
) {
    let bytes = line.as_bytes();

    // 1. Private Key PEM Headers
    for &hdr in PEM_HEADERS {
        if let Some(pos) = line.find(hdr) {
            let abs_start = line_offset + pos;
            let abs_end = abs_start + hdr.len();
            if !overlaps_existing(findings, abs_start, abs_end) {
                findings.push(Finding {
                    rule_id: "pem-private-key",
                    title: "Private Cryptographic Key Block (PEM)",
                    severity: Severity::Critical,
                    file: file.to_string(),
                    line: line_no,
                    col: pos + 1,
                    byte_start: abs_start,
                    byte_end: abs_end,
                    redacted: redact_token(hdr),
                    entropy: shannon_entropy(hdr.as_bytes()),
                });
            }
        }
    }

    // 2. Webhook URLs
    for &(id, title, prefix) in WEBHOOK_PREFIXES {
        if let Some(pos) = line.find(prefix) {
            let mut end = pos + prefix.len();
            while end < bytes.len()
                && !bytes[end].is_ascii_whitespace()
                && !matches!(bytes[end], b'"' | b'\'' | b')' | b'>' | b',')
            {
                end += 1;
            }
            if end - (pos + prefix.len()) >= 18 {
                let token = &line[pos..end];
                let abs_start = line_offset + pos;
                let abs_end = line_offset + end;
                if !is_obvious_placeholder(token) && !overlaps_existing(findings, abs_start, abs_end)
                {
                    findings.push(Finding {
                        rule_id: id,
                        title,
                        severity: Severity::High,
                        file: file.to_string(),
                        line: line_no,
                        col: pos + 1,
                        byte_start: abs_start,
                        byte_end: abs_end,
                        redacted: redact_token(token),
                        entropy: shannon_entropy(token.as_bytes()),
                    });
                }
            }
        }
    }

    // 3. Database Connection URIs with embedded password (`scheme://user:password@host`)
    for &scheme in DB_SCHEMES {
        let mut from = 0;
        while let Some(rel) = line[from..].find(scheme) {
            let pos = from + rel;
            from = pos + scheme.len();
            let mut end = pos + scheme.len();
            while end < bytes.len()
                && !bytes[end].is_ascii_whitespace()
                && !matches!(bytes[end], b'"' | b'\'' | b')' | b'>' | b',' | b';')
            {
                end += 1;
            }
            let uri = &line[pos..end];
            let authority = &uri[scheme.len()..];
            let Some(at_idx) = authority.find('@') else {
                continue;
            };
            let userinfo = &authority[..at_idx];
            let Some((_, pass)) = userinfo.split_once(':') else {
                continue;
            };
            if pass.len() < 4 || pass.starts_with('$') || pass.starts_with('<') || is_obvious_placeholder(pass) {
                continue;
            }
            let abs_start = line_offset + pos;
            let abs_end = line_offset + end;
            if !overlaps_existing(findings, abs_start, abs_end) {
                findings.push(Finding {
                    rule_id: "db-uri-credentials",
                    title: "Database Connection URI with Embedded Password",
                    severity: Severity::Critical,
                    file: file.to_string(),
                    line: line_no,
                    col: pos + 1,
                    byte_start: abs_start,
                    byte_end: abs_end,
                    redacted: format!("{scheme}****@{}", &authority[at_idx + 1..]),
                    entropy: shannon_entropy(pass.as_bytes()),
                });
            }
        }
    }

    // 4. Verified JWT Tokens (`eyJ... . eyJ... . sig`)
    let mut from = 0;
    while let Some(rel) = line[from..].find("eyJ") {
        let pos = from + rel;
        from = pos + 3;
        if !is_ident_boundary_before(bytes, pos) {
            continue;
        }
        let mut end = pos;
        while end < bytes.len() && is_token_char(bytes[end], true, true, true) {
            end += 1;
        }
        let cand = &line[pos..end];
        let mut parts = cand.split('.');
        let (Some(hdr), Some(payload), Some(sig), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if hdr.len() >= 12
            && payload.len() >= 12
            && sig.len() >= 12
            && is_valid_jwt_header(hdr)
        {
            let abs_start = line_offset + pos;
            let abs_end = line_offset + end;
            if !overlaps_existing(findings, abs_start, abs_end) {
                findings.push(Finding {
                    rule_id: "jwt-bearer-token",
                    title: "JSON Web Token (Verified Base64URL Header)",
                    severity: Severity::High,
                    file: file.to_string(),
                    line: line_no,
                    col: pos + 1,
                    byte_start: abs_start,
                    byte_end: abs_end,
                    redacted: redact_token(cand),
                    entropy: shannon_entropy(cand.as_bytes()),
                });
            }
        }
    }

    // 5. Generic High-Entropy Assignment Detector (`api_key = "..."` / `client_secret: ...`)
    let lower = line.to_ascii_lowercase();
    let has_sensitive_key = SENSITIVE_KEYS.iter().any(|k| lower.contains(k));
    if !has_sensitive_key {
        return;
    }
    let Some(sep_idx) = line.find('=').or_else(|| line.find(':')) else {
        return;
    };
    let rhs = &line[sep_idx + 1..];
    let trimmed_start = rhs.len() - rhs.trim_start().len();
    let rhs_trim = &rhs[trimmed_start..];
    let (quote_off, val_str) = if let Some(inner) = rhs_trim.strip_prefix('"') {
        (1, inner.split('"').next().unwrap_or(""))
    } else if let Some(inner) = rhs_trim.strip_prefix('\'') {
        (1, inner.split('\'').next().unwrap_or(""))
    } else {
        let end = rhs_trim
            .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | '}'))
            .unwrap_or(rhs_trim.len());
        (0, &rhs_trim[..end])
    };

    if val_str.len() >= 16
        && !val_str.contains(' ')
        && !val_str.starts_with('$')
        && !val_str.starts_with("http://")
        && !val_str.starts_with("https://")
        && !is_obvious_placeholder(val_str)
        && char_classes(val_str.as_bytes()) >= 3
    {
        let ent = shannon_entropy(val_str.as_bytes());
        if ent >= 4.05 {
            let col0 = sep_idx + 1 + trimmed_start + quote_off;
            let abs_start = line_offset + col0;
            let abs_end = abs_start + val_str.len();
            if !overlaps_existing(findings, abs_start, abs_end) {
                findings.push(Finding {
                    rule_id: "high-entropy-secret",
                    title: "High-Entropy Generic Secret Assignment",
                    severity: Severity::Medium,
                    file: file.to_string(),
                    line: line_no,
                    col: col0 + 1,
                    byte_start: abs_start,
                    byte_end: abs_end,
                    redacted: redact_token(val_str),
                    entropy: ent,
                });
            }
        }
    }
}

/// Scan UTF-8 text belonging to `file_label` and return all detected secret findings.
pub fn scan_text(file_label: &str, text: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut offset = 0usize;

    for (idx, raw_line) in text.split_inclusive('\n').enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches(['\r', '\n']);
        if !line.contains("secret-sieve:ignore") && !line.contains("noscan") {
            scan_prefix_rules(file_label, line, line_no, offset, &mut findings);
            scan_structural_rules(file_label, line, line_no, offset, &mut findings);
        }
        offset += raw_line.len();
    }

    findings.sort_by_key(|f| (f.byte_start, f.byte_end));
    findings
}

/// Scan `text` and return `(safely_redacted_text, findings)`.
pub fn redact_text(file_label: &str, text: &str) -> (String, Vec<Finding>) {
    let findings = scan_text(file_label, text);
    if findings.is_empty() {
        return (text.to_string(), findings);
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for f in &findings {
        if f.byte_start >= cursor && f.byte_end <= text.len() {
            out.push_str(&text[cursor..f.byte_start]);
            out.push_str(&f.redacted);
            cursor = f.byte_end;
        }
    }
    out.push_str(&text[cursor..]);
    (out, findings)
}
