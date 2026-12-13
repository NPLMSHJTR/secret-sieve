//! `secret-sieve` — Zero-Dependency Pure-Rust Multi-Threaded Secret Scanner & Redactor.

pub mod entropy;
pub mod format;
pub mod scanner;
pub mod wasm_api;

#[cfg(test)]
mod tests {
    use crate::entropy::{is_valid_jwt_header, shannon_entropy};
    use crate::format::format_sarif;
    use crate::scanner::{redact_text, scan_text, Severity};
    use crate::wasm_api::{
        ss_alloc_input, ss_create, ss_destroy, ss_output_len, ss_output_ptr, ss_redact, ss_scan,
    };

    #[test]
    fn detects_major_cloud_ai_vcs_db_and_jwt_secrets() {
        // Synthesize realistic test tokens at runtime so static push-protection never false-positives
        let gh_tok = ["ghp", "_", "9kLm2PqRsT4vWxYz8AbCdEfGhIjKlMnOpQrS"].concat();
        let aws_tok = ["AKIA", "7X9Q2M4P8L3K5N6R2T9W"].concat();
        let stripe_tok = ["sk_live_", "9mN2pQ5rT8vW1xY4zA7bC0dE3fG"].concat();
        let db_uri = ["postgres://", "admin:S3cr3tP4ssW0rd99", "@db.prod.internal:5432/app"].concat();
        let jwt = [
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            ".",
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6ImFkbWluIn0",
            ".",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ]
        .concat();
        let pem = ["-----BEGIN ", "RSA PRIVATE KEY-----"].concat();
        let ent_sec = ["v9K#m2P8", "xQ4!rT7zW1bN6dF3"].concat();

        let sample = format!(
            "GITHUB_TOKEN={gh_tok}\n\
             AWS_ACCESS_KEY_ID={aws_tok}\n\
             STRIPE_KEY=\"{stripe_tok}\"\n\
             DATABASE_URL=\"{db_uri}\"\n\
             AUTH_JWT={jwt}\n\
             {pem}\n\
             client_secret = \"{ent_sec}\"\n\
             IGNORED_TOK={gh_tok} # secret-sieve:ignore\n"
        );

        let findings = scan_text(".env", &sample);
        assert_eq!(findings.len(), 7, "expected 7 findings (1 ignored), got {findings:?}");
        assert!(findings.iter().any(|f| f.rule_id == "github-classic-pat"));
        assert!(findings.iter().any(|f| f.rule_id == "aws-access-key"));
        assert!(findings.iter().any(|f| f.rule_id == "stripe-live-secret"));
        assert!(findings.iter().any(|f| f.rule_id == "db-uri-credentials"));
        assert!(findings.iter().any(|f| f.rule_id == "jwt-bearer-token"));
        assert!(findings.iter().any(|f| f.rule_id == "pem-private-key"));
        assert!(findings.iter().any(|f| f.rule_id == "high-entropy-secret"));
        assert!(findings.iter().any(|f| f.severity == Severity::Critical));
    }

    #[test]
    fn filters_placeholders_and_invalid_jwt_headers() {
        assert!(is_valid_jwt_header("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));
        assert!(!is_valid_jwt_header("eyJub3RfYV9qd3QiOjEyM30"));
        assert!(shannon_entropy(b"aaaaaaaaaa") < 0.01);
        assert!(shannon_entropy(b"aB3$xY9!kL2@mN7#") > 3.9);

        let safe_doc = "API_KEY=\"YOUR_API_KEY_PLACEHOLDER_12345678\"\n\
                        DATABASE_URL=\"postgres://user:example_pass@localhost:5432/dev\"\n";
        let findings = scan_text("README.md", safe_doc);
        assert!(findings.is_empty(), "expected 0 false positives, got {findings:?}");
    }

    #[test]
    fn safe_redaction_and_sarif_export_work_end_to_end() {
        let gh_tok = ["ghp", "_", "9kLm2PqRsT4vWxYz8AbCdEfGhIjKlMnOpQrS"].concat();
        let src = format!("token = \"{gh_tok}\"\n");
        let (redacted, findings) = redact_text("config.toml", &src);
        assert_eq!(findings.len(), 1);
        assert!(!redacted.contains(&gh_tok));
        assert!(redacted.contains("ghp_****pQrS"));

        let sarif = format_sarif(&findings);
        assert!(sarif.contains("\"version\":\"2.1.0\""));
        assert!(sarif.contains("\"ruleId\":\"github-classic-pat\""));
    }

    #[test]
    fn wasm_c_abi_scan_and_redact_lifecycle() {
        let gh_tok = ["ghp", "_", "9kLm2PqRsT4vWxYz8AbCdEfGhIjKlMnOpQrS"].concat();
        let src = format!("GITHUB_TOKEN={gh_tok}\n");
        // SAFETY: Exercise exact WASM C-ABI lifecycle
        unsafe {
            let sieve = ss_create();
            assert!(!sieve.is_null());
            let dst = ss_alloc_input(sieve, src.len());
            std::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len());
            let json_len = ss_scan(sieve, 0);
            assert!(json_len > 40);
            let slice = std::slice::from_raw_parts(ss_output_ptr(sieve), ss_output_len(sieve));
            let json = std::str::from_utf8(slice).expect("valid utf8");
            assert!(json.contains("\"count\":1"));

            let red_len = ss_redact(sieve);
            assert!(red_len > 10);
            let red_slice = std::slice::from_raw_parts(ss_output_ptr(sieve), ss_output_len(sieve));
            let red_str = std::str::from_utf8(red_slice).expect("valid utf8");
            assert!(!red_str.contains(&gh_tok));
            ss_destroy(sieve);
        }
    }
}
