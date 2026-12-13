//! Multi-threaded Zero-Dependency CLI for `secret-sieve`.
//! Recursively scans repositories across all CPU cores, skips binary/build directories,
//! outputs Text / JSON / SARIF 2.1.0, and supports safe file redaction & CI exit codes.

use std::env;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::Instant;

use secret_sieve::format::{format_json, format_sarif};
use secret_sieve::scanner::{redact_text, scan_text, Finding, Severity};

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".venv",
    "venv",
    "__pycache__",
    "vendor",
    ".idea",
    ".vscode",
];

const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Copy, Clone, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
}

fn print_help() {
    println!(
        "secret-sieve v1.0.0 — Blazing-Fast Zero-Dependency Rust Secret Scanner\n\n\
         USAGE:\n  \
           secret-sieve [PATH] [OPTIONS]\n  \
           secret-sieve --redact <FILE> [--output <OUT>]\n\n\
         OPTIONS:\n  \
           --format <text|json|sarif>    Output format (default: text; sarif = OASIS SARIF 2.1.0)\n  \
           --fail-on <critical|high|medium|none>  Exit code 1 threshold (default: high)\n  \
           --redact <FILE>               Mask all detected secrets in FILE safely\n  \
           --output <PATH>               Write redacted or formatted output to file\n  \
           --threads <N>                 Parallel worker threads (default: all logical cores)\n  \
           --smoke-test                  Run built-in multi-rule self-verification\n  \
           --help                        Print this help message"
    );
}

fn collect_files(root: &Path, out: &mut Vec<PathBuf>) {
    if root.is_file() {
        out.push(root.to_path_buf());
        return;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let skip = path
                .file_name()
                .and_then(OsStr::to_str)
                .is_some_and(|name| SKIP_DIRS.contains(&name));
            if skip {
                continue;
            }
            collect_files(&path, out);
        } else if path.is_file()
            && entry
                .metadata()
                .is_ok_and(|meta| meta.len() <= MAX_FILE_BYTES)
        {
            out.push(path);
        }
    }
}

fn is_probably_binary(bytes: &[u8]) -> bool {
    let probe = bytes.len().min(8192);
    bytes[..probe].contains(&0)
}

fn main() -> ExitCode {
    let mut target_path = PathBuf::from(".");
    let mut format = OutputFormat::Text;
    let mut fail_on: Option<Severity> = Some(Severity::High);
    let mut redact_file: Option<PathBuf> = None;
    let mut output_file: Option<PathBuf> = None;
    let mut threads = thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1);
    let mut smoke_test = false;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                print_help();
                return ExitCode::SUCCESS;
            }
            "--smoke-test" => smoke_test = true,
            "--format" | "-f" => {
                let Some(v) = args.next() else {
                    eprintln!("error: missing value for --format");
                    return ExitCode::FAILURE;
                };
                format = match v.as_str() {
                    "text" => OutputFormat::Text,
                    "json" => OutputFormat::Json,
                    "sarif" => OutputFormat::Sarif,
                    _ => {
                        eprintln!("error: invalid format `{v}`");
                        return ExitCode::FAILURE;
                    }
                };
            }
            "--fail-on" => {
                let Some(v) = args.next() else {
                    eprintln!("error: missing value for --fail-on");
                    return ExitCode::FAILURE;
                };
                fail_on = match v.as_str() {
                    "critical" => Some(Severity::Critical),
                    "high" => Some(Severity::High),
                    "medium" | "any" => Some(Severity::Medium),
                    "none" => None,
                    _ => {
                        eprintln!("error: invalid --fail-on `{v}`");
                        return ExitCode::FAILURE;
                    }
                };
            }
            "--redact" => {
                let Some(v) = args.next() else {
                    eprintln!("error: missing file for --redact");
                    return ExitCode::FAILURE;
                };
                redact_file = Some(PathBuf::from(v));
            }
            "--output" | "-o" => {
                let Some(v) = args.next() else {
                    eprintln!("error: missing path for --output");
                    return ExitCode::FAILURE;
                };
                output_file = Some(PathBuf::from(v));
            }
            "--threads" | "-j" => {
                let Some(v) = args.next().and_then(|s| s.parse::<usize>().ok()) else {
                    eprintln!("error: invalid --threads");
                    return ExitCode::FAILURE;
                };
                threads = v.max(1);
            }
            other if !other.starts_with('-') => {
                target_path = PathBuf::from(other);
            }
            other => {
                eprintln!("error: unknown argument `{other}`");
                return ExitCode::FAILURE;
            }
        }
    }

    if smoke_test {
        let gh = ["ghp", "_", "9kLm2PqRsT4vWxYz8NqWrTzYpKmJvHxDnBsF"].concat();
        let aws = ["AKIA", "7X9Q2M4P8L3K5N6R2T9W"].concat();
        let sample = format!("GITHUB_TOKEN={gh}\nAWS_KEY={aws}\n");
        let t0 = Instant::now();
        let (redacted, findings) = redact_text("smoke.env", &sample);
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        let sarif = format_sarif(&findings);
        println!(
            "[OK] secret-sieve detected {} secrets in {ms:.3}ms (SARIF {} bytes, redacted={})",
            findings.len(),
            sarif.len(),
            !redacted.contains(&gh)
        );
        return if findings.len() == 2 && !redacted.contains(&gh) {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    if let Some(path) = redact_file {
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("error reading {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
        };
        let (redacted, findings) = redact_text(&path.display().to_string(), &text);
        if let Some(out_path) = output_file {
            if let Err(e) = fs::write(&out_path, &redacted) {
                eprintln!("error writing {}: {e}", out_path.display());
                return ExitCode::FAILURE;
            }
            eprintln!(
                "Redacted {} secret(s) -> {}",
                findings.len(),
                out_path.display()
            );
        } else {
            print!("{redacted}");
        }
        return ExitCode::SUCCESS;
    }

    let t0 = Instant::now();
    let mut files = Vec::new();
    collect_files(&target_path, &mut files);
    files.sort();

    let next_idx = AtomicUsize::new(0);
    let total_bytes = AtomicUsize::new(0);
    let total_files = AtomicUsize::new(0);
    let all_findings: Mutex<Vec<Finding>> = Mutex::new(Vec::new());
    let worker_count = threads.clamp(1, files.len().max(1));

    thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| {
                let mut local_findings = Vec::new();
                loop {
                    let i = next_idx.fetch_add(1, Ordering::Relaxed);
                    if i >= files.len() {
                        break;
                    }
                    let path = &files[i];
                    let Ok(bytes) = fs::read(path) else {
                        continue;
                    };
                    if is_probably_binary(&bytes) {
                        continue;
                    }
                    let Ok(text) = std::str::from_utf8(&bytes) else {
                        continue;
                    };
                    total_bytes.fetch_add(bytes.len(), Ordering::Relaxed);
                    total_files.fetch_add(1, Ordering::Relaxed);
                    let label = path.display().to_string();
                    local_findings.extend(scan_text(&label, text));
                }
                if local_findings.is_empty() {
                    return;
                }
                if let Ok(mut guard) = all_findings.lock() {
                    guard.extend(local_findings);
                }
            });
        }
    });

    let mut findings = all_findings.into_inner().unwrap_or_default();
    findings.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)).then(a.col.cmp(&b.col)));

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let scanned_files = total_files.load(Ordering::Relaxed);
    let scanned_bytes = total_bytes.load(Ordering::Relaxed);

    let rendered = match format {
        OutputFormat::Json => format_json(&findings, scanned_files, scanned_bytes, elapsed_ms),
        OutputFormat::Sarif => format_sarif(&findings),
        OutputFormat::Text => {
            let mut s = String::new();
            for f in &findings {
                let _ = writeln!(
                    s,
                    "[{}] {}:{}:{}  {} ({})  {}  [H={:.2}]",
                    f.severity.as_str(),
                    f.file,
                    f.line,
                    f.col,
                    f.rule_id,
                    f.title,
                    f.redacted,
                    f.entropy
                );
            }
            let _ = writeln!(
                s,
                "\nsecret-sieve: scanned {} files ({:.1} KB) in {:.1} ms — {} finding(s)",
                scanned_files,
                (scanned_bytes as f64) / 1024.0,
                elapsed_ms,
                findings.len()
            );
            s
        }
    };

    if let Some(out_path) = output_file {
        if let Err(e) = fs::write(&out_path, &rendered) {
            eprintln!("error writing {}: {e}", out_path.display());
            return ExitCode::FAILURE;
        }
    } else {
        print!("{rendered}");
    }

    if fail_on.is_some_and(|min_sev| findings.iter().any(|f| f.severity >= min_sev)) {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
