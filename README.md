# secret-sieve

> **Blazing-fast, zero-dependency, single-binary Rust secret & API key scanner — works across every programming language, pre-commit hooks, GitHub Code Scanning (SARIF 2.1.0), and 100% offline in your browser via WebAssembly.**

[![CI](https://github.com/NPLMSHJTR/secret-sieve/actions/workflows/ci.yml/badge.svg)](https://github.com/NPLMSHJTR/secret-sieve/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/NPLMSHJTR/secret-sieve)](https://github.com/NPLMSHJTR/secret-sieve/releases)
[![WASM Size](https://img.shields.io/badge/WASM-90%20KB-10b981.svg)](https://nplmshjtr.github.io/secret-sieve/)
[![Zero Dependencies](https://img.shields.io/badge/Cargo%20Deps-0%20Crates-38bdf8.svg)](Cargo.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)

**Try 100% Offline in Browser (Zero Upload, Rust WASM):** https://nplmshjtr.github.io/secret-sieve/

<p align="center">
  <img src="docs/assets/preview.png" alt="secret-sieve 100% Offline Rust WebAssembly Privacy Scanner & Redactor" width="900" />
</p>

<p align="center">
  <img src="docs/assets/cli-demo.svg" alt="secret-sieve native CLI terminal scan & redaction output" width="840" />
</p>

---

## Why `secret-sieve`?

| Feature | `secret-sieve` | Heavy Regex Scanners |
| :--- | :--- | :--- |
| **Runtime & Dependencies** | **Single ~307 KB binary, 0 crates** | Python/Go/Docker runtimes + dozens of deps |
| **Language Support** | **Any language** (Python, JS/TS, Go, Rust, Java, `.env`, YAML, Terraform, Logs) | Varies |
| **Multi-Core Scanning** | Parallel `std::thread::scope` across all CPU cores | Often single-threaded |
| **Low False Positives** | Real **Base64URL JWT header verification**, Shannon entropy, placeholder filter | Regex-only false positives |
| **Safe Redaction** | Built-in `--redact` masks secrets for bug reports / AI prompts | Scan-only |
| **GitHub Code Scanning** | Native **OASIS SARIF 2.1.0** (`--format sarif`) | Plugin needed |
| **Offline Browser Tool** | Live **Rust WASM** privacy redactor (0 bytes sent over network) | None |

## Built-In Detectors (24+ High-Precision Rules)

- **Cloud & AI**: AWS (`AKIA`/`ASIA`), Google Cloud & Gemini (`AIza...`), OpenAI (`sk-proj-...`), Anthropic Claude (`sk-ant-...`), Hugging Face (`hf_...`)
- **VCS & Registries**: GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `github_pat_`), GitLab (`glpat-`), npm (`npm_`), PyPI (`pypi-AgEI...`)
- **Payments & Messaging**: Stripe (`sk_live_`, `rk_live_`), Slack (`xoxb-`, `xoxp-`, webhooks), Discord webhooks, SendGrid (`SG.`)
- **Infra & Auth**: PEM Private Keys (RSA/EC/OpenSSH/PGP), Database Connection URIs (`postgres://`, `mysql://`, `mongodb+srv://`, `redis://`, `amqp://`), **Base64URL-verified JWT tokens**, and **Shannon Entropy (`H >= 4.05`)** generic credential assignment detection.

## Quick Start

Download a prebuilt binary from [Releases](https://github.com/NPLMSHJTR/secret-sieve/releases) (Windows `.exe`, Linux, macOS Apple Silicon):

```bash
# Scan an entire repository across all CPU cores
secret-sieve .

# Use as a strict CI / Git pre-commit gate
secret-sieve . --fail-on high

# Output JSON for scripts or OASIS SARIF 2.1.0 for GitHub Code Scanning
secret-sieve . --format json
secret-sieve . --format sarif --output results.sarif

# Safely redact secrets in a log or .env before sharing with teammates or AI tools
secret-sieve --redact debug.log --output debug.safe.log
```

### Inline Suppression

Add `# secret-sieve:ignore` (or `// secret-sieve:ignore`) to any line containing an intentional test fixture.

### GitHub Actions Integration (Code Scanning)

```yaml
- name: Scan repository for leaked secrets
  run: |
    ./secret-sieve . --format sarif --output secret-sieve.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: secret-sieve.sarif
```

## License

MIT — see [LICENSE](LICENSE).
