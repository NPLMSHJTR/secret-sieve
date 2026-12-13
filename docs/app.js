/**
 * secret-sieve Offline WebAssembly Privacy Bridge
 * Runs 100% locally in the browser using pure-Rust `secret_sieve.wasm`.
 */

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8");

const inputEl = document.getElementById("input-text");
const redactedEl = document.getElementById("redacted-text");
const findingsEl = document.getElementById("findings-list");
const teleCount = document.getElementById("tele-count");
const teleMs = document.getElementById("tele-ms");
const summaryBadge = document.getElementById("summary-badge");
const copyToast = document.getElementById("copy-toast");

const state = { wasm: null, sieve: 0 };

// Build realistic synthetic sample at runtime so repo never embeds literal tokens
function buildDemoSample() {
  const gh = ["ghp", "_", "9kLm2PqRsT4vWxYz8NqWrTzYpKmJvHxDnBsF"].join("");
  const aws = ["AKIA", "7X9Q2M4P8L3K5N6R2T9W"].join("");
  const stripe = ["sk_", "live_", "9mN2pQ5rT8vW1xY4zA7bC0dE3fG"].join("");
  const db = ["postgres://", "prod_admin:S3cr3tP4ssW0rd99", "@db.internal:5432/payments"].join("");
  const jwt = [
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
    "eyJzdWIiOiJ1c2VyXzQyIiwicm9sZSI6ImFkbWluIn0",
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
  ].join(".");
  const pem = ["-----BEGIN ", "RSA PRIVATE KEY-----"].join("");
  const ent = ["v9K#m2P8", "xQ4!rT7zW1bN6dF3"].join("");

  return [
    "# Sample .env / deployment config (100% synthetic test fixtures)",
    `GITHUB_TOKEN=${gh}`,
    `AWS_ACCESS_KEY_ID=${aws}`,
    `STRIPE_SECRET="${stripe}"`,
    `DATABASE_URL="${db}"`,
    `ADMIN_JWT="${jwt}"`,
    `TLS_KEY="${pem}"`,
    `INTERNAL_API_SECRET="${ent}"`,
    "",
    "# Lines with inline suppression or obvious doc placeholders are skipped cleanly:",
    `DOCS_EXAMPLE_KEY="YOUR_API_KEY_PLACEHOLDER_12345678"`,
    `TEST_FIXTURE=${gh} # secret-sieve:ignore`,
  ].join("\n");
}

function uploadInput(text) {
  const bytes = encoder.encode(text);
  const ptr = state.wasm.ss_alloc_input(state.sieve, bytes.length);
  new Uint8Array(state.wasm.memory.buffer, ptr, bytes.length).set(bytes);
}

function readOutput() {
  const ptr = state.wasm.ss_output_ptr(state.sieve);
  const len = state.wasm.ss_output_len(state.sieve);
  return decoder.decode(new Uint8Array(state.wasm.memory.buffer, ptr, len));
}

function runScan() {
  if (!state.wasm || !state.sieve) return;
  const src = inputEl.value;
  uploadInput(src);

  const t0 = performance.now();
  state.wasm.ss_scan(state.sieve, 0);
  const json = JSON.parse(readOutput());

  state.wasm.ss_redact(state.sieve);
  const redacted = readOutput();
  const ms = performance.now() - t0;

  redactedEl.value = redacted;
  teleMs.textContent = `${ms.toFixed(2)} ms`;
  teleCount.textContent = `${json.count} 处风险`;
  teleCount.style.color = json.count > 0 ? "#fb7185" : "#34d399";
  summaryBadge.textContent = `${json.count} findings`;

  if (json.count === 0) {
    findingsEl.innerHTML = `<div class="empty-ok">✅ 未检测到任何明文密钥、凭证或高熵敏感令牌！</div>`;
    return;
  }

  findingsEl.innerHTML = "";
  for (const f of json.findings) {
    const row = document.createElement("div");
    row.className = "finding-row";
    row.innerHTML = `
      <span class="sev-pill sev-${f.severity}">${f.severity}</span>
      <span class="mono" style="color:#93c5fd;">${f.rule_id}</span>
      <span>${f.title} <small class="mono" style="color:#94a3b8;">(L${f.line}:C${f.col})</small></span>
      <code class="mono" style="color:#fca5a5;">${f.redacted}</code>
      <span class="mono" style="color:#cbd5e1;">H=${f.entropy.toFixed(2)}</span>
    `;
    findingsEl.appendChild(row);
  }
}

inputEl.addEventListener("input", runScan);

document.getElementById("btn-sample").addEventListener("click", () => {
  inputEl.value = buildDemoSample();
  runScan();
});

document.getElementById("btn-clear").addEventListener("click", () => {
  inputEl.value = "";
  runScan();
});

document.getElementById("file-input").addEventListener("change", (ev) => {
  const file = ev.target.files?.[0];
  if (!file) return;
  file.text().then((txt) => {
    inputEl.value = txt;
    runScan();
  });
});

document.getElementById("btn-redact-copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(redactedEl.value);
    copyToast.textContent = "✅ 已复制安全脱敏文本";
    setTimeout(() => { copyToast.textContent = "实时同步"; }, 1800);
  } catch {
    redactedEl.select();
    document.execCommand("copy");
  }
});

document.getElementById("btn-sarif").addEventListener("click", () => {
  if (!state.wasm || !state.sieve) return;
  uploadInput(inputEl.value);
  state.wasm.ss_scan(state.sieve, 1);
  const sarif = readOutput();
  const blob = new Blob([sarif], { type: "application/sarif+json" });
  const a = document.createElement("a");
  a.download = "secret-sieve-report.sarif";
  a.href = URL.createObjectURL(blob);
  a.click();
});

async function init() {
  const resp = await fetch("./secret_sieve.wasm");
  if (!resp.ok) throw new Error(`HTTP ${resp.status} loading secret_sieve.wasm`);
  let inst;
  if (WebAssembly.instantiateStreaming) {
    try {
      inst = await WebAssembly.instantiateStreaming(resp.clone(), {});
    } catch {
      inst = await WebAssembly.instantiate(await resp.arrayBuffer(), {});
    }
  } else {
    inst = await WebAssembly.instantiate(await resp.arrayBuffer(), {});
  }
  state.wasm = inst.instance.exports;
  state.sieve = state.wasm.ss_create();
  inputEl.value = buildDemoSample();
  runScan();
}

init().catch((err) => {
  teleCount.textContent = `WASM Error: ${err.message}`;
});
