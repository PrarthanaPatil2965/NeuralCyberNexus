"use client";

import { ArrowUpRight, Check, Copy, ExternalLink, Terminal } from "lucide-react";
import { useState } from "react";

/**
 * The marketing site's code-tabs block, rewritten for the analyzer's two
 * public routes. The response sample is trimmed real engine output.
 */
const SITE = "https://web-production-c579bffb.up.railway.app";

const snippets = {
  curl: {
    label: "cURL",
    filename: "analyze.sh",
    code: `curl -X POST ${SITE}/api/public/analyze \\
  -H "content-type: application/json" \\
  -H "origin: ${SITE}" \\
  -d '{ "message": "SBI KYC pending. Share OTP at http://sbi-kyc-update.xyz" }'

# Or a single link:
#   -d '{ "url": "http://sbi-kyc-update.xyz/login" }'`,
  },
  python: {
    label: "Python",
    filename: "check.py",
    code: `import requests

SITE = "${SITE}"
result = requests.post(
    f"{SITE}/api/public/analyze",
    headers={"origin": SITE},
    json={"message": open("sms.txt", encoding="utf-8").read()},
    timeout=20,
).json()

print(result["risk_level"].upper(), result["risk_score"], "/ 100")
print(result["summary"])
for step in result["safe_next_steps"]:
    print("-", step["title"])`,
  },
  sms: {
    label: "Android SMS",
    filename: "macrodroid · HTTP request",
    code: `POST ${SITE}/api/public/sms        (?lang=hi for Hindi)
Content-Type: text/plain
Origin: ${SITE}

[sms_message]

→ reply (one line, ready for a notification):
🚨 CRITICAL 100/100 · Fake KYC / account update · This looks like a
   fake KYC or account-update message trying to get you to enter your
   bank login or OTP on a fake page.`,
  },
  response: {
    label: "Response",
    filename: "response.json (trimmed)",
    code: `{
  "risk_score": 100,
  "risk_level": "critical",
  "likely_phishing": true,
  "scam_type": "kyc_update",
  "summary": "This looks like a fake KYC or account-update message trying to get you to enter your bank login or OTP on a fake page.",
  "top_reasons": ["credential_request", "lookalike_domain", "display_domain_mismatch"],
  "findings": [{
    "key": "credential_request",
    "points": 36,
    "phrase": "Share OTP",
    "reason": "Legitimate banks and services do not need you to send a one-time code, password, PIN, or recovery code in a message.",
    "simple": "It asks for your OTP, PIN or password. Never share these."
  }, …],
  "safe_next_steps": [{
    "title": "Update KYC only through official channels",
    "detail": "Banks and UIDAI never complete KYC through an SMS link. Use your bank's official app or visit a branch."
  }, …],
  "headline_hi": "…", "summary_hi": "…"
}`,
  },
} as const;

type Tab = keyof typeof snippets;

export function AnalyzerDocsCode() {
  const [tab, setTab] = useState<Tab>("curl");
  const [copied, setCopied] = useState(false);
  const snippet = snippets[tab];

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(snippet.code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="docs-code-shell">
      <div className="docs-code-top">
        <div className="docs-tabs" role="tablist" aria-label="Code examples">
          {(Object.keys(snippets) as Tab[]).map((key) => (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={tab === key}
              onClick={() => setTab(key)}
              className={tab === key ? "is-active" : ""}
            >
              {snippets[key].label}
            </button>
          ))}
        </div>
        <button type="button" className="docs-copy-button" onClick={copy}>
          {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <div className="docs-filename">
        <Terminal className="h-3.5 w-3.5" />
        {snippet.filename}
      </div>
      <pre className="docs-pre">
        <code>{snippet.code}</code>
      </pre>
      <div className="docs-code-bottom">
        <span>
          <span className="live-dot" /> 20 checks / minute per connection · nothing stored
        </span>
        <a
          href="https://github.com/PrarthanaPatil2965/NeuralCyberNexus/blob/hackathon/docs/PHISHING_ANALYZER.md"
          target="_blank"
          rel="noreferrer"
        >
          Method <ExternalLink className="h-3 w-3" />
        </a>
      </div>
    </div>
  );
}

const DOCS = "https://github.com/PrarthanaPatil2965/NeuralCyberNexus/blob/hackathon/docs";

export function AnalyzerDocsLinks() {
  return (
    <div className="docs-link-list">
      <a href={`${DOCS}/PHISHING_ANALYZER.md`} target="_blank" rel="noreferrer">
        <span>
          <strong>Method</strong>
          <small>Indicators, scoring, hard stops and the guarded live check</small>
        </span>
        <ArrowUpRight className="h-4 w-4" />
      </a>
      <a href={`${DOCS}/BENCHMARK_PHISHING.md`} target="_blank" rel="noreferrer">
        <span>
          <strong>Benchmark</strong>
          <small>Held-out results, every miss listed, known limits</small>
        </span>
        <ArrowUpRight className="h-4 w-4" />
      </a>
      <a href={`${DOCS}/SMS_ANDROID.md`} target="_blank" rel="noreferrer">
        <span>
          <strong>Check every SMS on Android</strong>
          <small>MacroDroid setup for automatic alerts</small>
        </span>
        <ArrowUpRight className="h-4 w-4" />
      </a>
    </div>
  );
}
