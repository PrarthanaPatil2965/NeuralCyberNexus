# 🛡️ Phishing Message & Link Risk Analyzer

[![Phishing eval](https://github.com/PrarthanaPatil2965/NeuralCyberNexus/actions/workflows/phishing.yml/badge.svg?branch=hackathon)](https://github.com/PrarthanaPatil2965/NeuralCyberNexus/actions/workflows/phishing.yml)

> **PS 01 — Phishing Message & Link Risk Analyzer.** Analyze a pasted
> message or URL for defined risk indicators, explain warning signs in plain
> language, and provide a risk level with safe next steps.

**Live demo:** <https://web-production-c579bffb.up.railway.app> (no login;
opens the analyzer). Hosted on Railway and deployed by hand from the
`hackathon` branch (see [docs/DEPLOY.md](docs/DEPLOY.md)), so it can lag the
latest commit. To see exactly this source, [run it locally](#run-it-locally).

**Admin password (demo):** `W5aME0qicPfYD3fz7AvYMDS0` (sign in at `/login`)

**Paste a suspicious SMS, WhatsApp message, email or link. Get a clear
risk level, the warning signs explained in plain language, and safe next
steps, in English, Hindi, Bengali, Gujarati or Kannada.**

| PS 01 asks for | Where it is |
| --- | --- |
| Analyze a pasted message **or URL** | One box takes either; a lone URL is analyzed as a link |
| **Defined risk indicators** | A fixed, documented rule set (OTP/PIN requests, payment demands, urgency and threats, lookalike / brand-mismatch domains, shorteners, IP and punycode hosts, sender mismatch, …); see [docs/PHISHING_ANALYZER.md](docs/PHISHING_ANALYZER.md) |
| **Explain warning signs in plain language** | Top 3 reasons, each phrase highlighted in the message, English / हिंदी and an "Explain simply" mode |
| **Risk level** | Low / Medium / High / Critical with a 0–100 score and the likely scam type |
| **Safe next steps** | Steps for the scam type, plus a recovery checklist (bank, 1930, cybercrime.gov.in, Sanchar Saathi) and a printable report |

The analyzer is built on **AgentShield**, our policy engine for AI agents
(see [How "Protect AI agents" decides](#how-protect-ai-agents-decides-agentshield) below).

Built for the scams people in India actually receive: fake KYC updates, UPI
"refunds", India Post parcel fees, electricity disconnection threats, WFH /
Telegram task jobs, "scan this QR to receive money", CEO / vendor bank-detail
changes, prize / lottery messages and "digital arrest" calls.

## What it does

- **Verdict card (mobile-first).** It shows:
  - the risk level and a 0 to 100 score;
  - the likely scam type;
  - a one-sentence summary;
  - the top 3 reasons;
  - safe next steps.
- **5 languages and an "Explain simply" mode.** English and Hindi are
  hand-written. Bengali, Gujarati and Kannada are machine-translated from the English with
  Sarvam AI (once, offline, product text only; not reviewed by native
  speakers, and the page says so). Detection covers English, Hindi,
  Hinglish and Kannada.
- **Defanged links.** For example `hxxps://sbi-kyc[.]in`. Links are never
  clickable and have a copy button.
- **"I already clicked, paid or shared an OTP" checklist:**
  - call your bank on its official number;
  - block cards and UPI;
  - change passwords;
  - call **1930**;
  - report at **cybercrime.gov.in**;
  - report the number on **Sanchar Saathi (Chakshu)**.
- **Download report:** a one-page printable summary.
- **"If an AI assistant read this."** The same message is sent to
  AgentShield's policy engine as an *untrusted* request for the action it asks
  for (`transfer_funds`, `share_otp` or `send_email`). It shows that an AI
  email or payment assistant would be **blocked** or **held for approval**.
- **The public page explains itself.** Besides the analyzer it has:
  - **How it works:** an interactive four-step walkthrough (read, match,
    score, explain) using real engine output;
  - **Defined risk indicators:** all 48 indicators with their points and
    hard-stop flags, in English and Hindi, generated from the engine
    (`scripts/export_phishing_indicators.py`; a test fails if it drifts);
  - **Accuracy:** the held-out results (never used for tuning), read live
    from the gateway;
  - **API & SMS alerts:** cURL, Python and Android examples.
- **Public, no login.** `/` opens `/analyze`. A server proxy adds a
  per-client rate limit (20 checks a minute by default, held in the single
  web process's memory) and the 12,000-character cap.

## Signed-in workspace

Sign in at `/login`. `ADMIN_PASSWORD` gives an admin session and the
optional `OPERATOR_PASSWORD` a read-only operator session. Signing out
returns you to the public analyzer (`/analyze`).

| Sidebar | Page | What it is for |
| --- | --- | --- |
| Analyze | **Phishing & Link Risk Analyzer** | The same analyzer, inside the console |
| Analyze | **Protect AI agents** (Document Lab) | Upload a document; see the hidden instructions in it and every action an AI agent is stopped from taking |
| Monitor | **Activity Monitor** | Live decision trail: filter by decision or source, search, inspect a record, send a manual check |
| Monitor | **Analytics** | Decision volume, enforcement mix, detector performance, top tools, over 1H / 24H / 7D / 30D / all |
| Monitor | **Threat Intelligence** | Detector findings grouped by inferred category and severity, with a finding inspector |

- **Linked records.** "Open this record" links on Analytics and Threat
  Intelligence open Activity Monitor with that record selected
  (`/workspace/activity?call=<id>`).
- **Navigation.** On desktop the ☰ button hides or shows the sidebar and the
  panel button collapses it to icons. On phones ☰ opens the menu drawer.

### Document Lab: files and personal data

- **Accepted files**, up to 2 MB:
  - PDF;
  - Word `.docx`, including headers, footers, footnotes and comments
    (where hidden instructions are often placed; legacy `.doc` is not
    supported);
  - images `.png` / `.jpg`, read by Tesseract OCR (installed in the Docker
    image, English + Hindi; capped at 25 megapixels);
  - plain-text formats (`.txt`, `.md`, `.html`, `.eml`, `.csv`, `.json`, …).
- **PII masking** ([agentshield/pii.py](agentshield/pii.py), offline and
  deterministic).
  - **What is masked:** Aadhaar, PAN, GSTIN, card numbers (Luhn-checked),
    bank account, IFSC, UPI ID, email, phone, passport, voter ID and date
    of birth.
  - **How:** each becomes a placeholder such as `«AADHAAR ••••0123»` (the
    last four digits stay for numbers).
  - **When:** *before* the text is shown, scanned by a detector or written
    to the audit log.
  - **What stays visible:** only the address or account a malicious
    document tries to send data or money to, because it is evidence of the
    attack. An address that is not clearly the attacker's is masked.
  - **Where else:** the audit log masks the `context` of *every* call, not
    only Document Lab uploads.
  - **On screen:** each result shows a banner such as "7 personal details
    masked", with counts by type.
- **Nothing is stored.** The uploaded file is never kept; only its SHA-256
  is.

## How it decides (transparent, deterministic, offline by default)

[agentshield/phishing.py](agentshield/phishing.py) is a rule engine.

- **Scoring.**
  - Each signal adds visible points, counted once per signal and capped at
    100.
  - Bands: Low < 25, Medium 25 to 49, High 50 to 74, Critical ≥ 75.
  - "Likely scam" means a score ≥ 50.
  - **The score is an additive heuristic, not a probability of fraud.** A
    score of 60 does not mean "60% likely to be a scam".
- **A Low result is not a guarantee.** It means no known indicator raised
  the risk. The UI says so on every Low result and still shows safe next
  steps.
- **Hard stops.** These force at least 55:
  - an OTP / PIN / password request;
  - a lookalike or homoglyph domain;
  - `user@host` URL tricks;
  - a brand-name vs. link mismatch.
- **Signals covered.**
  - Scam patterns: KYC, disconnection, parcel fee, job / task, upfront fee,
    QR-to-receive, UPI collect / PIN, digital arrest, prize, gift card /
    crypto, guaranteed returns, bank-detail change.
  - Message signals: unknown UPI IDs, callback numbers, spoofed sender and
    Reply-To headers, SPF / DKIM failures.
  - URL tricks: shorteners, IP literals, punycode, risky TLDs, free hosting.
- **Negations.** "Never share your OTP" is not a request, in all four
  languages.
- **Opt-in live check (makes external requests).**
  - It sends `HEAD` requests to the link's host (no query string, cookies or
    body) to follow up to 4 redirects, and sends the domain name to
    `rdap.org` to look up its age.
  - It contacts public addresses only, on ports 80 and 443.
  - Every hop is re-validated and connections are pinned to the checked IP
    (SSRF-safe).

- **Optional AI second opinion (not enabled on the live demo).** An operator
  can enable an LLM that gives a second opinion in its own card. It never
  changes the rules score, level, confidence or next steps. On the default
  (unpaid provider) tier only fictional demo samples are sent; a user's own
  text is sent only on a declared paid tier and only after the user ticks an
  opt-in box naming the provider. Text is masked first, the call has a hard
  deadline (≤ 10 s), and any failure shows "Second opinion unavailable".
  Details: [docs/PHISHING_ANALYZER.md](docs/PHISHING_ANALYZER.md); measured
  comparison: [docs/BENCHMARK_PHISHING_LLM.md](docs/BENCHMARK_PHISHING_LLM.md).

## Honest evaluation

The labelled set has 225 hand-written samples (42% legitimate; English,
Hindi, Hinglish and Kannada) with a frozen 50/50 split. Rules were tuned on
`train` only. **Held-out, never used for tuning (n=112: 65 phishing, 47
legitimate): precision 1.00, recall 0.80, F1 0.89, false-positive rate
0.00.** Full tables and every miss are in
[docs/BENCHMARK_PHISHING.md](docs/BENCHMARK_PHISHING.md).

- This is a small self-written set, **not a real-world detection rate**. The
  same team wrote both halves and the split is by row, not by campaign, so
  the held-out numbers are likely optimistic.
- **Recall 0.80 is below the 0.85 target; the target is not met.**
- **Independent check (OpenPhish, 2026-12-05):** of 300 live phishing URLs
  pasted as bare links with no message, 2 were flagged (score ≥ 50). Most
  were random subdomains on free hosting. The analyzer relies on the message
  around a link, so do not treat a Low result for a bare link as safe.
- The CI gate is a regression guard: held-out recall ≥ 0.78 and FPR ≤ 0.08.

```bash
python scripts/evaluate_phishing.py --gate     # train + held-out, CI gate
python -m pytest -q tests/test_phishing.py     # rules, negations, languages, SSRF, HTTP
```

## Run it locally

```bash
python -m venv .venv && .venv/Scripts/pip install -r requirements.txt   # (bin/ on macOS/Linux)
cp .env.example .env            # set AGENTSHIELD_API_KEY (any long random string)
.venv/Scripts/python -m uvicorn agentshield.gateway.app:app --port 8000
cd web && cp .env.example .env.local && npm install && npm run dev
# open http://localhost:3000  → /analyze (no login)
WEB_URL=http://localhost:3000 scripts/smoke.sh
python -m pytest -q tests/test_doclab.py   # Document Lab: masking, .docx, OCR, uploads
```

Image uploads need the `tesseract` binary on `PATH`. The Docker image
installs it. Without it, image uploads return a clear "OCR is not installed"
error and every other file type still works.

Docs (full index: [docs/README.md](docs/README.md)):

- [docs/PHISHING_ANALYZER.md](docs/PHISHING_ANALYZER.md): method.
- [docs/DEMO_3MIN.md](docs/DEMO_3MIN.md): demo script.
- [docs/QA.md](docs/QA.md): judge Q&A.
- [docs/SMS_ANDROID.md](docs/SMS_ANDROID.md): check every incoming SMS automatically on Android (`/api/public/sms`).
- [docs/PHISHING_BUSINESS.md](docs/PHISHING_BUSINESS.md): who it is for.

---

## How "Protect AI agents" decides (AgentShield)

The "If an AI assistant read this" button and the **Protect AI agents** page
both use **AgentShield**, a policy engine that sits between an AI agent and
its tools. Every tool call the agent tries is checked *before it runs* and
gets a logged decision: **ALLOW**, **DENY** or **REQUIRE_APPROVAL** (shown as
HOLD). It fails closed.

- **Untrusted by default.** Text from a message or an uploaded document is
  treated as third-party data. An action it asks for is labelled
  *untrusted*, so a payment, an email to an outside address or a customer
  data export is denied or held for a human.
- **Hidden content is surfaced.** Document Lab reads white-on-white PDF text,
  HTML-hidden text, comments, zero-width characters and base64 payloads, and
  shows them next to what the agent is actually given.
- **Everything is audited.** Every decision lands in the audit trail that
  Activity Monitor, Analytics and Threat Intelligence read, with personal
  details masked.

## Architecture (as deployed)

```
Browser ─┬─ /analyze (public) ──────────────┐
         ├─ /workspace/* (signed in) ───────┤  Next.js web service
         └─ Android SMS → /api/public/sms ──┘  (rate limit, origin check,
                                               server-held API key)
                                │
                                ▼
                FastAPI gateway (agentshield.gateway.app)
                ├─ /v1/phishing/analyze      phishing rule engine
                ├─ /v1/phishing/evaluation   held-out benchmark numbers
                ├─ /v1/check                 AgentShield policy decision
                ├─ /v1/document/analyze      Document Lab (+ PII masking, OCR)
                └─ /v1/audit                 audit trail (PII-masked context)
```

Both services run on Railway from the `hackathon` branch. The web service
reaches the gateway over Railway's private network, and the gateway keeps its
audit log on a volume. See [docs/DEPLOY.md](docs/DEPLOY.md).

## Tests

```bash
python -m pytest -q tests/test_phishing.py       # rules, negations, languages, SSRF, HTTP
python -m pytest -q tests/test_phishing_llm.py   # LLM second opinion: opt-in, isolation, fallbacks
python -m pytest -q tests/test_doclab.py         # Document Lab: masking, .docx, OCR, uploads
cd web && npm test                               # client IP trust + rate-limit boundaries
python scripts/evaluate_phishing.py --gate   # held-out evaluation gate (also in CI)
WEB_URL=https://web-production-c579bffb.up.railway.app scripts/smoke.sh   # live smoke test
```
