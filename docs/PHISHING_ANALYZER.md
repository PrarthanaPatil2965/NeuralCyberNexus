# Phishing Message & Link Risk Analyzer: method

PS 01: analyze a pasted message or URL for defined risk indicators, explain
the warning signs in plain language, and give a risk level with safe next
steps. Engine: [agentshield/phishing.py](../agentshield/phishing.py).

## Input

- One box takes a message (SMS, WhatsApp, email with headers) **or** a single
  link. A lone URL is analyzed as a link.
- Limits: 12,000 characters per message, 2,048 per URL, at most 5 links
  extracted per message. The public proxy also caps the request body at
  64 KB.
- Languages covered by the indicators: English, Hindi, Hinglish (romanised
  Hindi) and Kannada. **Detection** in other languages is not covered.
- **Display languages:** English and Hindi (hand-written), plus Bengali,
  Gujarati and Kannada. The extra three are machine-translated from the English with Sarvam AI
  (`sarvam-translate:v1`) by `scripts/translate_ui_sarvam.py`:
  - **What is translated:** only the product's own fixed text (interface,
    warning-sign explanations, summaries, safe steps, recovery checklist).
    It is translated once, offline, and checked into
    `web/src/components/phishing/i18n/`.
  - **No user message is ever sent to Sarvam**, and the deployed site makes
    no Sarvam calls and holds no Sarvam key.
  - **Checks:** a translation that loses a placeholder (`{brand}`), a
    number or a web address is retried and otherwise kept in English.
  - **Not reviewed** by native speakers; the page shows a notice in these
    languages. Quoted evidence (the matched phrase, brand or domain) stays
    as written in the message.
- Submitted text is treated as data. It is pattern-matched, never executed
  or followed.

## Defined risk indicators and the score

- 48 named indicators (message wording, link and domain, sender and email
  headers, and the opt-in live check). Each has fixed points. The full list,
  with points and English/Hindi explanations, is on the public page and is
  generated from the engine (a test fails if the two drift).
- **The score is an additive heuristic.** It adds the points of every matched
  indicator (each counted once) and caps at 100. **It is not a calibrated
  probability of fraud.** A score of 60 does not mean "60% likely to be a
  scam".
- Bands: Low 0–24, Medium 25–49, High 50–74, Critical 75–100. A score of 50
  or more is "likely phishing" in the evaluation.
- **Hard stops** force at least 55 (High) on their own: a request for an
  OTP / PIN / password, a lookalike or homoglyph domain, `user@host` URL
  tricks, and a brand name that does not match the link.
- Negations are understood ("never share your OTP", "OTP kisi ko mat
  batana", "किसी के साथ OTP साझा न करें").
- Every finding carries the matched phrase, its points and a plain-language
  reason. Links are always shown defanged (`hxxps://example[.]com`) and are
  never clickable.

## What a Low result means

A Low result means **no known phishing indicator raised the risk**. It does
**not** guarantee the message is safe. The UI says this on every Low result
and still shows safe next steps. In particular, a bare link on a free hosting
service (for example `*.pages.dev`) with no brand in its name usually scores
Low; see the OpenPhish check in [BENCHMARK_PHISHING.md](BENCHMARK_PHISHING.md).

## Opt-in live link check (makes external requests)

Off by default. When the user ticks "Also check where links lead and how new
the website is":

- **Redirects.** Up to 3 links and 4 redirects each, within an 8-second
  budget (2 s per connection). It sends a `HEAD` request to the link's host
  with no query string, no cookies and no credentials, and does not read the
  response body.
- **Domain age.** The link's registered domain is sent to the public RDAP
  service `rdap.org`, which redirects to the domain registry's RDAP server
  (at most 3 redirects, 256 KB response). A domain younger than 30 days adds
  a warning.
- **SSRF safety.** Each hostname is resolved first and the connection is
  pinned to a checked public address. Private, loopback, link-local,
  reserved and multicast addresses, ports other than 80/443 and non-HTTP(S)
  schemes are refused, and every redirect hop is re-validated.
- It costs 3 units of the public rate limit instead of 1.

This is a bounded redirect and domain-age check, not a reputation lookup. It
does not run JavaScript or inspect page content. HTTPS encrypts a connection;
it does not make a domain trustworthy.

## Optional LLM second opinion (separate, off unless configured, always opt-in)

Every request is checked by the rules only, by default. An LLM can give a
**second opinion that is shown separately**. It never changes the risk
score, risk level, confidence, scam type or safe next steps; `engine` is
always `rules`. **It is not enabled on the live demo.**

**Two gates, both required, before any text leaves the service:**

1. **Server:** the operator sets `AGENTSHIELD_PHISHING_LLM=1`, a provider
   (`AGENTSHIELD_LLM_PROVIDER`, default `gemini`) and its key. The key stays
   on the gateway, and the status endpoint never returns it.
2. **Request:** the request explicitly asks for a second opinion:
   - `llm_consent: true` asks for one on the user's own text. Any other
     value means no.
   - `second_opinion_demo: "<id>"` asks for one on a fictional sample held
     on the server. The browser sends only the id.

**Provider terms decide whether user text is allowed.** Under the Gemini API
Additional Terms (effective 23 March 2026), the unpaid tier may use prompts
to improve Google's products. Human reviewers may read them. The terms
also say not to submit sensitive, confidential or personal information. So:

- With `AGENTSHIELD_LLM_TIER` unset or `unpaid` (the default), **only the
  fictional demo samples are ever sent**. A `llm_consent` request returns
  `second_opinion.status = "unavailable"` with reason
  `user_text_not_allowed`.
- Only `AGENTSHIELD_LLM_TIER=paid` lets user text through, and only with
  `llm_consent: true`. The operator is responsible for that declaration
  being true. The same terms also require:
  - Paid Services for users in the EEA, Switzerland and the UK;
  - API users and the people a client is directed at to be 18 or older.

  The public page does not check age or location.

**What the UI does:**

- **Opt-in box.** Unchecked by default, and shown only when user text is
  allowed. It names the provider and says that the message leaves this
  service and is sent to that provider for processing, masked first, under
  the provider's own terms. It does not claim the provider stores nothing.
- **Demo buttons.** "Compare with an AI second opinion" runs a fictional
  sample, so judges can compare the rules result with the model's opinion
  without sending a personal message.
- **Result card.** The opinion appears in its own card: verdict
  (phishing / legitimate / unsure), the model's stated confidence, and up
  to 3 reasons. Under the rules verdict, never inside it. If anything goes
  wrong it says "Second opinion unavailable" and the rules result stands.

**What is sent:**

- At most 6,000 characters.
- Phone numbers, emails, Aadhaar, PAN, card and account numbers are masked,
  and secret-looking values redacted.
- The text is wrapped in `<message>` delimiters as untrusted data (a
  delimiter inside the text is neutralised).

**Output schema:**

- Gemini is called in JSON mode with a response schema.
- Whatever the provider returns is validated strictly on the gateway. It
  must be one JSON object with exactly these fields:
  - `verdict` in `phishing|legitimate|unsure`;
  - `confidence` a number from 0 to 1;
  - `reasons`: at most 3 strings.
- Anything else is discarded (`invalid_output`).
- Control and bidi characters are stripped, reasons are capped at 200
  characters, and the UI renders them as plain text.

**Deadline:**

- `AGENTSHIELD_LLM_TIMEOUT_S`: default 8 s, capped at 10 s.
- The provider call starts before the rules run and overlaps them. The
  request waits at most until that deadline, counted from the start. It
  never waits for the worker thread (no executor join).
- The Gemini client also gets its own HTTP timeout through
  `HttpOptions(timeout=<ms>)` (google-genai 2.34.0).
- Default model: `gemini-3.5-flash-lite` with minimal thinking. Override
  with `AGENTSHIELD_LLM_MODEL`. (`gemini-2.5-flash` answered 404 "no
  longer available to new users" for the test key on 2026-12-05.)

**Failure handling.** On timeout, provider error, malformed output or a
disabled configuration, the response carries
`second_opinion: {status: "unavailable", reason: ...}`, and every rules
field is identical to a rules-only request.

**Rate limit.** In the public proxy a second opinion costs 2 extra units of
the per-minute budget.

**Measured impact.** See
[BENCHMARK_PHISHING_LLM.md](BENCHMARK_PHISHING_LLM.md). Do not read it as a
claim that the LLM improves detection.

## Privacy

- The analyzer route keeps no copy of submitted text.
- The "If an AI assistant read this" button is different: it sends the
  message to AgentShield as an untrusted tool call, and AgentShield records
  the decision and the message (truncated, personal identifiers masked) in
  its audit log.

## Public API limits

- `POST /api/public/analyze` (JSON) and `POST /api/public/sms` (plain text)
  share one budget: by default 20 checks per minute per client
  (`ASG_PUBLIC_ANALYZE_PER_MIN`), a live check costing 3.
- The budget is held in the web server's memory, so it applies **per web
  process**. The web service runs as a single instance on Railway, Render
  and in `docker-compose.yml`. Running several instances would need a
  shared store or an edge limiter.
- The client address comes from `X-Forwarded-For` only when
  `ASG_TRUST_PROXY_HEADERS=1`. The address is then taken from the right
  (the entry the trusted proxy appended; `ASG_TRUSTED_PROXY_HOPS`, default
  1), so addresses a client prepends are ignored. Without the flag, or with
  a malformed value, all clients share one bucket.

## Evaluation

`agentshield/data/eval/phishing_eval.jsonl`: 225 hand-written samples, split
into `train` and `heldout`. Rules were tuned on `train` only.

```bash
python scripts/evaluate_phishing.py          # train + held-out
python scripts/evaluate_phishing.py --gate   # CI regression gate
```

Results, limits and the independent OpenPhish check are in
[BENCHMARK_PHISHING.md](BENCHMARK_PHISHING.md). They describe those sets only
and are not real-world detection rates.
