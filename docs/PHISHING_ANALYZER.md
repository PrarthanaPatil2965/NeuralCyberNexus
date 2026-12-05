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
  Hindi) and Kannada. Results are shown in English or Hindi.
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

## Optional LLM second opinion (off unless configured, always opt-in)

- The operator must enable it (`AGENTSHIELD_PHISHING_LLM=1`, a provider and
  its API key). **It is not enabled on the live demo.**
- Even when enabled, nothing is sent unless the user ticks the opt-in box,
  which names the provider and what is shared. The request must carry
  `llm_consent: true`; any other value is treated as no consent.
- What is sent: at most 6,000 characters of the message, with phone
  numbers, emails, Aadhaar, PAN, card and account numbers masked and
  secret-looking values redacted, wrapped as untrusted data.
- It can only add a labelled finding, never lower the score.
- Deadline: `AGENTSHIELD_LLM_TIMEOUT_S` (default 8 s, capped at 10 s),
  enforced both by the provider client's own request timeout and by a
  caller-side deadline that does not wait for a stuck worker. On timeout,
  error or a malformed reply the rule verdict is returned unchanged
  (`llm_status`: `timeout` / `error`), and the UI says the result is
  rules-only.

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
