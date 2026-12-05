# Phishing Message & Link Risk Analyzer: who it is for and how it could be sustained

> This document contains no market-size or fraud-loss figures. Where a number
> would help, the source to cite is listed under "Sources to cite (TODO)".
> Fill them in from the primary publication before presenting. Do not
> estimate them.

## Problem

People in India receive a steady stream of SMS, WhatsApp and email scams that
copy the language of banks, couriers, utilities, employers and the police.
The decision to click, pay or share an OTP is usually made in seconds, on a
phone, and often by someone who is not comfortable reading English.

Existing help is either reactive (report after the loss) or generic ("be
careful with links"). It does not explain *this* message.

## Users

1. **Everyday phone users and their families.** Paste a message and get a
   verdict in English or Hindi, with plain steps. Typical cases: parents
   forwarding a "KYC" SMS, or a student offered a "WFH job".
2. **Small businesses and finance teams.** Vendor bank-detail changes and
   CEO payment requests (BEC) are flagged as hard stops, with a printable
   report for the approver.
3. **Bank, telecom and fintech support desks.** Agents can paste what a
   customer received and read out the reasons and the recovery checklist.
4. **Builders of AI assistants.** The same message is checked as an
   untrusted instruction through AgentShield's policy engine. An email or
   payment agent that reads it cannot send money or OTPs without approval.

## Why this approach

- **Explainable.** Every point in the score maps to a highlighted phrase and
  a one-line reason. This builds user trust and supports appeal / review.
- **Deterministic and offline by default.** It is cheap to run and has no
  per-message model cost. Message text never leaves the server unless the
  operator enables the optional LLM layer **and** the user opts in for that
  check. The opt-in live link check sends only the link's host and path
  (no query string) and its domain name to RDAP.
- **Indian context first.** It covers UPI, KYC, India Post, electricity
  boards, Telegram task jobs, "digital arrest" and the official recovery
  channels (1930, cybercrime.gov.in, Sanchar Saathi / Chakshu), in Hindi,
  Hinglish and Kannada as well as English.
- **Honest measurement.** There is a held-out benchmark (never used for
  tuning; recall 0.80, below the 0.85 target) and a CI regression gate (see [BENCHMARK_PHISHING.md](BENCHMARK_PHISHING.md)). The
  limits are published.

## Possible models (to validate, not claims)

- **Free public checker** (this `/analyze` page) for reach and awareness.
- **API / embeddable widget** for banks, fintechs, telcos and NGOs running
  awareness programmes. The JSON response already carries the scam type,
  summaries in both languages and localized steps.
- **Agent-security add-on.** AgentShield policy enforcement for companies
  deploying AI email / payment assistants.

## Risks and limits

- Rules can be evaded by new wording. The mitigations are the train / held-out
  workflow, the optional LLM layer, and regular rule updates from reported
  samples.
- A "low" verdict is not proof of safety. The UI says so on every result.
- No image, voice or QR-image analysis yet.

## Sources to cite (TODO: fill from primary sources, do not estimate)

- [ ] **I4C / National Cyber Crime Reporting Portal** (cybercrime.gov.in):
  annual complaint counts and reported losses for cyber financial fraud.
- [ ] **RBI Annual Report / Report on Trend and Progress of Banking**: bank
  fraud cases in the digital payments / card and internet category.
- [ ] **DoT Sanchar Saathi / Chakshu**: the scale of numbers reported and
  disconnected (if published).
- [ ] **NPCI**: UPI transaction volumes, for context on exposure.
