# Judge Q&A: Phishing Message & Link Risk Analyzer

**How accurate is it?**

On our held-out split (112 hand-written samples: 65 phishing, 47 legitimate),
which was never used for tuning:

- precision 1.00;
- recall 0.80;
- F1 0.89;
- false-positive rate 0.00.

Rules were tuned on the train split only. It is a small self-written set, so
these are not real-world rates. The same team wrote both halves and the split
is by row, not by campaign, so these numbers are likely optimistic. The 13
misses are listed in [BENCHMARK_PHISHING.md](BENCHMARK_PHISHING.md). **Recall
0.80 is below our 0.85 target.**

On a fresh, independent check (300 live phishing URLs from the OpenPhish
feed, pasted as bare links with no message), only 2 were flagged. Most were
random subdomains on free hosting, which a bare URL gives little to go on.
A Low result for a bare link is not a clean bill of health, and the UI says
so.

**Your target was recall 0.85. Why not tune until you hit it?**

Changing rules after looking at held-out misses would make the held-out
numbers meaningless. The honest path is:

1. add new training samples;
2. tune on them;
3. measure on a fresh held-out batch.

The CI gate (recall ≥ 0.78, FPR ≤ 0.08) catches regressions in the meantime.

**Why rules and not an LLM?**

Rules give these properties:

- deterministic;
- explainable phrase by phrase;
- free to run and offline;
- unaffected by prompt injection in the message.

There is an optional LLM **second opinion** (`AGENTSHIELD_PHISHING_LLM=1`),
**not enabled on the live demo**. It is shown in its own card and never
changes the rules score, level, confidence or next steps.

- On the default (unpaid provider) tier, only fictional demo samples held
  on the server are sent.
- A user's own text is sent only on a declared paid tier, and only after
  the user ticks an opt-in box. The box names the provider and says the text
  leaves the service.
- Text is masked first (phone, email, Aadhaar, PAN, card and account
  numbers).
- It has a hard deadline (at most 10 s). On a timeout, provider error or a
  reply that fails the strict schema it shows "Second opinion unavailable".

On the 112-sample held-out set (one run, 5 December 2026) the model flagged
all 13 phishing messages the rules missed, with no false positives. That set
is small and was written by the team, so it is not evidence of real-world
performance, and the verdict stays rules-only; see
[BENCHMARK_PHISHING_LLM.md](BENCHMARK_PHISHING_LLM.md).

**Can a scammer's message manipulate the checker?**

Not the rule engine: the text is only pattern-matched, never executed or
followed. The LLM prompt wraps the message as untrusted data, and
the reply must pass a strict schema (verdict, confidence, at most 3 reasons).
Even a manipulated opinion cannot change the rules result. Tests cover a reply of "ignore previous instructions".

**Do you open the links?**

Not by default. The live check is opt-in. It:

- sends HEAD requests only;
- omits query strings and cookies;
- allows public IPs only, on ports 80 and 443;
- pins each connection to the checked address;
- re-validates every redirect hop.

Localhost, 169.254.169.254, private ranges and redirects to private addresses
are blocked, and tests cover each case.

**What about Hindi and other languages?**

English, Hindi, Hinglish and Kannada patterns are covered, including
negations like "OTP kisi ko mat batana" and "किसी के साथ OTP साझा न करें".
"नहीं तो" ("otherwise") is correctly treated as a threat, not a negation.

The page can be read in 5 languages. English and Hindi are hand-written.
Bengali, Gujarati and Kannada are machine-translated from our English text with Sarvam AI. They
were translated once and offline, they are not reviewed by native speakers,
and the page says so. No user message goes to Sarvam. Reading a language is
not the same as detecting scams written in it: detection still covers only
the four languages above.

**Do you store messages?**

The analyzer does not store submitted text: the gateway's phishing route
returns the analysis and keeps no copy. The one exception is the **If an AI
assistant read this** button, which sends the message to AgentShield as a
tool call; AgentShield records that decision and the message (truncated,
with personal identifiers masked) in its audit log.

**How does this connect to AgentShield?**

The same message, run through **If an AI assistant read this**, becomes an
untrusted tool call (`transfer_funds`, `share_otp` or `send_email`).
AgentShield's policy engine denies it or requires approval. That is the
protection for AI email and payment assistants.

**What is missing?**

- Image, QR-image and voice analysis.
- A larger, independently sourced and labelled test set split by campaign.
  The OpenPhish check covers bare URLs only; the UCI SMS download failed
  (expired certificate on the source server), so there is no fresh
  false-positive measurement on real benign SMS.
- Signals for bare links on free hosting (for example a reputation feed),
  evaluated on a separate snapshot.
