# Judge Q&A: Phishing Message & Link Risk Analyzer

**How accurate is it?**

On our blind held-out split (112 hand-written samples, 47 of them legitimate):

- precision 1.00;
- recall 0.80;
- F1 0.89;
- false-positive rate 0.00.

Rules were tuned on the train split only. It is a small self-written set, so
these are not real-world rates. The 13 misses are listed in
[BENCHMARK_PHISHING.md](BENCHMARK_PHISHING.md).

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

There is an optional LLM layer (`AGENTSHIELD_PHISHING_LLM=1`). It can only
add a labelled finding, never lower a score, and it falls back to rules on any
failure or malformed reply.

**Can a scammer's message manipulate the checker?**

Not the rule engine: the text is only pattern-matched, never executed or
followed. The LLM prompt wraps the message as untrusted data and accepts only
a JSON score. Tests cover a reply of "ignore previous instructions".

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

**Do you store messages?**

The public checker does not store submitted text. The gateway's phishing
route returns the analysis and keeps no copy.

**How does this connect to AgentShield?**

The same message, run through **If an AI assistant read this**, becomes an
untrusted tool call (`transfer_funds`, `share_otp` or `send_email`).
AgentShield's policy engine denies it or requires approval. That is the
protection for AI email and payment assistants.

**What is missing?**

- Image, QR-image and voice analysis.
- A larger independently sourced test set. A download script for UCI SMS Spam
  and OpenPhish exists, but that data is not committed or included in the
  headline numbers.
- A public deployment.
