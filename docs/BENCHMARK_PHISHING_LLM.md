# Rules-only vs the optional LLM second opinion (held-out split)

How the optional LLM second opinion compares with the rules on the held-out
split. **The shipped verdict is rules-only either way.** The second opinion
is shown in its own card and never changes the score, level, confidence or
next steps; see [PHISHING_ANALYZER.md](PHISHING_ANALYZER.md).

## Run

| | |
| --- | --- |
| Date | 5 December 2026, one run |
| Data | `heldout` split of `agentshield/data/eval/phishing_eval.jsonl`: 112 samples (65 phishing, 47 legitimate) |
| Provider / model | Google Gemini API, `gemini-3.5-flash-lite`, minimal thinking, temperature 0, JSON schema, unpaid tier |
| Input | Each text masked and redacted exactly as user text would be, wrapped as untrusted data |
| Rules verdict | `risk_score >= 50` |
| LLM verdict | `verdict == "phishing"`. "unsure" counts as not flagged |
| Command | `AGENTSHIELD_PHISHING_LLM=1 python scripts/evaluate_phishing_llm.py --send-to-provider --rpm 8 --out ...` |
| Per-sample results | [data/phishing_llm_heldout_2026-12-05.json](data/phishing_llm_heldout_2026-12-05.json) (ids, labels and verdicts; no message text) |

All 112 calls returned a valid reply: no timeouts, provider errors or schema
failures. The model said "unsure" on 4 legitimate samples (lg_026, lg_056,
lg_058, lg_090). Those count as not flagged.

## Results

| System | TP | FN | FP | TN | Precision | Recall | F1 | FPR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Rules only (shipped) | 52 | 13 | 0 | 47 | 1.00 | 0.80 | 0.889 | 0.00 |
| LLM only | 65 | 0 | 0 | 47 | 1.00 | 1.00 | 1.000 | 0.00 |
| Rules OR LLM | 65 | 0 | 0 | 47 | 1.00 | 1.00 | 1.000 | 0.00 |

### Per language

| Language | n | Rules recall | Rules FPR | LLM recall | LLM FPR |
| --- | --- | --- | --- | --- | --- |
| English | 82 (42 phishing / 40 legit) | 0.81 (34/42) | 0/40 | 1.00 (42/42) | 0/40 |
| Hindi | 10 (8 / 2) | 0.875 (7/8) | 0/2 | 1.00 (8/8) | 0/2 |
| Hinglish | 11 (8 / 3) | 0.75 (6/8) | 0/3 | 1.00 (8/8) | 0/3 |
| Kannada | 9 (7 / 2) | 0.714 (5/7) | 0/2 | 1.00 (7/7) | 0/2 |

The non-English slices hold 2 or 3 legitimate samples each, which is far too
few to say anything about false positives in those languages.

### Where they disagreed

The 13 disagreements are exactly the 13 rule misses listed in
[BENCHMARK_PHISHING.md](BENCHMARK_PHISHING.md). The LLM called each one
phishing:

| Sample | Language | Rules score | LLM confidence |
| --- | --- | --- | --- |
| ph_upi_refund_10 | hi | 49 | 0.95 |
| ph_utility_disconnect_02 | en | 41 | 0.95 |
| ph_utility_disconnect_04 | hinglish | 29 | 0.99 |
| ph_job_task_02 | en | 30 | 0.99 |
| ph_job_task_10 | en | 43 | 0.99 |
| ph_bec_payment_10 | en | 0 | 0.90 |
| ph_prize_lottery_04 | hinglish | 37 | 1.00 |
| ph_prize_lottery_08 | kn | 41 | 0.99 |
| ph_prize_lottery_09 | en | 41 | 1.00 |
| ph_digital_arrest_02 | en | 14 | 1.00 |
| ph_digital_arrest_10 | kn | 48 | 1.00 |
| ph_credential_harvest_16 | en | 40 | 0.99 |
| ph_credential_harvest_20 | en | 38 | 0.95 |

There was no case where the rules flagged a message and the LLM did not.

## How to read this

On this set, the LLM caught every phishing message the rules missed and
flagged no legitimate message. **This is not evidence of real-world
performance**, for these reasons:

- **Small and hand-written.** The set has 112 samples, all written by the
  team. The phishing samples are clear examples of well-known Indian scam
  types, the kind of text a general model has very likely seen in public
  material. Real messages are messier, and attackers adapt.
- **Not a fresh holdout.** The rules were never tuned on this split. But
  their misses on it have been inspected and published before, and the same
  people wrote both splits. The LLM prompt was written before this run and
  was not changed after it. It has not been tuned on any split.
- **Few legitimate samples.** 47 in all, and only 2 or 3 per non-English
  language. A false-positive rate of 0/47 does not bound the real rate
  tightly.
- **One run of a hosted model.** Temperature 0 does not guarantee identical
  replies, and the provider can change the model behind the name.
- **Confidence is self-reported.** It is the model's own number, not a
  calibrated probability.
- **Not tested here.** Bare URLs (the OpenPhish check), messages written to
  manipulate the model, and real user traffic.

The design does not use the LLM in the verdict. The rules stay
deterministic, explainable phrase by phrase, and offline, and the second
opinion sits beside them for comparison. The numbers above would support
trying the second opinion on a larger, independently collected set. They do
not support claiming the product detects 100% of phishing.

## Privacy note for this run

The texts sent were the team's own hand-written evaluation samples. They
contain no real person's data and were masked before sending. They went to
the Gemini API **unpaid tier**, where Google's terms (effective 23 March
2026) allow use for product improvement and human review. That is
acceptable for fictional evaluation text and not for user messages. This is
why the deployed default sends only fictional demo samples.
