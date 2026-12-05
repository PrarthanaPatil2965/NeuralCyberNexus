# Documentation index

## PS 01: Phishing Message & Link Risk Analyzer (start here)

| Document | What it covers |
| --- | --- |
| [../README.md](../README.md) | Overview, live demo, how to run locally, tests |
| [PHISHING_ANALYZER.md](PHISHING_ANALYZER.md) | Method: indicators, additive score, hard stops, opt-in live check and its external requests, optional LLM (consent, masking, deadline), privacy, rate limits |
| [BENCHMARK_PHISHING.md](BENCHMARK_PHISHING.md) | Held-out results, every miss, the unmet 0.85 recall target, the independent OpenPhish check, limits |
| [DEMO_3MIN.md](DEMO_3MIN.md) | 3-minute judge walkthrough |
| [QA.md](QA.md) | Judge Q&A |
| [SMS_ANDROID.md](SMS_ANDROID.md) | Checking incoming SMS automatically on Android |
| [PHISHING_BUSINESS.md](PHISHING_BUSINESS.md) | Who it is for, possible models, risks |
| [DEPLOY.md](DEPLOY.md) | Railway / Render / compose deployment and its limits |

## Supporting context

The analyzer is built on **AgentShield** (the policy engine behind "If an AI
assistant read this" and the Document Lab "Protect AI agents" page). The
documents below describe the wider AgentShield / PatchProof / SecureAI
platform from the `main` branch. Each carries a banner: its names, links,
branches, counts, dates and deployment status may be out of date, and much
of it is not part of the deployed PS 01 site.

ARCHITECTURE, BENCHMARK, BUSINESS, DEMO_SCRIPT, DEMO_SCRIPT_3MIN,
JUDGE_GUIDE, JUDGING_CHECKLIST, PATCHPROOF_BUSINESS, PATCHPROOF_DEMO_3MIN,
PITCH, SCALABILITY, SECUREAI_90_SECOND_DEMO, cyber_win_map,
tech_reference_full, and at the repository root SECUREAI, THREAT_MODEL,
SECURITY_CHECKLIST, INJECTION_DEFENSE. The PDF and SVG files in this folder
belong to the same set.

[archive/](archive/) holds build prompts and self-generated reports from
earlier rounds, kept for history only.
