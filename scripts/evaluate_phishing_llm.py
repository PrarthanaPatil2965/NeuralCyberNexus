"""Compare rules-only with the optional LLM second opinion on the held-out split.

    python scripts/evaluate_phishing_llm.py --send-to-provider [--rpm 8] [--out results.json]

What it measures, per sample of the held-out split (never used to tune the
rules or the second-opinion prompt):
  * rules       : risk_score >= threshold (the shipped verdict);
  * llm         : second-opinion verdict == "phishing" ("unsure" and
                  "unavailable" count as not flagged; both are reported);
  * rules_or_llm: flagged by either (what a reader who trusts both would see).
It reports counts, precision, recall, F1 and false-positive rate overall and
per language. It does not change any rule or prompt.

Data handling: the held-out samples are hand-written by the team and contain
no real person's data; they are still masked and redacted exactly as user
text would be. Nothing is sent without --send-to-provider, and the operator
configuration must be present (AGENTSHIELD_PHISHING_LLM=1 and a provider
key, e.g. in .env). The run stays sequential and rate-limited (--rpm).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def _load_env() -> None:
    try:
        from dotenv import load_dotenv
    except ImportError:
        return
    load_dotenv(ROOT / ".env", override=False)


def _metrics(rows: list[dict], key: str) -> dict[str, object]:
    tp = sum(1 for r in rows if r["label"] == "phishing" and r[key])
    fn = sum(1 for r in rows if r["label"] == "phishing" and not r[key])
    fp = sum(1 for r in rows if r["label"] == "legitimate" and r[key])
    tn = sum(1 for r in rows if r["label"] == "legitimate" and not r[key])
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision is not None and recall is not None and precision + recall else None)
    fpr = fp / (fp + tn) if fp + tn else None
    r3 = (lambda v: None if v is None else round(v, 3))
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn, "precision": r3(precision),
            "recall": r3(recall), "f1": r3(f1), "fpr": r3(fpr)}


def _ask(phishing, text: str, retries: int, backoff: float) -> dict[str, object]:
    """One second opinion on team-written evaluation text. Uses the same
    masking, prompt, schema validation and deadline as the live path."""
    opinion: dict[str, object] = {}
    for attempt in range(retries + 1):
        pending = phishing._start_second_opinion({}, text, demo="evaluation")
        opinion = dict(phishing._finish_second_opinion(pending))
        future = pending.future
        if future is not None and future.done() and not future.cancelled() and future.exception():
            # Error class and status only (e.g. "ClientError 429"), for the report.
            exc = future.exception()
            opinion["error"] = f"{type(exc).__name__} {getattr(exc, 'code', '')}".strip()
        if opinion["status"] == "ok" or opinion["reason"] not in {"provider_error", "timeout"}:
            return opinion
        if attempt < retries:
            time.sleep(backoff * (attempt + 1))  # likely a rate limit; back off
    return opinion


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--send-to-provider", action="store_true",
                        help="required: confirms the held-out texts may be sent to the configured provider")
    parser.add_argument("--split", default="heldout", choices=["heldout"],
                        help="only the held-out split is evaluated")
    parser.add_argument("--rpm", type=float, default=8.0, help="max provider requests per minute")
    parser.add_argument("--retries", type=int, default=2)
    parser.add_argument("--backoff", type=float, default=20.0, help="seconds, multiplied per retry")
    parser.add_argument("--limit", type=int, default=0, help="evaluate only the first N samples (0 = all)")
    parser.add_argument("--out", type=Path, help="write per-sample results and metrics as JSON")
    args = parser.parse_args()

    if not args.send_to_provider:
        print("Refusing to run: pass --send-to-provider to send the held-out texts to the "
              "configured LLM provider.", file=sys.stderr)
        return 2
    _load_env()
    os.environ.setdefault("AGENTSHIELD_LLM_TIMEOUT_S", "10")
    from agentshield import phishing

    status = phishing.llm_status()
    if not status["available"]:
        print("The second opinion is not configured (AGENTSHIELD_PHISHING_LLM=1 and a provider key "
              "are required).", file=sys.stderr)
        return 2

    records = [r for r in phishing.load_eval_records() if r.get("split") == args.split]
    if args.limit:
        records = records[: args.limit]
    gap = 60.0 / args.rpm if args.rpm > 0 else 0.0
    rows: list[dict] = []
    last = 0.0
    for index, record in enumerate(records, 1):
        text = str(record["text"])
        rules = phishing.analyze({"message": text} if record.get("input_type") != "url" else {"url": text})
        wait = last + gap - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        last = time.monotonic()
        opinion = _ask(phishing, text, args.retries, args.backoff)
        llm_flag = opinion["status"] == "ok" and opinion["verdict"] == "phishing"
        rules_flag = bool(rules["likely_phishing"])
        rows.append({
            "id": record["id"], "label": record["label"], "language": record.get("language", "?"),
            "rules_score": rules["risk_score"], "rules": rules_flag,
            "llm_status": opinion["status"], "llm_reason": opinion["reason"],
            "llm_error": opinion.get("error"),
            "llm_verdict": opinion["verdict"], "llm_confidence": opinion["confidence"],
            "llm": llm_flag, "rules_or_llm": rules_flag or llm_flag,
        })
        print(f"[{index}/{len(records)}] {record['id']:32} label={record['label']:10} "
              f"rules={int(rules_flag)} llm={opinion['verdict'] or opinion['reason']} {opinion.get('error') or ''}",
              flush=True)

    systems = ("rules", "llm", "rules_or_llm")
    by_language: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        by_language[row["language"]].append(row)
    report = {
        "split": args.split,
        "n": len(rows),
        "phishing": sum(1 for r in rows if r["label"] == "phishing"),
        "legitimate": sum(1 for r in rows if r["label"] == "legitimate"),
        "provider": status["provider"],
        "model": os.getenv("AGENTSHIELD_LLM_MODEL") or "default",
        "threshold": phishing.PHISHING_THRESHOLD,
        "llm_outcomes": {
            "ok": sum(1 for r in rows if r["llm_status"] == "ok"),
            "unsure": sum(1 for r in rows if r["llm_verdict"] == "unsure"),
            "unavailable": {reason: sum(1 for r in rows if r["llm_reason"] == reason)
                            for reason in sorted({str(r["llm_reason"]) for r in rows if r["llm_reason"]})},
        },
        "overall": {name: _metrics(rows, name) for name in systems},
        "by_language": {lang: {"n": len(items), **{name: _metrics(items, name) for name in systems}}
                        for lang, items in sorted(by_language.items())},
        "disagreements": [r for r in rows if r["rules"] != r["llm"]],
    }
    if args.out:
        args.out.write_text(json.dumps({"report": report, "rows": rows}, indent=2, ensure_ascii=False),
                            encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k != "disagreements"}, indent=2))
    print(f"disagreements: {len(report['disagreements'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
