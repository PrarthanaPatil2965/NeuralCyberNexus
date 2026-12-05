"""Evaluate the phishing analyzer on its labelled train / held-out splits.

Usage:
    python scripts/evaluate_phishing.py                 # train + held-out report
    python scripts/evaluate_phishing.py --json          # full JSON for both splits
    python scripts/evaluate_phishing.py --gate          # CI: fail if held-out drops
    python scripts/evaluate_phishing.py --markdown      # tables for docs/BENCHMARK_PHISHING.md

Fully offline: no live URL checks, no LLM layer. Numbers describe this
hand-written dataset only, not real-world performance.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agentshield.phishing import evaluate_dataset  # noqa: E402

# Regression gate on the blind held-out split. The PS 01 target was
# recall >= 0.85; the measured blind held-out recall is 0.80, so the gate is
# set just below the measured value to catch regressions without tuning the
# rules on held-out data. Raise these once a fresh held-out round is measured.
GATE_MIN_RECALL = 0.78
GATE_MAX_FPR = 0.08
TARGET_RECALL = 0.85


def _summary(name: str, r: dict) -> str:
    c = r["confusion"]
    return (
        f"{name:<9} n={r['dataset_size']:<4} phishing={r['phishing_examples']:<4} legit={r['legitimate_examples']:<4} "
        f"P={r['precision']:.3f} R={r['recall']:.3f} F1={r['f1']:.3f} FPR={r['false_positive_rate']:.3f} "
        f"Acc={r['accuracy']:.3f}  (TP={c['true_positive']} FP={c['false_positive']} "
        f"TN={c['true_negative']} FN={c['false_negative']})"
    )


def _markdown(train: dict, heldout: dict) -> str:
    lines = [
        "| Split | n | Phishing | Legitimate | Precision | Recall | F1 | FPR | Accuracy |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, r in (("Train (rules tuned here)", train), ("**Held-out (blind)**", heldout)):
        lines.append(
            f"| {name} | {r['dataset_size']} | {r['phishing_examples']} | {r['legitimate_examples']} | "
            f"{r['precision']:.2f} | {r['recall']:.2f} | {r['f1']:.2f} | {r['false_positive_rate']:.2f} | {r['accuracy']:.2f} |"
        )
    lines += ["", "Held-out per scam type:", "",
              "| Scam type | n | Flagged (score >= 50) | Scam type named correctly |", "|---|---:|---:|---:|"]
    for scam, b in sorted(heldout["per_scam_type"].items()):
        lines.append(f"| {scam} | {b['n']} | {b['flagged']} | {b['type_match']} |")
    lines += ["", "Held-out per language:", "", "| Language | n | Correct |", "|---|---:|---:|"]
    for lang, b in sorted(heldout["per_language"].items()):
        lines.append(f"| {lang} | {b['n']} | {b['correct']} |")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--gate", action="store_true", help="exit 1 if held-out recall/FPR regress")
    parser.add_argument("--json", action="store_true", help="print full JSON")
    parser.add_argument("--markdown", action="store_true", help="print markdown tables")
    args = parser.parse_args()

    train = evaluate_dataset("train")
    heldout = evaluate_dataset("heldout")

    if args.json:
        print(json.dumps({"train": train, "heldout": heldout}, ensure_ascii=False, indent=2))
        return 0
    if args.markdown:
        print(_markdown(train, heldout))
        return 0

    print("Phishing analyzer evaluation (offline, rules only, threshold "
          f"score >= {heldout['decision_threshold']})")
    print(_summary("train", train))
    print(_summary("heldout", heldout))
    misses = [e["id"] for e in heldout["errors"]]
    print(f"Held-out errors ({len(misses)}): {', '.join(misses) or 'none'}")
    print(heldout["note"])

    if args.gate:
        problems = []
        if heldout["recall"] < GATE_MIN_RECALL:
            problems.append(f"held-out recall {heldout['recall']:.3f} < {GATE_MIN_RECALL}")
        if heldout["false_positive_rate"] > GATE_MAX_FPR:
            problems.append(f"held-out FPR {heldout['false_positive_rate']:.3f} > {GATE_MAX_FPR}")
        if problems:
            print("GATE FAILED: " + "; ".join(problems))
            return 1
        note = "" if heldout["recall"] >= TARGET_RECALL else f" (below the {TARGET_RECALL} target; see docs/BENCHMARK_PHISHING.md)"
        print(f"GATE PASSED: recall >= {GATE_MIN_RECALL}, FPR <= {GATE_MAX_FPR}{note}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
