"""Run the local phishing analyzer against its hand-labeled fixture set."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agentshield.phishing import evaluate_fixture_set


if __name__ == "__main__":
    result = evaluate_fixture_set()
    print("Phishing analyzer fixture evaluation")
    print(f"Dataset: {result['dataset_size']} messages ({result['phishing_examples']} phishing, {result['legitimate_examples']} legitimate)")
    print(f"Decision threshold: risk score >= {result['decision_threshold']}")
    confusion = result["confusion"]
    print(
        "Confusion: "
        f"TP={confusion['true_positive']} FP={confusion['false_positive']} "
        f"TN={confusion['true_negative']} FN={confusion['false_negative']}"
    )
    print(f"Accuracy: {result['accuracy']:.1%}")
    print(f"Precision: {result['precision']:.1%}")
    print(f"Recall: {result['recall']:.1%}")
    print(f"False-positive rate: {result['false_positive_rate']:.1%}")
    print(result["note"])
    print("\nJSON")
    print(json.dumps(result, ensure_ascii=False, indent=2))
