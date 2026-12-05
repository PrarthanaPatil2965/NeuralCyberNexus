"use client";

import { BarChart3 } from "lucide-react";
import type { PhishingEvaluationResponse } from "@/lib/api/types";
import { useLiveData } from "@/lib/hooks/use-live-data";
import { PhishingChecker } from "@/components/phishing/phishing-checker";
import { Card, CardBody, CardHead } from "@/components/workspace/ui";

function pct(value: number): string {
  return `${Math.round(value * 100)}%`;
}

/**
 * Signed-in console view: the same checker as the public /analyze page
 * (through the session-gated proxy) plus the held-out benchmark.
 */
export function PhishingAnalyzerClient() {
  const evaluation = useLiveData<PhishingEvaluationResponse>("/v1/phishing/evaluation", {
    intervalMs: 300_000,
  });
  const stats = evaluation.data;

  return (
    <div className="ws-stack ws-phishing-page">
      <PhishingChecker
        endpoint="/api/v1/phishing/analyze"
        llmStatusEndpoint="/api/v1/phishing/llm-status"
        heading="compact"
      />

      <Card className="ws-phishing-score-card">
        <CardHead
          title="Benchmark (held-out split, not used for tuning)"
          subtitle="Hand-written Indian-context set. Rules tuned on the train split only."
          icon={BarChart3}
        />
        <CardBody>
          {stats ? (
            <div className="ws-phishing-mini-eval">
              <div className="ws-phishing-mini-eval-head">
                <span>Held-out · n={stats.dataset_size}</span>
                <span>threshold ≥ {stats.decision_threshold}</span>
              </div>
              <p>
                Precision {pct(stats.precision)} · Recall {pct(stats.recall)} · F1 {pct(stats.f1)} · False-positive
                rate {pct(stats.false_positive_rate)}
              </p>
              <p>
                {stats.confusion.false_negative} of {stats.phishing_examples} phishing samples missed;{" "}
                {stats.confusion.false_positive} of {stats.legitimate_examples} legitimate samples wrongly flagged.
              </p>
              <small>
                Describes this small set only, not real-world performance. Details: docs/BENCHMARK_PHISHING.md.
              </small>
            </div>
          ) : (
            <p>Benchmark loads from the labelled set on the gateway.</p>
          )}
        </CardBody>
      </Card>
    </div>
  );
}
