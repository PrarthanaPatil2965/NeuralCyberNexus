import { Eye, FlaskConical, ListX, ShieldCheck } from "lucide-react";
import { API_KEY, GATEWAY } from "@/app/api/_lib/proxy-auth";
import { Reveal } from "@/components/marketing/reveal";
import { UI } from "@/components/phishing/ui-text";
import type { PhishingEvaluationResponse } from "@/lib/api/types";

/**
 * The marketing "security / proof" section, rewritten as the analyzer's
 * honest benchmark. Numbers are read live from the gateway's held-out
 * evaluation (cached 10 minutes), never typed in by hand.
 */
async function loadEvaluation(): Promise<PhishingEvaluationResponse | null> {
  if (!GATEWAY) return null;
  try {
    const response = await fetch(`${GATEWAY}/v1/phishing/evaluation`, {
      headers: { Accept: "application/json", ...(API_KEY ? { "X-API-Key": API_KEY } : {}) },
      next: { revalidate: 600 },
      signal: AbortSignal.timeout(5_000),
    });
    if (!response.ok) return null;
    return (await response.json()) as PhishingEvaluationResponse;
  } catch {
    return null;
  }
}

const pct = (value: number) => `${Math.round(value * 100)}%`;
const BENCHMARK =
  "https://github.com/PrarthanaPatil2965/NeuralCyberNexus/blob/hackathon/docs/BENCHMARK_PHISHING.md";

export async function AccuracySection() {
  const evaluation = await loadEvaluation();
  const scamTypes = UI.en.scamTypes as Record<string, string>;

  return (
    <section id="accuracy" className="security-section">
      <div className="wrap">
        <Reveal className="security-header">
          <div>
            <p className="kicker">
              <span className="kicker-mark" /> Measured, not claimed
            </p>
            <h2 className="display display-lg">
              Tested on messages
              <br />
              <span className="serif-accent">it never saw.</span>
            </h2>
          </div>
          <div className="security-header-copy">
            <p>
              Hand-written Indian scam and genuine messages in English, Hindi, Hinglish
              and Kannada, split in two. Rules were tuned on one half only; these
              numbers come from the other half, which was never used for tuning. The
              same team wrote both halves, so similar wording can appear in each. A
              small set, not a claim about real-world rates.
            </p>
            <div className="security-badges">
              <span>
                <FlaskConical className="h-3.5 w-3.5" /> Held-out split, not used for tuning
              </span>
              <span>
                <ListX className="h-3.5 w-3.5" /> Every miss published
              </span>
              <span>
                <ShieldCheck className="h-3.5 w-3.5" /> CI fails on regression
              </span>
            </div>
          </div>
        </Reveal>

        {evaluation ? (
          <>
            <Reveal className="proof-band" delay={80}>
              <div className="proof-quote">
                <Eye className="proof-quote-mark h-7 w-7" />
                <blockquote>
                  Caught {evaluation.confusion.true_positive} of {evaluation.phishing_examples} scams.
                  Flagged {evaluation.confusion.false_positive} of {evaluation.legitimate_examples} genuine
                  messages. The {evaluation.confusion.false_negative} it missed are listed, with scores, in the
                  benchmark.
                </blockquote>
                <div className="proof-attribution">
                  <span className="proof-avatar">HO</span>
                  <span>
                    <strong>Held-out split · {evaluation.dataset_size} messages</strong>
                    <small>
                      <a href={BENCHMARK} target="_blank" rel="noreferrer">
                        docs/BENCHMARK_PHISHING.md
                      </a>
                    </small>
                  </span>
                </div>
              </div>
              <div className="proof-stats">
                <div>
                  <strong>{evaluation.precision.toFixed(2)}</strong>
                  <span>precision</span>
                </div>
                <div>
                  <strong>{evaluation.recall.toFixed(2)}</strong>
                  <span>recall (scams caught)</span>
                </div>
                <div>
                  <strong>{pct(evaluation.false_positive_rate)}</strong>
                  <span>false alarms</span>
                </div>
              </div>
            </Reveal>

            <Reveal className="an-acc-table" delay={120}>
              <table>
                <caption>Held-out results by scam type</caption>
                <thead>
                  <tr>
                    <th scope="col">Scam type</th>
                    <th scope="col">Messages</th>
                    <th scope="col">Flagged</th>
                  </tr>
                </thead>
                <tbody>
                  {Object.entries(evaluation.per_scam_type)
                    .filter(([key]) => key !== "none")
                    .sort((a, b) => b[1].n - a[1].n)
                    .map(([key, row]) => (
                      <tr key={key}>
                        <th scope="row">{scamTypes[key] ?? key}</th>
                        <td>{row.n}</td>
                        <td>
                          {row.flagged} / {row.n}
                        </td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </Reveal>
          </>
        ) : (
          <Reveal className="an-acc-unavailable">
            <p>
              Live benchmark numbers are unavailable right now. See{" "}
              <a href={BENCHMARK} target="_blank" rel="noreferrer">
                docs/BENCHMARK_PHISHING.md
              </a>
              .
            </p>
          </Reveal>
        )}
      </div>
    </section>
  );
}
