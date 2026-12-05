"use client";

import { AlertTriangle, CheckCircle2, Link2, Loader2, MessageSquareText, ShieldCheck } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { apiPost } from "@/lib/api/client";
import { toApiFailure, type ApiFailure } from "@/lib/api/errors";
import type {
  PhishingAnalysisResponse,
  PhishingEvaluationResponse,
  PhishingFinding,
} from "@/lib/api/types";
import { useLiveData } from "@/lib/hooks/use-live-data";
import { cn } from "@/lib/utils";
import { Card, CardBody, CardHead, PageHeader } from "@/components/workspace/ui";

type AnalyzerMode = "message" | "url";

const SAMPLES: Array<{ label: string; mode: AnalyzerMode; text: string }> = [
  {
    label: "Hindi UPI refund",
    mode: "message",
    text: "आपका UPI रिफंड ₹4,999 रुका हुआ है। आज ही लिंक खोलें और OTP साझा करें, नहीं तो बैंक खाता बंद होगा: http://paytm-refund-support.example/claim",
  },
  {
    label: "Mailbox warning",
    mode: "message",
    text: "IT Help Desk: Your mailbox will be suspended today. Verify your password and OTP at http://microsoft-security.example/login.",
  },
  {
    label: "Routine meeting",
    mode: "message",
    text: "Hi team, the weekly review moved to 3:30 PM. Please read the agenda before the call.",
  },
  {
    label: "Shortened link",
    mode: "url",
    text: "https://bit.ly/secure-bank-review",
  },
];

function categoryName(category: string): string {
  const labels: Record<string, string> = {
    attachment: "Attachment",
    credentials: "Credential request",
    domain_spoofing: "Domain spoofing",
    financial_request: "Financial request",
    impersonation: "Impersonation",
    redirect: "Redirect",
    shortener: "Shortened link",
    threat: "Threat",
    transport: "Transport security",
    typo: "URL structure",
    url_obfuscation: "URL structure",
  };
  return labels[category] ?? category.replaceAll("_", " ");
}

function highlightEvidence(text: string, findings: PhishingFinding[]): ReactNode {
  if (!text || findings.length === 0) return text;
  const ordered = [...findings].sort((a, b) => a.start - b.start || b.phrase.length - a.phrase.length);
  const spans: Array<{ start: number; end: number; finding: PhishingFinding }> = [];
  let cursor = 0;
  for (const finding of ordered) {
    const phrase = finding.phrase;
    if (!phrase) continue;
    let start = text.indexOf(phrase, cursor);
    if (start < 0) start = text.indexOf(phrase);
    if (start < 0 || start < cursor) continue;
    const end = start + phrase.length;
    spans.push({ start, end, finding });
    cursor = end;
  }
  if (!spans.length) return text;
  const nodes: ReactNode[] = [];
  let offset = 0;
  for (const [index, span] of spans.entries()) {
    if (span.start > offset) nodes.push(text.slice(offset, span.start));
    nodes.push(
      <mark className="ws-phishing-highlight" key={`${span.start}-${index}`}>
        {text.slice(span.start, span.end)}
      </mark>,
    );
    offset = span.end;
  }
  if (offset < text.length) nodes.push(text.slice(offset));
  return nodes;
}

function percent(value: number): string {
  return `${Math.round(value * 100)}%`;
}

export function PhishingAnalyzerClient() {
  const [mode, setMode] = useState<AnalyzerMode>("message");
  const [input, setInput] = useState(SAMPLES[0].text);
  const [checkRedirects, setCheckRedirects] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<PhishingAnalysisResponse | null>(null);
  const [failure, setFailure] = useState<ApiFailure | null>(null);
  const inFlight = useRef<AbortController | null>(null);
  const evaluation = useLiveData<PhishingEvaluationResponse>("/v1/phishing/evaluation", {
    intervalMs: 300_000,
  });

  useEffect(() => () => inFlight.current?.abort(), []);

  const chooseSample = (sample: (typeof SAMPLES)[number]) => {
    inFlight.current?.abort();
    inFlight.current = null;
    setBusy(false);
    setMode(sample.mode);
    setInput(sample.text);
    setResult(null);
    setFailure(null);
  };

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const value = input.trim();
    if (!value || busy) return;
    inFlight.current?.abort();
    const controller = new AbortController();
    inFlight.current = controller;
    setBusy(true);
    setFailure(null);
    setResult(null);
    try {
      const body = mode === "message"
        ? { message: value, check_redirects: checkRedirects }
        : { url: value, check_redirects: checkRedirects };
      const response = await apiPost<PhishingAnalysisResponse>(
        "/v1/phishing/analyze",
        body,
        controller.signal,
        18_000,
      );
      if (inFlight.current === controller) setResult(response);
    } catch (error) {
      if (inFlight.current === controller) setFailure(toApiFailure(error));
    } finally {
      if (inFlight.current === controller) {
        inFlight.current = null;
        setBusy(false);
      }
    }
  };

  const onInput = (value: string) => {
    inFlight.current?.abort();
    inFlight.current = null;
    setBusy(false);
    setInput(value);
    setResult(null);
    setFailure(null);
  };

  const stats = evaluation.data;
  const totalFindings = result?.findings.length ?? 0;

  return (
    <div className="ws-stack ws-phishing-page">
      <PageHeader
        eyebrow="Phishing Analyzer"
        title={<>Read the warning signs. <em>Before you act.</em></>}
        description="Analyze a suspicious message or link on its own. AgentShield highlights the exact clues, explains a transparent risk score, and gives you safer next steps."
      />

      <div className="ws-phishing-grid">
        <Card className="ws-phishing-input-card">
          <CardHead
            title="Analyze a message or URL"
            subtitle="Pasted content is treated as untrusted data and is never executed."
            icon={MessageSquareText}
          />
          <CardBody>
            <div className="ws-phishing-tabs" role="tablist" aria-label="Analysis type">
              <button
                type="button"
                role="tab"
                aria-selected={mode === "message"}
                className={cn("ws-phishing-tab", mode === "message" && "is-active")}
                onClick={() => { setMode("message"); setResult(null); }}
              >
                <MessageSquareText aria-hidden="true" />
                Message
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === "url"}
                className={cn("ws-phishing-tab", mode === "url" && "is-active")}
                onClick={() => { setMode("url"); setResult(null); }}
              >
                <Link2 aria-hidden="true" />
                URL
              </button>
            </div>

            <form className="ws-phishing-form" onSubmit={submit}>
              <label className="ws-phishing-label" htmlFor="phishing-input">
                {mode === "message" ? "Suspicious message" : "Link to inspect"}
              </label>
              <textarea
                id="phishing-input"
                value={input}
                maxLength={mode === "message" ? 12_000 : 2_048}
                onChange={(event) => onInput(event.target.value)}
                placeholder={mode === "message" ? "Paste the full message, including sender details and links…" : "Paste a URL, including its path and query string…"}
                rows={mode === "message" ? 8 : 4}
                spellCheck={false}
                aria-describedby="phishing-input-note"
              />
              <p id="phishing-input-note" className="ws-phishing-input-note">
                {mode === "message" ? "Up to 12,000 characters. English and Hindi indicators are supported." : "Up to 2,048 characters. HTTPS is checked separately from domain trust."}
              </p>

              <label className="ws-phishing-live-toggle">
                <input
                  type="checkbox"
                  checked={checkRedirects}
                  onChange={(event) => setCheckRedirects(event.target.checked)}
                />
                <span>
                  <strong>Inspect public redirect chains</strong>
                  <small>Optional HEAD check. Query strings and cookies are omitted; private destinations are blocked. Some sites treat HEAD differently.</small>
                </span>
              </label>

              <div className="ws-phishing-actions">
                <button className="ws-phishing-submit" type="submit" disabled={busy || !input.trim()}>
                  {busy ? <Loader2 className="ws-spin" aria-hidden="true" /> : <ShieldCheck aria-hidden="true" />}
                  {busy ? "Analyzing…" : "Analyze safely"}
                </button>
                <span className="ws-phishing-count">{input.length.toLocaleString()} / {mode === "message" ? "12,000" : "2,048"}</span>
              </div>
            </form>

            {failure ? <p className="ws-phishing-error" role="alert">{failure.message}</p> : null}

            <div className="ws-phishing-samples" aria-label="Sample inputs">
              <span>Try a sample</span>
              {SAMPLES.map((sample) => (
                <button key={sample.label} type="button" onClick={() => chooseSample(sample)}>
                  {sample.label}
                </button>
              ))}
            </div>
          </CardBody>
        </Card>

        <Card className="ws-phishing-score-card">
          <CardHead
            title="How to read the result"
            subtitle="A transparent heuristic score, not a promise of safety."
            icon={AlertTriangle}
          />
          <CardBody>
            <div className="ws-phishing-bands" aria-label="Risk score bands">
              <div><span className="is-low" />Low<strong>0–24</strong></div>
              <div><span className="is-medium" />Medium<strong>25–49</strong></div>
              <div><span className="is-high" />High<strong>50–74</strong></div>
              <div><span className="is-critical" />Critical<strong>75–100</strong></div>
            </div>
            <p className="ws-phishing-score-note">
              Scores add the points shown beside each matched signal, capped at 100. At 50 or above, the analyzer marks the message as likely phishing.
            </p>
            <div className="ws-phishing-mini-eval">
              <div className="ws-phishing-mini-eval-head">
                <span>English + Hindi fixtures</span>
                <span>{stats ? `n=${stats.dataset_size}` : "local set"}</span>
              </div>
              {stats ? (
                <>
                  <div className="ws-phishing-mini-eval-value">
                    <strong>{percent(stats.false_positive_rate)}</strong>
                    <span>false-positive rate</span>
                  </div>
                  <p>{stats.confusion.false_positive} false positives from {stats.legitimate_examples} legitimate examples · {stats.confusion.false_negative} missed from {stats.phishing_examples} phishing examples.</p>
                </>
              ) : <p>Fixture metrics load from the local labeled set.</p>}
              <small>Small development set; not a real-world benchmark.</small>
            </div>
          </CardBody>
        </Card>
      </div>

      {busy ? (
        <div className="ws-phishing-progress" role="status">
          <Loader2 className="ws-spin" aria-hidden="true" />
          <span>{checkRedirects ? "Checking message signals and guarded public redirects…" : "Checking message and link signals…"}</span>
        </div>
      ) : null}

      {result ? (
        <div className="ws-phishing-results" aria-live="polite">
          <Card className={cn("ws-phishing-verdict", `is-${result.risk_level}`)}>
            <CardBody>
              <div className="ws-phishing-verdict-top">
                <div>
                  <p className="ws-eyebrow">Analysis result</p>
                  <h2>{result.headline}</h2>
                  <p className="ws-phishing-verdict-sub">
                    {result.likely_phishing
                      ? "Treat this as unsafe until you verify it independently."
                      : totalFindings
                        ? "Review the signals before deciding what to do."
                        : "No strong indicators were found; that does not prove the sender or site is safe."}
                  </p>
                </div>
                <div className="ws-phishing-score-number" aria-label={`Risk score ${result.risk_score} out of 100`}>
                  <strong>{result.risk_score}</strong><span>/100</span>
                </div>
              </div>
              <div className="ws-phishing-meter" role="meter" aria-label="Phishing risk score" aria-valuemin={0} aria-valuemax={100} aria-valuenow={result.risk_score}>
                <span style={{ width: `${result.risk_score}%` }} />
              </div>
              <div className="ws-phishing-verdict-meta">
                <span className={`ws-phishing-risk-pill is-${result.risk_level}`}>{result.risk_level} risk</span>
                <span>{totalFindings} {totalFindings === 1 ? "signal" : "signals"} · {result.live_checks_requested ? "public redirect check requested" : "static checks only"}</span>
              </div>
            </CardBody>
          </Card>

          <div className="ws-phishing-detail-grid">
            <Card>
              <CardHead
                title="Warning signs"
                subtitle="Exact phrases are highlighted; each finding shows its score contribution."
                icon={AlertTriangle}
              />
              <CardBody>
                <div className="ws-phishing-preview" lang={/[\u0900-\u097f]/.test(result.submitted_text) ? "hi" : "en"}>
                  {highlightEvidence(result.submitted_text, result.findings)}
                </div>
                {result.findings.length ? (
                  <ul className="ws-phishing-findings">
                    {result.findings.map((finding, index) => (
                      <li key={`${finding.key}-${finding.start}-${index}`}>
                        <div className="ws-phishing-finding-head">
                          <strong>{categoryName(finding.category)}</strong>
                          <span>+{finding.points}</span>
                        </div>
                        <blockquote>“{finding.phrase}”</blockquote>
                        <p>{finding.reason}</p>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <div className="ws-phishing-empty-signal"><CheckCircle2 aria-hidden="true" /> No strong warning phrases were matched.</div>
                )}
              </CardBody>
            </Card>

            <Card>
              <CardHead
                title="Link inspection"
                subtitle="Destinations are shown as text only; the analyzer never opens links in your browser."
                icon={Link2}
              />
              <CardBody>
                {result.links.length ? (
                  <ul className="ws-phishing-links">
                    {result.links.map((link, index) => (
                      <li key={`${link.input}-${index}`}>
                        <code>{link.input}</code>
                        {link.parse_error ? <p className="ws-phishing-link-warning">{link.parse_error}</p> : null}
                        <dl>
                          <div><dt>Hostname</dt><dd>{link.hostname ?? "Not parsed"}</dd></div>
                          <div><dt>Registered domain</dt><dd>{link.registered_domain ?? "—"}</dd></div>
                          <div><dt>Transport</dt><dd>{link.https === null ? "Unknown" : link.https ? "HTTPS" : "HTTP (unencrypted)"}</dd></div>
                        </dl>
                        {link.signals.length ? <p className="ws-phishing-link-warning">{link.signals.map(categoryName).join(" · ")}</p> : null}
                        {link.live_check ? <LiveCheck check={link.live_check} /> : null}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <div className="ws-phishing-empty-signal">No URL was detected in this input.</div>
                )}
                <p className="ws-phishing-link-caveat">A secure HTTPS connection can still lead to a fraudulent domain.</p>
              </CardBody>
            </Card>
          </div>

          <Card className="ws-phishing-next-steps">
            <CardHead
              title="Safer next steps"
              subtitle="Use a channel you already trust to verify the request."
              icon={ShieldCheck}
            />
            <CardBody>
              <ol>
                {result.safe_next_steps.map((step, index) => (
                  <li key={step.title}>
                    <span>{String(index + 1).padStart(2, "0")}</span>
                    <div><strong>{step.title}</strong><p>{step.detail}</p></div>
                  </li>
                ))}
              </ol>
              <p className="ws-phishing-method-note">{result.method_note}</p>
            </CardBody>
          </Card>
        </div>
      ) : null}
    </div>
  );
}

function LiveCheck({ check }: { check: NonNullable<PhishingAnalysisResponse["links"][number]["live_check"]> }) {
  if (check.status === "not_requested") {
    return <p className="ws-phishing-live-status">Live redirect inspection was not requested.</p>;
  }
  if (check.chain.length === 0) {
    return <p className={cn("ws-phishing-live-status", check.status !== "checked" && "is-warning")}>
      {check.reason ?? (check.status === "skipped" ? "This link was skipped." : "No redirect response was recorded.")}
    </p>;
  }
  return (
    <div className="ws-phishing-chain">
      <p>Redirect chain · {check.status === "checked" ? "checked" : check.status.replaceAll("_", " ")}</p>
      <ol>
        {check.chain.map((hop, index) => (
          <li key={`${hop.url}-${index}`}>
            <span>{hop.status_code}</span>
            <code>{hop.hostname}</code>
          </li>
        ))}
      </ol>
      {check.reason ? <small>{check.reason}</small> : null}
    </div>
  );
}
