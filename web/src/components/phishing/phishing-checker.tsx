"use client";

import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  ClipboardCopy,
  Download,
  Languages,
  Loader2,
  LifeBuoy,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { useEffect, useId, useRef, useState, useSyncExternalStore, type FormEvent, type ReactNode } from "react";
import type {
  CheckResponse,
  PhishingAnalysisResponse,
  PhishingFinding,
  PhishingLinkAnalysis,
} from "@/lib/api/types";
import { PHISHING_SAMPLES, type PhishingSample } from "./samples";
import { RECOVERY, UI, type Lang } from "./ui-text";

const MAX_MESSAGE = 12_000;
const MAX_URL = 2_048;

type Status = "idle" | "loading" | "done" | "error";

interface AgentCheck {
  status: "loading" | "done" | "error";
  decision?: string;
  headline?: string;
  reasons?: Array<{ rule: string; detail: string }>;
  error?: string;
}

/** Make a URL non-clickable and visibly inert: hxxps://evil[.]com */
export function defang(url: string): string {
  return url.replace(/^http/i, (m) => (m[0] === "H" ? "HXXP" : "hxxp")).replace(/\./g, "[.]");
}

/**
 * Defang every link inside free text (a quoted phrase from the message):
 * the links the engine extracted, plus any http(s):// or www. token as a
 * backstop. Plain text is never rendered as a link, and this keeps a copied
 * phrase from being pasted into a browser by mistake.
 */
export function defangText(text: string, links: Array<{ input: string }> = []): string {
  let out = text;
  for (const link of [...links].sort((a, b) => b.input.length - a.input.length)) {
    if (link.input && out.includes(link.input)) out = out.split(link.input).join(defang(link.input));
  }
  return out.replace(/\b(?:https?:\/\/|www\.)[^\s<>"']+/gi, (match) =>
    /\[\.\]/.test(match) ? match : defang(match),
  );
}

function looksLikeSingleUrl(value: string): boolean {
  return !/\s/.test(value) && /^(?:https?:\/\/)?[^\s/]+\.[^\s]{2,}$/i.test(value);
}

async function postJson<T>(path: string, body: unknown, signal: AbortSignal): Promise<T> {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
    signal,
    cache: "no-store",
  });
  const text = await response.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = null;
  }
  if (!response.ok) {
    const detail = (data as { detail?: unknown } | null)?.detail;
    throw new Error(typeof detail === "string" ? detail : `The checker answered with status ${response.status}.`);
  }
  return data as T;
}

interface Segment {
  text: string;
  marked: boolean;
  inLink: boolean;
  linkStart: boolean;
}

/** Split the submitted text at highlight and link boundaries. Links are defanged. */
function segmentText(result: PhishingAnalysisResponse): Segment[] {
  const text = result.submitted_text;
  const source = result.mode === "url" ? "url" : "message";
  const inBounds = (s: number, e: number) => s >= 0 && e <= text.length && e > s;
  const marks = result.findings
    .flatMap((f) => (f.matches?.length ? f.matches : [f]))
    .filter((m) => m.source === source && inBounds(m.start, m.end));
  const links = result.links.filter((l) => l.source === source && inBounds(l.start, l.end));
  const cuts = new Set<number>([0, text.length]);
  for (const m of marks) { cuts.add(m.start); cuts.add(m.end); }
  for (const l of links) { cuts.add(l.start); cuts.add(l.end); }
  const points = [...cuts].sort((a, b) => a - b);
  const segments: Segment[] = [];
  for (let i = 0; i < points.length - 1; i += 1) {
    const start = points[i];
    const end = points[i + 1];
    const link = links.find((l) => start >= l.start && end <= l.end);
    segments.push({
      text: text.slice(start, end),
      marked: marks.some((m) => start >= m.start && end <= m.end),
      inLink: Boolean(link),
      linkStart: Boolean(link && link.start === start),
    });
  }
  return segments;
}

function renderSegments(segments: Segment[]): ReactNode[] {
  return segments.map((seg, index) => {
    let value = seg.text;
    if (seg.inLink) {
      value = value.replace(/\./g, "[.]");
      if (seg.linkStart) value = value.replace(/^http/i, "hxxp");
    }
    const node = seg.inLink ? <span className="pc-defanged">{value}</span> : value;
    return seg.marked ? <mark key={index}>{node}</mark> : <span key={index}>{node}</span>;
  });
}

function reasonText(finding: PhishingFinding, lang: Lang, simple: boolean): string {
  if (lang === "hi") return (simple ? finding.simple_hi : finding.reason_hi) || finding.reason;
  return (simple ? finding.simple : finding.reason) || finding.reason;
}

const STORE_EVENT = "pc-store";

function subscribeStore(callback: () => void): () => void {
  window.addEventListener("storage", callback);
  window.addEventListener(STORE_EVENT, callback);
  return () => {
    window.removeEventListener("storage", callback);
    window.removeEventListener(STORE_EVENT, callback);
  };
}

function readStore(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

/** A preference persisted in localStorage (server render uses the default). */
function useStoredToggle<T extends string | boolean>(key: string, initial: T): [T, (v: T) => void] {
  const raw = useSyncExternalStore(subscribeStore, () => readStore(key), () => null);
  let value = initial;
  if (raw !== null) {
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (typeof parsed === typeof initial) value = parsed as T;
    } catch {
      /* ignore a malformed preference */
    }
  }
  const update = (next: T) => {
    try {
      window.localStorage.setItem(key, JSON.stringify(next));
    } catch {
      /* storage unavailable */
    }
    window.dispatchEvent(new Event(STORE_EVENT));
  };
  return [value, update];
}

export interface PhishingCheckerProps {
  /** Same-origin endpoint: the public rate-limited proxy, or the signed-in workspace proxy. */
  endpoint: string;
  /** Render the large page title (public page) or a compact header (workspace). */
  heading?: "page" | "compact";
  /** GET endpoint reporting whether the optional LLM second opinion is configured. */
  llmStatusEndpoint?: string;
}

interface LlmStatus {
  available: boolean;
  provider_name: string | null;
  data_shared: string | null;
}

export function PhishingChecker({ endpoint, heading = "page", llmStatusEndpoint }: PhishingCheckerProps) {
  const [lang, setLang] = useStoredToggle<Lang>("pc-lang", "en");
  const [simple, setSimple] = useStoredToggle<boolean>("pc-simple", false);
  const [input, setInput] = useState("");
  const [live, setLive] = useState(false);
  // Optional external LLM: shown only when configured, always opt-in per check.
  const [llm, setLlm] = useState<LlmStatus | null>(null);
  const [llmConsent, setLlmConsent] = useState(false);
  const [status, setStatus] = useState<Status>("idle");
  const [error, setError] = useState("");
  const [result, setResult] = useState<PhishingAnalysisResponse | null>(null);
  const [acted, setActed] = useState(false);
  const [copied, setCopied] = useState<number | null>(null);
  const [agent, setAgent] = useState<AgentCheck | null>(null);
  const inFlight = useRef<AbortController | null>(null);
  const resultRef = useRef<HTMLDivElement | null>(null);
  const inputId = useId();
  const t = UI[lang];

  useEffect(() => () => inFlight.current?.abort(), []);

  useEffect(() => {
    if (!llmStatusEndpoint) return;
    const controller = new AbortController();
    fetch(llmStatusEndpoint, { signal: controller.signal, cache: "no-store", headers: { Accept: "application/json" } })
      .then((response) => (response.ok ? response.json() : null))
      .then((data: LlmStatus | null) => {
        if (data && data.available === true) setLlm(data);
      })
      .catch(() => undefined);
    return () => controller.abort();
  }, [llmStatusEndpoint]);

  const reset = () => {
    inFlight.current?.abort();
    inFlight.current = null;
    setStatus("idle");
    setResult(null);
    setError("");
    setAgent(null);
  };

  const run = async (value: string) => {
    const text = value.trim();
    if (!text) return;
    inFlight.current?.abort();
    const controller = new AbortController();
    inFlight.current = controller;
    setStatus("loading");
    setError("");
    setResult(null);
    setAgent(null);
    const consent = llm?.available === true && llmConsent ? { llm_consent: true as const } : {};
    const body = looksLikeSingleUrl(text)
      ? { url: text, check_redirects: live, ...consent }
      : { message: text, check_redirects: live, ...consent };
    try {
      const data = await postJson<PhishingAnalysisResponse>(endpoint, body, controller.signal);
      if (inFlight.current !== controller) return;
      setResult(data);
      setStatus("done");
      requestAnimationFrame(() => resultRef.current?.focus());
    } catch (err) {
      if (inFlight.current !== controller || controller.signal.aborted) return;
      setError(err instanceof Error ? err.message : String(err));
      setStatus("error");
    } finally {
      if (inFlight.current === controller) inFlight.current = null;
    }
  };

  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    void run(input);
  };

  const chooseSample = (sample: PhishingSample) => {
    setInput(sample.text);
    void run(sample.text);
  };

  const copyLink = async (link: PhishingLinkAnalysis, index: number) => {
    try {
      await navigator.clipboard.writeText(defang(link.normalized_url ?? link.input));
      setCopied(index);
      window.setTimeout(() => setCopied((c) => (c === index ? null : c)), 1500);
    } catch {
      /* clipboard blocked: the text is still selectable */
    }
  };

  const askAgentShield = async () => {
    if (!result?.agent_action) return;
    setAgent({ status: "loading" });
    try {
      const data = await postJson<CheckResponse>(
        "/api/v1/check",
        {
          tool_name: result.agent_action.tool_name,
          arguments: result.agent_action.arguments,
          source: "untrusted",
          context: result.submitted_text.slice(0, 8_000),
          metadata: { origin: "phishing-checker" },
        },
        new AbortController().signal,
      );
      setAgent({ status: "done", decision: data.decision, headline: data.headline, reasons: data.reasons });
    } catch (err) {
      setAgent({ status: "error", error: err instanceof Error ? err.message : String(err) });
    }
  };

  const limit = looksLikeSingleUrl(input.trim()) ? MAX_URL : MAX_MESSAGE;
  const level = result?.risk_level ?? "low";
  const topFindings = result
    ? (result.top_reasons ?? [])
        .map((key) => result.findings.find((f) => f.key === key))
        .filter((f): f is PhishingFinding => Boolean(f))
        .slice(0, 3)
    : [];
  const summary = result ? (lang === "hi" ? result.summary_hi : result.summary) : "";
  const headline = result ? t.levels[level] : "";
  const steps = result?.safe_next_steps ?? [];

  return (
    <div className="pc-root" lang={lang}>
      <header className={heading === "page" ? "pc-head" : "pc-head is-compact"}>
        <div>
          {heading === "page" ? <h1>{t.title}</h1> : <h2>{t.title}</h2>}
          <p>{t.lede}</p>
        </div>
        <div className="pc-toggles">
          <div className="pc-seg" role="group" aria-label={t.language}>
            <Languages aria-hidden="true" />
            <button type="button" aria-pressed={lang === "en"} onClick={() => setLang("en")}>EN</button>
            <button type="button" aria-pressed={lang === "hi"} onClick={() => setLang("hi")} lang="hi">हिं</button>
          </div>
          <label className="pc-switch">
            <input type="checkbox" checked={simple} onChange={(e) => setSimple(e.target.checked)} />
            <Sparkles aria-hidden="true" />
            <span>{t.simple}</span>
          </label>
        </div>
      </header>

      <form className="pc-form" onSubmit={onSubmit}>
        <label htmlFor={inputId} className="pc-label">{t.inputLabel}</label>
        <textarea
          id={inputId}
          value={input}
          maxLength={MAX_MESSAGE}
          rows={6}
          spellCheck={false}
          placeholder={t.placeholder}
          aria-describedby={`${inputId}-note`}
          onChange={(e) => {
            setInput(e.target.value);
            if (status !== "loading") reset();
          }}
        />
        <p id={`${inputId}-note`} className="pc-note">
          {t.privacy} <span className="pc-count">{input.length.toLocaleString()} / {limit.toLocaleString()}</span>
        </p>
        <label className="pc-live">
          <input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} />
          <span><strong>{t.liveTitle}</strong><small>{t.liveNote}</small></span>
        </label>
        {llm?.available ? (
          <label className="pc-live pc-llm">
            <input type="checkbox" checked={llmConsent} onChange={(e) => setLlmConsent(e.target.checked)} />
            <span>
              <strong>{t.llmTitle.replaceAll("{provider}", llm.provider_name ?? "an AI service")}</strong>
              <small>
                {t.llmNote
                  .replaceAll("{provider}", llm.provider_name ?? "an AI service")
                  .replaceAll("{data}", llm.data_shared ?? "the message text")}
              </small>
            </span>
          </label>
        ) : null}
        <div className="pc-actions">
          <button type="submit" className="pc-primary" disabled={status === "loading" || !input.trim() || input.length > limit}>
            {status === "loading" ? <Loader2 className="pc-spin" aria-hidden="true" /> : <ShieldCheck aria-hidden="true" />}
            {status === "loading" ? t.checking : t.check}
          </button>
          {input ? (
            <button type="button" className="pc-ghost" onClick={() => { setInput(""); reset(); }}>{t.clear}</button>
          ) : null}
        </div>
      </form>

      <section className="pc-samples" aria-label={t.samples}>
        <h2>{t.samples}</h2>
        <div>
          {PHISHING_SAMPLES.map((sample) => (
            <button key={sample.id} type="button" className={`pc-chip is-${sample.kind}`} onClick={() => chooseSample(sample)}>
              <span className="pc-chip-kind">{sample.kind === "scam" ? t.scam : sample.kind === "legit" ? t.legit : t.email}</span>
              {lang === "hi" ? sample.label_hi : sample.label}
            </button>
          ))}
        </div>
      </section>

      <button type="button" className="pc-acted-toggle" aria-expanded={acted} onClick={() => setActed(!acted)}>
        <LifeBuoy aria-hidden="true" /> {t.actedButton}
      </button>
      {acted ? <Recovery lang={lang} /> : null}

      <div className="pc-status" aria-live="polite" role="status">
        {status === "loading" ? (
          <div className="pc-loading"><Loader2 className="pc-spin" aria-hidden="true" /> {t.loading}</div>
        ) : null}
        {status === "done" && result ? <span className="pc-sr">{headline}. {t.score} {result.risk_score}. {summary}</span> : null}
      </div>

      {status === "idle" ? (
        <div className="pc-empty">
          <ShieldCheck aria-hidden="true" />
          <div><strong>{t.emptyTitle}</strong><p>{t.emptyBody}</p></div>
        </div>
      ) : null}

      {status === "error" ? (
        <div className="pc-error" role="alert">
          <AlertTriangle aria-hidden="true" />
          <div>
            <strong>{t.errorTitle}</strong>
            <p>{error}</p>
            <button type="button" className="pc-ghost" onClick={() => void run(input)}><RotateCcw aria-hidden="true" /> {t.retry}</button>
          </div>
        </div>
      ) : null}

      {status === "done" && result ? (
        <div className="pc-result" ref={resultRef} tabIndex={-1}>
          <article className={`pc-verdict is-${level}`}>
            <div className="pc-verdict-top">
              {result.likely_phishing ? <ShieldAlert aria-hidden="true" /> : level === "medium" ? <AlertTriangle aria-hidden="true" /> : <CheckCircle2 aria-hidden="true" />}
              <div>
                <p className="pc-level">{headline}</p>
                {result.scam_type && result.scam_type !== "none" ? (
                  <p className="pc-type">{t.scamType}: <strong>{t.scamTypes[result.scam_type] ?? result.scam_type}</strong></p>
                ) : null}
              </div>
              <div className="pc-score" aria-label={`${t.score} ${result.risk_score} ${t.outOf}`}>
                <strong>{result.risk_score}</strong><span>/100</span>
              </div>
            </div>
            <div className="pc-meter" role="meter" aria-label={t.score} aria-valuemin={0} aria-valuemax={100} aria-valuenow={result.risk_score}>
              <span style={{ width: `${Math.max(2, result.risk_score)}%` }} />
            </div>
            <p className="pc-summary">{summary}</p>
            {level === "low" && result.risk_score > 0 ? <p className="pc-low-note">{t.lowNote}</p> : null}
            <p className="pc-score-note">{t.scoreNote}</p>
            {result.llm_status === "timeout" || result.llm_status === "error" ? (
              <p className="pc-llm-note" role="note">{t.llmFallback}</p>
            ) : result.llm_status === "ok" && result.llm ? (
              <p className="pc-llm-note" role="note">
                {t.llmUsed.replaceAll("{provider}", llm?.provider_name ?? result.llm.provider ?? "AI")}
              </p>
            ) : null}

            <h3>{t.whyTitle}</h3>
            {topFindings.length ? (
              <ol className="pc-reasons">
                {topFindings.map((f) => (
                  <li key={f.key}>
                    <span>{reasonText(f, lang, simple)}</span>
                    {!simple && f.phrase ? <q>{f.source === "url" || /^https?:/i.test(f.phrase) ? defang(f.phrase) : defangText(f.phrase, result.links)}</q> : null}
                  </li>
                ))}
              </ol>
            ) : (
              <p className="pc-muted">{t.noReasons}</p>
            )}

            <h3>{t.stepsTitle}</h3>
            <ol className="pc-steps">
              {(simple ? steps.slice(0, 3) : steps).map((step) => (
                <li key={step.title}>
                  <strong>{lang === "hi" ? step.title_hi : step.title}</strong>
                  {!simple ? <p>{lang === "hi" ? step.detail_hi : step.detail}</p> : null}
                </li>
              ))}
            </ol>

            <div className="pc-verdict-actions">
              <button type="button" className="pc-ghost" onClick={() => window.print()}>
                <Download aria-hidden="true" /> {t.report}
              </button>
              {result.agent_action ? (
                <button type="button" className="pc-ghost" onClick={() => void askAgentShield()} disabled={agent?.status === "loading"}>
                  <Bot aria-hidden="true" /> {t.agentButton}
                </button>
              ) : null}
            </div>
            <p className="pc-meta">
              {t.confidence}: {result.confidence} · {t.engine}: {result.engine}
              {result.live_checks_requested ? " · live check" : ""}
            </p>
          </article>

          {agent ? <AgentPanel lang={lang} result={result} agent={agent} /> : null}

          {!simple ? (
            <details className="pc-details" open={result.findings.length > 0 && result.findings.length <= 6}>
              <summary>{t.detailsTitle} ({result.findings.length})</summary>
              <div className="pc-preview">{renderSegments(segmentText(result))}</div>
              <ul className="pc-findings">
                {result.findings.map((f) => (
                  <li key={f.key}>
                    <span className="pc-points">+{f.points}</span>
                    <span>{reasonText(f, lang, false)}</span>
                  </li>
                ))}
              </ul>
            </details>
          ) : null}

          {result.links.length ? (
            <section className="pc-links">
              <h3>{t.linksTitle}</h3>
              <p className="pc-muted">{t.linkNote}</p>
              <ul>
                {result.links.map((link, index) => (
                  <li key={`${link.input}-${index}`}>
                    <code>{defang(link.normalized_url ?? link.input)}</code>
                    <button type="button" className="pc-copy" onClick={() => void copyLink(link, index)}>
                      <ClipboardCopy aria-hidden="true" /> {copied === index ? t.copied : t.copy}
                    </button>
                    <dl>
                      {link.registered_domain ? <><dt>{t.host}</dt><dd>{defang(link.registered_domain)}</dd></> : null}
                      {link.domain_age?.age_days != null ? <><dt>{t.age}</dt><dd>{link.domain_age.age_days} {t.days}</dd></> : null}
                      {link.live_check && link.live_check.chain.length ? (
                        <><dt>{t.redirects}</dt><dd>{link.live_check.chain.map((hop) => defang(hop.hostname)).join(" → ")}</dd></>
                      ) : null}
                    </dl>
                  </li>
                ))}
              </ul>
            </section>
          ) : null}

          <p className="pc-disclaimer">{t.disclaimer}</p>
          <PrintReport result={result} lang={lang} />
        </div>
      ) : null}
    </div>
  );
}

function Recovery({ lang }: { lang: Lang }) {
  const t = UI[lang];
  return (
    <section className="pc-recovery" aria-label={t.actedTitle}>
      <h2>{t.actedTitle}</h2>
      <ol>
        {RECOVERY[lang].map((item) => (
          <li key={item.title}>
            <label>
              <input type="checkbox" />
              <span><strong>{item.title}</strong><small>{item.detail}</small></span>
            </label>
          </li>
        ))}
      </ol>
    </section>
  );
}

function AgentPanel({ lang, result, agent }: { lang: Lang; result: PhishingAnalysisResponse; agent: AgentCheck }) {
  const t = UI[lang];
  const action = result.agent_action;
  const decision = agent.decision?.toLowerCase();
  const label = decision === "deny" ? t.agentDeny : decision === "require_approval" ? t.agentApproval : decision === "allow" ? t.agentAllow : "";
  return (
    <section className={`pc-agent is-${decision ?? agent.status}`} aria-live="polite">
      <h3><Bot aria-hidden="true" /> {t.agentTitle}</h3>
      <p className="pc-muted">{t.agentLede}</p>
      {action ? (
        <p>{t.agentWould} <code>{action.tool_name}</code> — {action.why}</p>
      ) : null}
      {agent.status === "loading" ? <p><Loader2 className="pc-spin" aria-hidden="true" /> {t.agentChecking}</p> : null}
      {agent.status === "error" ? <p className="pc-error-text">{agent.error}</p> : null}
      {agent.status === "done" ? (
        <>
          <p className="pc-agent-decision"><strong>{label}</strong> {agent.headline}</p>
          <ul>
            {(agent.reasons ?? []).slice(0, 3).map((r, i) => <li key={`${r.rule}-${i}`}><code>{r.rule}</code> {r.detail}</li>)}
          </ul>
        </>
      ) : null}
    </section>
  );
}

function PrintReport({ result, lang }: { result: PhishingAnalysisResponse; lang: Lang }) {
  const t = UI[lang];
  const reasons = result.findings.slice(0, 6);
  return (
    <section className="pc-print" aria-hidden="true">
      <h1>{t.title}</h1>
      <p>{new Date(result.analyzed_at).toLocaleString(lang === "hi" ? "hi-IN" : "en-IN")}</p>
      <h2>{t.levels[result.risk_level]} · {t.score} {result.risk_score}/100</h2>
      {result.scam_type !== "none" ? <p>{t.scamType}: {t.scamTypes[result.scam_type] ?? result.scam_type}</p> : null}
      <p>{result.summary}</p>
      <p lang="hi">{result.summary_hi}</p>
      <h3>{t.whyTitle}</h3>
      <ul>{reasons.map((f) => <li key={f.key}>{reasonText(f, lang, false)}</li>)}</ul>
      {result.links.length ? (
        <>
          <h3>{t.linksTitle}</h3>
          <ul>{result.links.map((l, i) => <li key={i}><code>{defang(l.normalized_url ?? l.input)}</code></li>)}</ul>
        </>
      ) : null}
      <h3>{t.stepsTitle}</h3>
      <ol>{result.safe_next_steps.map((s) => <li key={s.title}>{lang === "hi" ? s.title_hi : s.title}: {lang === "hi" ? s.detail_hi : s.detail}</li>)}</ol>
      <h3>{t.actedTitle}</h3>
      <ol>{RECOVERY[lang].map((r) => <li key={r.title}>{r.title}: {r.detail}</li>)}</ol>
      <h3>Message</h3>
      <pre>{renderSegments(segmentText(result))}</pre>
      <p>{t.disclaimer}</p>
    </section>
  );
}
