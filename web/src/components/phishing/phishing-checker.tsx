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
  PhishingSecondOpinion,
  PhishingFinding,
  PhishingLinkAnalysis,
} from "@/lib/api/types";
import { PHISHING_SAMPLES, type PhishingSample } from "./samples";
import { LANGUAGES, isLang, loadPack, makeTexts, type Lang, type TextPack, type Texts } from "./languages";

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

/**
 * The LLM's opinion, kept visibly apart from the rules verdict. Everything is
 * rendered as plain text (no HTML), and the gateway has already validated the
 * shape and stripped control and bidi characters.
 */
function SecondOpinionCard({ tx, opinion }: { tx: Texts; opinion: PhishingSecondOpinion }) {
  const t = tx.t;
  const from = opinion.provider_name ? t.soFrom.replaceAll("{provider}", opinion.provider_name) : "";
  if (opinion.status !== "ok" || !opinion.verdict) {
    return (
      <section className="pc-so is-unavailable" aria-label={t.soUnavailable}>
        <h3><Bot aria-hidden="true" /> {t.soUnavailable}</h3>
        <p>
          {(opinion.reason && t.soReasons[opinion.reason]) || t.soReasons.provider_error} {t.soKept}
        </p>
      </section>
    );
  }
  const pct = typeof opinion.confidence === "number" ? Math.round(Math.min(1, Math.max(0, opinion.confidence)) * 100) : null;
  return (
    <section className={`pc-so is-${opinion.verdict}`} aria-label={t.soTitle}>
      <h3>
        <Bot aria-hidden="true" /> {t.soTitle} {from ? <span className="pc-so-from">{from}</span> : null}
      </h3>
      <p className="pc-so-verdict">
        <strong>{t.soVerdicts[opinion.verdict] ?? opinion.verdict}</strong>
        {pct !== null ? <span> · {t.soConfidence}: {pct}%</span> : null}
      </p>
      {opinion.reasons.length ? (
        <ul>
          {opinion.reasons.slice(0, 3).map((reason, index) => (
            <li key={index}>{reason}</li>
          ))}
        </ul>
      ) : (
        <p className="pc-muted">{t.soNoReasons}</p>
      )}
      {opinion.demo ? <p className="pc-muted">{t.soDemo}</p> : null}
      <p className="pc-so-note">{t.soSeparate}</p>
    </section>
  );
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
  /** Fictional demo samples can be sent for a second opinion. */
  available: boolean;
  /** The user's own text may be sent, only after they tick the opt-in box. */
  user_text_allowed: boolean;
  provider_name: string | null;
  demos: Array<{ id: string; label: string; label_hi: string }>;
}

export function PhishingChecker({ endpoint, heading = "page", llmStatusEndpoint }: PhishingCheckerProps) {
  const [storedLang, setLang] = useStoredToggle<string>("pc-lang", "en");
  const lang: Lang = isLang(storedLang) ? storedLang : "en";
  // Machine-translated languages load their own file on first use.
  const [pack, setPack] = useState<{ lang: Lang; pack: TextPack | null } | null>(null);
  const [simple, setSimple] = useStoredToggle<boolean>("pc-simple", false);
  const [input, setInput] = useState("");
  const [live, setLive] = useState(false);
  // Optional external LLM second opinion: shown only when configured, always
  // opt-in, and rendered apart from the rules result it never changes.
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
  const tx = makeTexts(lang, pack?.lang === lang ? pack.pack : null);
  const t = tx.t;

  useEffect(() => () => inFlight.current?.abort(), []);

  useEffect(() => {
    if (lang === "en" || lang === "hi") return;
    let live = true;
    loadPack(lang)
      .then((loaded) => live && setPack({ lang, pack: loaded }))
      .catch(() => live && setPack({ lang, pack: null }));
    return () => {
      live = false;
    };
  }, [lang]);

  useEffect(() => {
    if (!llmStatusEndpoint) return;
    const controller = new AbortController();
    fetch(llmStatusEndpoint, { signal: controller.signal, cache: "no-store", headers: { Accept: "application/json" } })
      .then((response) => (response.ok ? response.json() : null))
      .then((data: LlmStatus | null) => {
        if (data && data.available === true) {
          setLlm({
            available: true,
            user_text_allowed: data.user_text_allowed === true,
            provider_name: typeof data.provider_name === "string" ? data.provider_name : null,
            demos: Array.isArray(data.demos) ? data.demos : [],
          });
        }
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
    const consent = llm?.user_text_allowed === true && llmConsent ? { llm_consent: true as const } : {};
    const body = looksLikeSingleUrl(text)
      ? { url: text, check_redirects: live, ...consent }
      : { message: text, check_redirects: live, ...consent };
    await send(body);
  };

  /** A fictional sample held on the server, sent by id only. */
  const runDemo = (id: string) => send({ second_opinion_demo: id }, true);

  const send = async (body: Record<string, unknown>, showSubmitted = false) => {
    inFlight.current?.abort();
    const controller = new AbortController();
    inFlight.current = controller;
    setStatus("loading");
    setError("");
    setResult(null);
    setAgent(null);
    try {
      const data = await postJson<PhishingAnalysisResponse>(endpoint, body, controller.signal);
      if (inFlight.current !== controller) return;
      if (showSubmitted) setInput(data.submitted_text);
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
  const summary = result ? tx.summary(result) : "";
  const headline = result ? t.levels[level] : "";
  const steps = result?.safe_next_steps ?? [];

  return (
    <div className="pc-root" lang={lang}>
      <header className={heading === "page" ? "pc-head" : "pc-head is-compact"}>
        <div>
          {heading === "page" ? <h1>{t.title}</h1> : <h2>{t.title}</h2>}
          <p>{t.lede}</p>
          {tx.machine ? <p className="pc-mt-note">{t.mtNote}</p> : null}
        </div>
        <div className="pc-toggles">
          <label className="pc-seg pc-lang">
            <Languages aria-hidden="true" />
            <span className="pc-sr">{t.language}</span>
            <select value={lang} onChange={(e) => setLang(e.target.value)}>
              {LANGUAGES.map((option) => (
                <option key={option.code} value={option.code} lang={option.code}>
                  {option.name}
                  {option.code !== "en" ? ` (${option.english})` : ""}
                </option>
              ))}
            </select>
          </label>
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
        {llm?.user_text_allowed ? (
          <label className="pc-live pc-llm">
            <input type="checkbox" checked={llmConsent} onChange={(e) => setLlmConsent(e.target.checked)} />
            <span>
              <strong>{t.llmTitle.replaceAll("{provider}", llm.provider_name ?? "an AI service")}</strong>
              <small>
                {t.llmNote.replaceAll("{provider}", llm.provider_name ?? "an AI service")}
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
              {tx.sample(sample)}
            </button>
          ))}
        </div>
      </section>

      {llm?.available && llm.demos.length ? (
        <section className="pc-samples pc-so-demos" aria-label={t.demoTitle}>
          <h2>{t.demoTitle}</h2>
          <p className="pc-muted">
            {t.demoNote.replaceAll("{provider}", llm.provider_name ?? "an AI service")}
            {llm.user_text_allowed ? null : <> {t.demoOnly}</>}
          </p>
          <div>
            {llm.demos.map((demo) => (
              <button
                key={demo.id}
                type="button"
                className="pc-chip is-demo"
                disabled={status === "loading"}
                onClick={() => void runDemo(demo.id)}
              >
                <span className="pc-chip-kind">AI</span>
                {tx.demo(demo)}
              </button>
            ))}
          </div>
        </section>
      ) : null}

      <button type="button" className="pc-acted-toggle" aria-expanded={acted} onClick={() => setActed(!acted)}>
        <LifeBuoy aria-hidden="true" /> {t.actedButton}
      </button>
      {acted ? <Recovery tx={tx} /> : null}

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

            <h3>{t.whyTitle}</h3>
            {topFindings.length ? (
              <ol className="pc-reasons">
                {topFindings.map((f) => (
                  <li key={f.key}>
                    <span>{tx.reason(f, simple)}</span>
                    {!simple && f.phrase ? <q>{f.source === "url" || /^https?:/i.test(f.phrase) ? defang(f.phrase) : defangText(f.phrase, result.links)}</q> : null}
                  </li>
                ))}
              </ol>
            ) : (
              <p className="pc-muted">{t.noReasons}</p>
            )}

            <h3>{t.stepsTitle}</h3>
            <ol className="pc-steps">
              {(simple ? steps.slice(0, 3) : steps).map((step) => {
                const shown = tx.step(step);
                return (
                  <li key={step.id ?? step.title}>
                    <strong>{shown.title}</strong>
                    {!simple ? <p>{shown.detail}</p> : null}
                  </li>
                );
              })}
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

          {result.second_opinion && result.second_opinion.status !== "not_requested" ? (
            <SecondOpinionCard tx={tx} opinion={result.second_opinion} />
          ) : null}

          {agent ? <AgentPanel tx={tx} result={result} agent={agent} /> : null}

          {!simple ? (
            <details className="pc-details" open={result.findings.length > 0 && result.findings.length <= 6}>
              <summary>{t.detailsTitle} ({result.findings.length})</summary>
              <div className="pc-preview">{renderSegments(segmentText(result))}</div>
              <ul className="pc-findings">
                {result.findings.map((f) => (
                  <li key={f.key}>
                    <span className="pc-points">+{f.points}</span>
                    <span>{tx.reason(f, false)}</span>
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
          <PrintReport result={result} tx={tx} />
        </div>
      ) : null}
    </div>
  );
}

function Recovery({ tx }: { tx: Texts }) {
  const t = tx.t;
  return (
    <section className="pc-recovery" aria-label={t.actedTitle}>
      <h2>{t.actedTitle}</h2>
      <ol>
        {tx.recovery.map((item) => (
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

function AgentPanel({ tx, result, agent }: { tx: Texts; result: PhishingAnalysisResponse; agent: AgentCheck }) {
  const t = tx.t;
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

function PrintReport({ result, tx }: { result: PhishingAnalysisResponse; tx: Texts }) {
  const t = tx.t;
  const reasons = result.findings.slice(0, 6);
  return (
    <section className="pc-print" aria-hidden="true">
      <h1>{t.title}</h1>
      <p>{new Date(result.analyzed_at).toLocaleString(tx.locale)}</p>
      <h2>{t.levels[result.risk_level]} · {t.score} {result.risk_score}/100</h2>
      {result.scam_type !== "none" ? <p>{t.scamType}: {t.scamTypes[result.scam_type] ?? result.scam_type}</p> : null}
      <p>{result.summary}</p>
      {tx.lang !== "en" ? <p lang={tx.lang}>{tx.summary(result)}</p> : null}
      <h3>{t.whyTitle}</h3>
      <ul>{reasons.map((f) => <li key={f.key}>{tx.reason(f, false)}</li>)}</ul>
      {result.links.length ? (
        <>
          <h3>{t.linksTitle}</h3>
          <ul>{result.links.map((l, i) => <li key={i}><code>{defang(l.normalized_url ?? l.input)}</code></li>)}</ul>
        </>
      ) : null}
      <h3>{t.stepsTitle}</h3>
      <ol>
        {result.safe_next_steps.map((s) => {
          const shown = tx.step(s);
          return <li key={s.id ?? s.title}>{shown.title}: {shown.detail}</li>;
        })}
      </ol>
      <h3>{t.actedTitle}</h3>
      <ol>{tx.recovery.map((r) => <li key={r.title}>{r.title}: {r.detail}</li>)}</ol>
      <h3>Message</h3>
      <pre>{renderSegments(segmentText(result))}</pre>
      <p>{t.disclaimer}</p>
    </section>
  );
}
