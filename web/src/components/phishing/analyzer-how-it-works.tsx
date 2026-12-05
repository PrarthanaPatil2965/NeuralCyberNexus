"use client";

import {
  ArrowRight,
  Check,
  FileSearch,
  Gauge,
  Languages,
  ListChecks,
  LockKeyhole,
  MessageSquareText,
  ShieldAlert,
  Unlink,
} from "lucide-react";
import { useState } from "react";
import { Reveal } from "@/components/marketing/reveal";

/**
 * The marketing "How it works" stepper, rewritten for the analyzer. The
 * example is real engine output for the message below (see
 * tests/test_phishing.py for the same indicators).
 */
const EXAMPLE =
  "Dear customer, your SBI KYC is pending. Update now at http://sbi-kyc-update.xyz/login or your account will be blocked today. Share OTP to verify.";

const steps = [
  {
    number: "01",
    label: "Read",
    title: "The message and its links are taken apart.",
    body: "Text, links, sender lines and email headers are separated. Links are normalised and defanged so nothing is ever opened by accident.",
    icon: FileSearch,
    meta: "Input parsed",
  },
  {
    number: "02",
    label: "Match",
    title: "Defined risk indicators are checked.",
    body: "48 named indicators in English, Hindi, Hinglish and Kannada: OTP requests, threats, fake KYC, lookalike domains, short links and more. Negations like “never share your OTP” are understood.",
    icon: ListChecks,
    meta: "Indicators matched",
  },
  {
    number: "03",
    label: "Score",
    title: "Points become a risk level.",
    body: "Each indicator adds fixed points, capped at 100. Some are hard stops: an OTP request or a fake bank domain is never below High, whatever else the message says.",
    icon: Gauge,
    meta: "Risk level set",
  },
  {
    number: "04",
    label: "Explain",
    title: "Plain language and safe next steps.",
    body: "The top three reasons, highlighted in your message, the likely scam type, and what to do now — in English or Hindi, with a simpler mode for family members.",
    icon: MessageSquareText,
    meta: "Verdict explained",
  },
];

const MATCHED = [
  { key: "credential_request", label: "Asks for your OTP", points: 36, hard: true },
  { key: "lookalike_domain", label: "Fake SBI website", points: 31, hard: true },
  { key: "display_domain_mismatch", label: "Says SBI, link goes elsewhere", points: 25, hard: true },
  { key: "kyc_update", label: "Fake KYC update", points: 24, hard: false },
  { key: "threat_or_consequence", label: "Threat: account blocked", points: 23, hard: false },
];

function StepVisual({ index }: { index: number }) {
  if (index === 0) {
    return (
      <div className="hiw-visual hiw-inspect">
        <div className="hiw-visual-head">
          <span className="hiw-window-dots">
            <i />
            <i />
            <i />
          </span>
          <span>input / parsed</span>
          <span className="hiw-live-chip">
            <span /> SMS
          </span>
        </div>
        <pre>
          <code>
            <span className="code-dim">{"{"}</span>
            {"\n  "}
            <span className="code-key">&quot;mode&quot;</span>
            <span className="code-dim">: </span>
            <span className="code-string">&quot;message&quot;</span>
            <span className="code-dim">,</span>
            {"\n  "}
            <span className="code-key">&quot;links&quot;</span>
            <span className="code-dim">: [</span>
            <span className="code-warn">&quot;hxxp://sbi-kyc-update[.]xyz/login&quot;</span>
            <span className="code-dim">],</span>
            {"\n  "}
            <span className="code-key">&quot;host&quot;</span>
            <span className="code-dim">: </span>
            <span className="code-string">&quot;sbi-kyc-update.xyz&quot;</span>
            <span className="code-dim">,</span>
            {"\n  "}
            <span className="code-key">&quot;https&quot;</span>
            <span className="code-dim">: </span>
            <span className="code-number">false</span>
            {"\n"}
            <span className="code-dim">{"}"}</span>
          </code>
        </pre>
        <div className="hiw-caption">
          <Unlink className="h-3.5 w-3.5" /> Links are defanged and never opened unless you ask
        </div>
      </div>
    );
  }

  if (index === 1) {
    return (
      <div className="hiw-visual hiw-verify">
        <div className="hiw-visual-head">
          <span>indicators / matched</span>
          <span className="hiw-live-chip is-purple">9 FOUND</span>
        </div>
        <div className="trust-path">
          {MATCHED.slice(0, 3).map((item, i) => (
            <div key={item.key}>
              {i > 0 ? (
                <span className="trust-line">
                  <span />
                </span>
              ) : null}
              <div className="trust-node">
                <span className="trust-node-icon">
                  <ShieldAlert className="h-4 w-4" />
                </span>
                <span>
                  <strong>{item.label}</strong>
                  <small>{item.key}</small>
                </span>
                <span className="trust-badge trust-bad">HARD STOP</span>
              </div>
            </div>
          ))}
        </div>
        <div className="hiw-caption">
          <Languages className="h-3.5 w-3.5" /> + kyc_update, threat, suspicious .xyz ending, http, login path, bait words
        </div>
      </div>
    );
  }

  if (index === 2) {
    return (
      <div className="hiw-visual hiw-evaluate">
        <div className="hiw-visual-head">
          <span>score / level</span>
          <span className="hiw-live-chip is-purple">191 → 100</span>
        </div>
        {MATCHED.map((item) => (
          <div key={item.key} className={`policy-result-row${item.hard ? "" : " is-muted"}`}>
            <span>
              <Check className="h-3.5 w-3.5" /> {item.key}
            </span>
            <span className="mono-label">+{item.points}</span>
          </div>
        ))}
        <div className="policy-result-row is-muted">
          <span>
            <Check className="h-3.5 w-3.5" /> 4 more link indicators
          </span>
          <span className="mono-label">+52</span>
        </div>
        <div className="hiw-caption">
          <Gauge className="h-3.5 w-3.5" /> Low &lt;25 · Medium 25–49 · High 50–74 · Critical 75+
        </div>
      </div>
    );
  }

  return (
    <div className="hiw-visual hiw-enforce">
      <div className="hiw-visual-head">
        <span>verdict / explained</span>
        <span className="hiw-live-chip">EN · हिं</span>
      </div>
      <div className="enforce-card">
        <div className="enforce-icon">
          <ShieldAlert className="h-8 w-8" strokeWidth={1.6} />
        </div>
        <div>
          <span className="mono-label text-[#8b8a86]">RISK LEVEL · 100/100</span>
          <strong className="enforce-verdict">CRITICAL</strong>
          <p>Looks like: fake KYC / account update</p>
        </div>
      </div>
      <div className="enforce-meta">
        <span>
          <Check className="h-3.5 w-3.5" /> It asks for your OTP. Never share it.
        </span>
        <span>
          <Check className="h-3.5 w-3.5" /> Update KYC only in the official app.
        </span>
      </div>
      <div className="enforce-audit">
        <span className="mono-label text-[#8b8a86]">SAFE NEXT STEP</span>
        <p>Do not click. If you shared an OTP, call your bank and 1930 now.</p>
      </div>
      <div className="hiw-caption">
        <LockKeyhole className="h-3.5 w-3.5" /> Deterministic: the same message always gets the same answer
      </div>
    </div>
  );
}

export function AnalyzerHowItWorks() {
  const [active, setActive] = useState(0);
  const step = steps[active];
  const Icon = step.icon;

  return (
    <section id="how-it-works" className="hiw-section">
      <div className="hiw-glow" aria-hidden="true" />
      <div className="wrap">
        <Reveal className="hiw-heading">
          <p className="kicker kicker-light">
            <span className="kicker-mark" /> How it works
          </p>
          <div className="hiw-heading-row">
            <h2 className="display display-lg text-[#F8F7F4]">
              Four steps.
              <br />
              <span className="text-[#C9F45A]">One explained</span>
              <br />
              risk level.
            </h2>
            <p className="hiw-lede">
              Scammers write to rush you. The analyzer reads slowly, with fixed,
              published rules — no black box. Example: <em>&ldquo;{EXAMPLE}&rdquo;</em>
            </p>
          </div>
        </Reveal>

        <div className="hiw-layout">
          <div className="hiw-steps" role="tablist" aria-label="How the analyzer works">
            {steps.map((item, index) => {
              const StepIcon = item.icon;
              return (
                <button
                  key={item.number}
                  type="button"
                  role="tab"
                  aria-selected={active === index}
                  onClick={() => setActive(index)}
                  className={`hiw-step ${active === index ? "is-active" : ""}`}
                >
                  <span className="hiw-step-number">{item.number}</span>
                  <span className="hiw-step-icon">
                    <StepIcon className="h-4 w-4" strokeWidth={1.8} />
                  </span>
                  <span className="hiw-step-copy">
                    <span className="hiw-step-label">{item.label}</span>
                    <strong>{item.title}</strong>
                    <span>{item.body}</span>
                  </span>
                  <span className="hiw-step-arrow">
                    <ArrowRight className="h-4 w-4" />
                  </span>
                </button>
              );
            })}
          </div>

          <div className="hiw-stage">
            <div className="hiw-stage-top">
              <span className="hiw-stage-icon">
                <Icon className="h-4 w-4" strokeWidth={1.9} />
              </span>
              <span className="font-mono text-[length:var(--as-fs-label)] font-medium uppercase tracking-[0.08em] text-[#F8F7F4]/70">
                {step.meta}
              </span>
              <span className="hiw-step-counter">STEP {step.number} / 04</span>
            </div>
            <div key={active} className="hiw-visual-wrap">
              <StepVisual index={active} />
            </div>
            <div className="hiw-stage-bottom">
              <div className="hiw-progress" aria-hidden="true">
                {steps.map((_, index) => (
                  <span key={index} className={index <= active ? "is-filled" : ""} />
                ))}
              </div>
              <button
                type="button"
                className="hiw-next"
                onClick={() => setActive((current) => (current + 1) % steps.length)}
              >
                Next step <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
