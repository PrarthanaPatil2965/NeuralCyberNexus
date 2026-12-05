import type { Metadata, Viewport } from "next";
import Link from "next/link";
import {
  ArrowDown,
  ArrowRight,
  ArrowUpRight,
  Asterisk,
  Bot,
  CircleCheck,
  Check,
  Clock3,
  KeyRound,
  Link2,
  LockKeyhole,
  Phone,
  ShieldAlert,
  ShieldCheck,
  ShieldHalf,
  Smartphone,
  Sparkles,
  Timer,
} from "lucide-react";
import { Brand, ShieldMark } from "@/components/marketing/logo";
import { Reveal } from "@/components/marketing/reveal";
import { SiteNav, type NavAction, type NavLink } from "@/components/marketing/site-nav";
import { AccuracySection } from "@/components/phishing/accuracy-section";
import { AnalyzerDocsCode, AnalyzerDocsLinks } from "@/components/phishing/analyzer-docs";
import { AnalyzerHowItWorks } from "@/components/phishing/analyzer-how-it-works";
import { IndicatorsSection } from "@/components/phishing/indicators-section";
import { PhishingChecker } from "@/components/phishing/phishing-checker";
import { RECOVERY } from "@/components/phishing/ui-text";
import "../marketing-core.css";
import "../marketing-sections.css";
import "../marketing-hiw.css";
import "../marketing-lab.css";
import "../marketing-docs.css";
import "../marketing-responsive.css";
import "../phishing-checker.css";
import "./analyze.css";

export const metadata: Metadata = {
  title: { absolute: "Phishing Message & Link Risk Analyzer · AgentShield" },
  description:
    "Paste a suspicious SMS, WhatsApp message, email or link. Get a clear verdict, the top reasons and safe next steps, in English or Hindi. No login needed.",
};

// The accuracy section reads live benchmark numbers from the gateway (its
// fetch is cached for 10 minutes); render per request so a deploy-time build
// without the gateway never freezes an "unavailable" page.
export const dynamic = "force-dynamic";

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
};

const NAV_LINKS: NavLink[] = [
  { label: "Home", href: "#home", id: "home" },
  { label: "Analyze", href: "#check", id: "check" },
  { label: "How It Works", href: "#how-it-works", id: "how-it-works" },
  { label: "Indicators", href: "#indicators", id: "indicators" },
  { label: "Accuracy", href: "#accuracy", id: "accuracy" },
  { label: "Get Help", href: "#help", id: "help" },
];

const NAV_ACTIONS: NavAction[] = [
  { label: "Open workspace", href: "/login?next=/workspace/phishing" },
  { label: "Protect AI agents", href: "/login?next=/workspace/document-lab" },
];

const REPO = "https://github.com/PrarthanaPatil2965/NeuralCyberNexus/tree/hackathon";

export default function AnalyzePage() {
  return (
    <div className="site">
      <SiteNav links={NAV_LINKS} actions={NAV_ACTIONS} />

      <main id="main">
        {/* ── Hero ─────────────────────────────────────────────── */}
        <section id="home" className="hero">
          <div className="hero-dot-grid" aria-hidden="true" />
          <div className="hero-shape hero-shape-one" aria-hidden="true" />
          <div className="hero-shape hero-shape-two" aria-hidden="true" />

          <div className="wrap hero-grid">
            <div className="hero-copy">
              <p className="kicker hero-kicker">
                <span className="live-dot" /> Phishing message &amp; link risk analyzer
                <span className="kicker-badge">EN · हिं</span>
              </p>

              <h1 className="hero-title">
                <span className="hero-title-line">
                  Check the
                  <br />
                  <span className="hero-title-em">message</span>
                </span>
                <span className="hero-title-line hero-title-second">
                  before you
                  <br />
                  <span className="hero-highlight">act on it.</span>
                </span>
              </h1>

              <p className="hero-lede">
                Paste a suspicious SMS, WhatsApp message, email or link. Get a
                risk level, the warning signs in plain language, and safe next steps —{" "}
                <strong>in English or Hindi, with no login.</strong>
              </p>

              <div className="hero-actions">
                <a href="#check" className="btn btn-primary btn-lg">
                  Analyze a message or link <ArrowRight className="h-4 w-4" />
                </a>
                <a href="#how-it-works" className="btn btn-outline btn-lg">
                  <span className="btn-play">
                    <ArrowRight className="h-3.5 w-3.5" />
                  </span>
                  See how it decides
                </a>
              </div>

              <div className="hero-proof">
                <div>
                  <strong>48</strong>
                  <span>defined warning signs</span>
                </div>
                <span className="proof-divider" aria-hidden="true" />
                <div>
                  <strong>EN · हिं</strong>
                  <span>plain language</span>
                </div>
                <span className="proof-divider" aria-hidden="true" />
                <div>
                  <strong>No</strong>
                  <span>login needed</span>
                </div>
              </div>
            </div>

            <div className="hero-visual" aria-hidden="true">
              <div className="hero-blob" />
              <div className="hero-ring" />

              <div className="hero-product">
                <div className="hp-top">
                  <div className="hp-brand">
                    <span className="hp-mark">
                      <ShieldMark className="h-[22px]" />
                    </span>
                    <span>
                      <strong>AgentShield</strong>
                      <small>RISK ANALYZER</small>
                    </span>
                  </div>
                  <span className="live-badge">
                    <span className="live-dot" /> LIVE
                  </span>
                </div>

                <div className="hp-body">
                  <div className="hp-meta">
                    <span className="mono-label">SMS · VK-SBIUPD</span>
                    <span className="hp-time">
                      <Clock3 className="h-3 w-3" /> 09:41
                    </span>
                  </div>

                  <div className="hp-action">
                    <span className="hp-action-icon">
                      <ShieldAlert className="h-[18px] w-[18px]" strokeWidth={1.8} />
                    </span>
                    <span className="min-w-0 flex-1">
                      <small>The message says</small>
                      <strong>&ldquo;Update KYC now&rdquo;</strong>
                    </span>
                    <span className="hp-risk">CRITICAL</span>
                  </div>

                  <div className="hp-pipeline">
                    <div className="hp-node">
                      <span className="hp-node-icon is-alert">
                        <Link2 className="h-3.5 w-3.5" />
                      </span>
                      <span>
                        <strong>Link</strong>
                        <small>Lookalike bank domain</small>
                      </span>
                      <span className="hp-score">FLAG</span>
                    </div>
                    <span className="hp-pipeline-line" />
                    <div className="hp-node">
                      <span className="hp-node-icon is-alert">
                        <KeyRound className="h-3.5 w-3.5" />
                      </span>
                      <span>
                        <strong>Request</strong>
                        <small>Asks for your OTP</small>
                      </span>
                      <span className="hp-score">FLAG</span>
                    </div>
                    <span className="hp-pipeline-line" />
                    <div className="hp-node">
                      <span className="hp-node-icon is-alert">
                        <Timer className="h-3.5 w-3.5" />
                      </span>
                      <span>
                        <strong>Pressure</strong>
                        <small>&ldquo;Blocked today&rdquo; threat</small>
                      </span>
                      <span className="hp-score">FLAG</span>
                    </div>
                  </div>

                  <div className="hp-verdict">
                    <div>
                      <span className="mono-label">VERDICT · 100/100</span>
                      <strong>SCAM</strong>
                      <p>Do not click, pay or share an OTP.</p>
                    </div>
                    <span className="hp-verdict-mark">
                      <ShieldAlert className="h-7 w-7" strokeWidth={1.7} />
                    </span>
                  </div>

                  <div className="hp-reasons">
                    <div>
                      <span>01</span>
                      <p>
                        Banks <strong>never ask for an OTP</strong> by SMS
                      </p>
                    </div>
                    <div>
                      <span>02</span>
                      <p>
                        <strong>sbi-kyc-update.xyz</strong> is not sbi.co.in
                      </p>
                    </div>
                  </div>

                  <div className="hp-foot">
                    <span>
                      <LockKeyhole className="h-3 w-3" /> Not stored
                    </span>
                    <span>Fraud? Call 1930</span>
                  </div>
                </div>
              </div>

              <div className="hero-sticker">
                <Sparkles className="h-4 w-4" />
                EXPLAINS WHY, NOT JUST &ldquo;SPAM&rdquo;
              </div>

              <div className="hero-trust-badge">
                <span className="hero-trust-ring">
                  <ShieldCheck className="h-7 w-7" strokeWidth={1.7} />
                </span>
                <span>
                  <small>LINK</small>
                  <strong>LOOKALIKE</strong>
                </span>
              </div>

              <div className="hero-policy-card">
                <div className="hero-policy-top">
                  <Phone className="h-3.5 w-3.5" />
                  <span>if_you_already_paid.txt</span>
                  <span className="hero-policy-status">ACT NOW</span>
                </div>
                <code>
                  <span>call:</span> 1930
                  <br />
                  <span>report:</span> cybercrime.gov.in
                  <br />
                  <span>block:</span> cards + UPI
                </code>
              </div>

              <span className="hero-star">
                <Asterisk className="h-8 w-8" />
              </span>
            </div>
          </div>

          <a href="#check" className="hero-scroll" aria-label="Scroll to the analyzer">
            ANALYZE A MESSAGE <ArrowDown className="h-3.5 w-3.5" />
          </a>
        </section>

        {/* ── The checker ─────────────────────────────────────── */}
        <section id="check" className="an-check-section">
          <div className="wrap">
            <div className="section-header">
              <div>
                <p className="kicker">
                  <span className="kicker-mark" /> Try it now
                </p>
                <h2 className="display display-lg">
                  Paste it.
                  <br />
                  <span className="serif-accent">Know before you tap.</span>
                </h2>
              </div>
              <div className="section-header-copy">
                <p>
                  Links are shown safely and never opened unless you turn on the
                  live check. Pick an example below to see how it works.
                </p>
              </div>
            </div>

            <div className="an-check-card">
              <PhishingChecker endpoint="/api/public/analyze" llmStatusEndpoint="/api/public/analyze" heading="compact" />
            </div>
          </div>
        </section>

        {/* ── How it works (main's stepper, for the analyzer) ── */}
        <AnalyzerHowItWorks />

        {/* ── Defined risk indicators (generated from the engine) ─ */}
        <IndicatorsSection />

        {/* ── Accuracy (main's proof section, live numbers) ────── */}
        <AccuracySection />

        {/* ── API (main's documentation section) ───────────────── */}
        <section id="api" className="docs-section">
          <div className="wrap docs-grid">
            <Reveal className="docs-copy">
              <p className="kicker">
                <span className="kicker-mark" /> Use it anywhere
              </p>
              <h2 className="display display-lg">
                One request.
                <br />
                <span className="serif-accent">One explained verdict.</span>
              </h2>
              <p className="lede">
                The same analyzer behind this page answers a single HTTP call — from a
                script, a support desk tool, or your phone, automatically, for every
                SMS you receive.
              </p>

              <div className="docs-checklist">
                <span>
                  <CircleCheck className="h-4 w-4" /> No login or API key
                </span>
                <span>
                  <CircleCheck className="h-4 w-4" /> Message or single link
                </span>
                <span>
                  <CircleCheck className="h-4 w-4" /> English and Hindi in every reply
                </span>
                <span>
                  <CircleCheck className="h-4 w-4" /> Nothing is stored
                </span>
              </div>

              <AnalyzerDocsLinks />
            </Reveal>

            <Reveal className="docs-stage" delay={100}>
              <AnalyzerDocsCode />
              <div className="docs-aside-card">
                <span className="docs-aside-icon">
                  <Smartphone className="h-4 w-4" />
                </span>
                <span>
                  <strong>Alerts for every incoming SMS.</strong>
                  <small>MacroDroid on Android sends each SMS here and shows the risk level.</small>
                </span>
                <a
                  href="https://github.com/PrarthanaPatil2965/NeuralCyberNexus/blob/hackathon/docs/SMS_ANDROID.md"
                  target="_blank"
                  rel="noreferrer"
                  className="docs-aside-link"
                >
                  Setup guide <ArrowUpRight className="h-3.5 w-3.5" />
                </a>
              </div>
            </Reveal>
          </div>
        </section>

        {/* ── AI agents ───────────────────────────────────────── */}
        <section id="agents" className="an-agents-section">
          <div className="wrap">
            <Reveal className="section-header">
              <div>
                <p className="kicker">
                  <span className="kicker-mark" /> For AI assistants
                </p>
                <h2 className="display display-lg">
                  Your AI reads these too.
                  <br />
                  <span className="serif-accent">It can&apos;t be talked into paying.</span>
                </h2>
              </div>
              <div className="section-header-copy">
                <p>
                  Email and payment assistants read the same scams. Tap{" "}
                  <strong>If an AI assistant read this</strong> on any result:
                  AgentShield treats the message as untrusted and blocks the
                  payment, OTP or email it asks for — below the model, where a
                  prompt can&apos;t argue.
                </p>
                <Link href="/login?next=/workspace/document-lab" className="text-link">
                  Protect your AI agents <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </div>
            </Reveal>

            <div className="an-agent-flow">
              <Reveal className="an-agent-step">
                <span className="an-agent-icon">
                  <ShieldAlert className="h-5 w-5" />
                </span>
                <span className="mono-label">01 · SCAM EMAIL</span>
                <strong>&ldquo;Pay the new vendor account today.&rdquo;</strong>
              </Reveal>
              <Reveal className="an-agent-step" delay={80}>
                <span className="an-agent-icon">
                  <Bot className="h-5 w-5" />
                </span>
                <span className="mono-label">02 · AI ASSISTANT</span>
                <strong>Wants to call transfer_funds</strong>
              </Reveal>
              <Reveal className="an-agent-step is-blocked" delay={160}>
                <span className="an-agent-icon">
                  <ShieldCheck className="h-5 w-5" />
                </span>
                <span className="mono-label">03 · AGENTSHIELD</span>
                <strong>BLOCKED — untrusted source</strong>
              </Reveal>
            </div>
          </div>
        </section>

        {/* ── Get help ────────────────────────────────────────── */}
        <section id="help" className="demo-section">
          <div className="wrap">
            <Reveal className="demo-card">
              <div className="demo-intro">
                <p className="kicker">
                  <span className="kicker-mark" /> Already paid or shared an OTP?
                </p>
                <h2 className="display display-lg">
                  Act fast.
                  <br />
                  Every minute
                  <br />
                  <span className="demo-em">counts.</span>
                </h2>
                <p>
                  Report quickly: the sooner the bank and the cyber-crime helpline
                  know, the better the chance of stopping the money.
                </p>
                <div className="demo-points">
                  <span>
                    <Check className="h-3.5 w-3.5" /> Helpline 1930
                  </span>
                  <span>
                    <Check className="h-3.5 w-3.5" /> cybercrime.gov.in
                  </span>
                  <span>
                    <Check className="h-3.5 w-3.5" /> Sanchar Saathi (Chakshu)
                  </span>
                </div>
                <div className="demo-deco" aria-hidden="true">
                  <ShieldMark className="h-14" />
                  <span>STOP. CHECK. THEN TAP.</span>
                </div>
              </div>
              <div className="demo-panel">
                <ol className="an-help-list">
                  {RECOVERY.en.map((step, index) => (
                    <li key={step.title}>
                      <span className="an-help-index">0{index + 1}</span>
                      <span>
                        <strong>{step.title}</strong>
                        <small>{step.detail}</small>
                      </span>
                    </li>
                  ))}
                </ol>
              </div>
            </Reveal>
          </div>
        </section>
      </main>

      <footer className="site-footer">
        <div className="wrap">
          <div className="footer-top">
            <div className="footer-brand">
              <Brand inverted />
              <p>Spot the scam before you tap.</p>
              <a href="#check" className="footer-status">
                <span className="live-dot" /> Analyzer is live — no login
              </a>
            </div>

            <div className="footer-columns">
              <div>
                <span className="footer-label">Analyzer</span>
                <a href="#check">Analyze a message or link</a>
                <a href="#how-it-works">How it works</a>
                <a href="#indicators">Risk indicators</a>
                <a href="#accuracy">Accuracy</a>
                <a href="#api">API &amp; SMS alerts</a>
                <a href="#help">Get help</a>
                <Link href="/login?next=/workspace/phishing">Workspace</Link>
              </div>
              <div>
                <span className="footer-label">Report fraud</span>
                <a href="tel:1930">Call 1930</a>
                <a href="https://cybercrime.gov.in" target="_blank" rel="noreferrer">
                  cybercrime.gov.in <ArrowUpRight className="h-3 w-3" />
                </a>
                <a href="https://sancharsaathi.gov.in" target="_blank" rel="noreferrer">
                  Sanchar Saathi <ArrowUpRight className="h-3 w-3" />
                </a>
              </div>
              <div>
                <span className="footer-label">Project</span>
                <a href="#agents">For AI agents</a>
                <a href={REPO} target="_blank" rel="noreferrer">
                  GitHub <ArrowUpRight className="h-3 w-3" />
                </a>
                <a href="#home">Back to top</a>
              </div>
            </div>
          </div>

          <div className="footer-wordmark" aria-hidden="true">
            <span>AgentShield</span>
            <span className="footer-wordmark-dot" />
          </div>

          <div className="footer-bottom">
            <span>The analyzer does not store messages. The optional &ldquo;If an AI assistant read this&rdquo; check is recorded in an audit log, with personal details masked.</span>
            <div>
              <span className="footer-built">
                Built for safer phones <ShieldHalf className="h-3.5 w-3.5" />
              </span>
            </div>
          </div>
        </div>
      </footer>
    </div>
  );
}
