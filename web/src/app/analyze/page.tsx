import type { Metadata, Viewport } from "next";
import Image from "next/image";
import Link from "next/link";
import { PhishingChecker } from "@/components/phishing/phishing-checker";
import "../phishing-checker.css";
import "./analyze.css";

export const metadata: Metadata = {
  title: "Scam & phishing checker",
  description:
    "Paste a suspicious SMS, WhatsApp message, email or link. Get a clear verdict, the top reasons and safe next steps, in English or Hindi. No login needed.",
};

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
};

export default function AnalyzePage() {
  return (
    <div className="an-shell">
      <nav className="an-nav" aria-label="Site">
        <Link href="/analyze" className="an-brand">
          <Image src="/shield.svg" alt="" width={22} height={22} />
          <span>AgentShield</span>
        </Link>
        <Link href="/login?next=/workspace/document-lab" className="an-nav-link">
          Protect AI agents
        </Link>
      </nav>
      <main className="an-main">
        <PhishingChecker endpoint="/api/public/analyze" heading="page" />
      </main>
      <footer className="an-foot">
        <p>
          Cyber fraud in India: call <strong>1930</strong> or report at <strong>cybercrime.gov.in</strong>. Report fraud
          calls and SMS on <strong>Sanchar Saathi (Chakshu)</strong>.
        </p>
        <p>Messages are analysed to produce the result and are not stored by this checker.</p>
      </footer>
    </div>
  );
}
