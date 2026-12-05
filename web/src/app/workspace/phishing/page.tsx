import type { Metadata } from "next";
import { PhishingAnalyzerClient } from "@/components/workspace/phishing-analyzer-client";

export const metadata: Metadata = {
  title: "Phishing Message & Link Risk Analyzer",
  description:
    "Analyze suspicious messages and URLs with transparent phishing risk, highlighted warning signs, and safe next steps.",
};

export default function PhishingPage() {
  return <PhishingAnalyzerClient />;
}
