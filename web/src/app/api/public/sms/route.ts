import { NextResponse } from "next/server";
import { clientIp, csrfFailure, expectedOrigin } from "@/app/api/_lib/proxy-auth";
import { UI, type Lang } from "@/components/phishing/ui-text";
import {
  MAX_MESSAGE_CHARS,
  TOO_LONG,
  analyzeOnGateway,
  contentTypeOf,
  rateLimited,
  readCappedBody,
} from "@/app/api/public/_lib/check";

export const runtime = "nodejs";

/**
 * Phone-friendly checker for SMS automations (e.g. MacroDroid on Android).
 *
 *   POST /api/public/sms[?lang=hi]
 *   Content-Type: text/plain
 *   Origin: <this site's origin>
 *   <the raw SMS text as the body>
 *
 * The body is the message itself, so quotes and line breaks in an SMS need
 * no JSON escaping. The reply is one short plain-text line for a
 * notification, starting with the level in capitals (LOW / MEDIUM / HIGH /
 * CRITICAL, always English) so an automation can branch on it:
 *
 *   🚨 CRITICAL 100/100 · UPI refund / collect scam · <summary>
 *
 * Same limits as /api/public/analyze (CSRF origin check, size cap, shared
 * per-IP budget). No live link checks: those make outbound requests and are
 * not wanted for every incoming SMS. Nothing is stored.
 */
const ICON: Record<string, string> = { low: "✅", medium: "⚠️", high: "🚩", critical: "🚨" };

function text(body: string, status = 200, headers?: Record<string, string>) {
  return new NextResponse(body, {
    status,
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store", ...headers },
  });
}

type Verdict = {
  risk_level?: string;
  risk_score?: number;
  scam_type?: string;
  summary?: string;
  summary_hi?: string;
  headline?: string;
  headline_hi?: string;
};

function formatVerdict(verdict: Verdict, lang: Lang): string {
  const level = String(verdict.risk_level || "unknown").toLowerCase();
  const ui = UI[lang];
  const parts = [`${ICON[level] ?? "❔"} ${level.toUpperCase()} ${Number(verdict.risk_score ?? 0)}/100`];
  const scamTypes = ui.scamTypes as Record<string, string>;
  if (verdict.scam_type && verdict.scam_type !== "none") {
    parts.push(scamTypes[verdict.scam_type] ?? verdict.scam_type);
  }
  const summary = lang === "hi" ? verdict.summary_hi || verdict.summary : verdict.summary;
  const headline = lang === "hi" ? verdict.headline_hi || verdict.headline : verdict.headline;
  parts.push(summary || headline || (ui.levels as Record<string, string>)[level] || "");
  return parts.filter(Boolean).join(" · ");
}

export async function POST(request: Request) {
  const csrf = csrfFailure(request);
  if (csrf) return text(`ERROR: add the header Origin: ${expectedOrigin(request)}`, 403);
  if (contentTypeOf(request) !== "text/plain") {
    return text("ERROR: send the SMS as the body with Content-Type: text/plain", 415);
  }

  const raw = await readCappedBody(request);
  if (raw === null) return text(`ERROR: ${TOO_LONG}`, 413);
  const message = raw.trim();
  if (!message) return text("ERROR: the message was empty", 400);
  if (message.length > MAX_MESSAGE_CHARS) return text(`ERROR: ${TOO_LONG}`, 413);

  const wait = rateLimited(`analyze:${clientIp(request)}`, 1);
  if (wait) return text(`ERROR: too many checks. Try again in ${wait} seconds.`, 429, { "Retry-After": String(wait) });

  const lang: Lang = new URL(request.url).searchParams.get("lang") === "hi" ? "hi" : "en";
  const result = await analyzeOnGateway({ message, check_redirects: false });
  if (!result.ok) return text(`ERROR: ${result.detail}`, 502);
  let verdict: Verdict & { detail?: unknown };
  try {
    verdict = JSON.parse(result.text);
  } catch {
    return text("ERROR: the checker sent an unreadable reply", 502);
  }
  if (result.status !== 200) {
    const detail = typeof verdict.detail === "string" ? verdict.detail : `status ${result.status}`;
    return text(`ERROR: ${detail}`, result.status >= 500 ? 502 : result.status);
  }
  return text(formatVerdict(verdict, lang));
}
