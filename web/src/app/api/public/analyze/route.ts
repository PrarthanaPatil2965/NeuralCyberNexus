import { NextResponse } from "next/server";
import { clientIp, csrfFailure } from "@/app/api/_lib/proxy-auth";
import {
  MAX_MESSAGE_CHARS,
  MAX_URL_CHARS,
  TOO_LONG,
  analyzeOnGateway,
  contentTypeOf,
  llmStatusOnGateway,
  rateLimited,
  readCappedBody,
} from "@/app/api/public/_lib/check";

export const runtime = "nodejs";

/**
 * Public, no-login phishing check for the /analyze page.
 *
 * Forwards to the gateway's /v1/phishing/analyze with the server-held key
 * (never sent to the browser), so it is deliberately narrow:
 *  - same-origin only (CSRF check),
 *  - one fixed upstream route, a rebuilt body with only known fields,
 *  - 12,000-character message / 2,048-character URL cap,
 *  - per-IP sliding-window rate limit (IP from X-Forwarded-For only when
 *    ASG_TRUST_PROXY_HEADERS=1; otherwise one shared bucket),
 *  - live redirect / domain-age checks get a smaller budget.
 */
function fail(detail: string, status: number, headers?: Record<string, string>) {
  return NextResponse.json({ detail }, { status, headers: { "Cache-Control": "no-store", ...headers } });
}

export async function POST(request: Request) {
  const csrf = csrfFailure(request);
  if (csrf) return csrf;
  if (contentTypeOf(request) !== "application/json") return fail("Send the message as JSON.", 415);

  const raw = await readCappedBody(request);
  if (raw === null) return fail(TOO_LONG, 413);

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return fail("The request could not be read.", 400);
  }
  if (!parsed || typeof parsed !== "object") return fail("The request could not be read.", 400);
  const input = parsed as Record<string, unknown>;
  const message = typeof input.message === "string" ? input.message : "";
  const url = typeof input.url === "string" ? input.url : "";
  if (!message.trim() && !url.trim()) return fail("Paste a message or a link to check.", 400);
  if (message.length > MAX_MESSAGE_CHARS) return fail(TOO_LONG, 413);
  if (url.length > MAX_URL_CHARS) return fail("That link is too long. Paste up to 2,048 characters.", 413);
  const live = input.check_redirects === true;

  // A live check makes outbound requests, so it costs more of the budget.
  const wait = rateLimited(`analyze:${clientIp(request)}`, live ? 3 : 1);
  if (wait) {
    return fail(`Too many checks from this connection. Try again in ${wait} seconds.`, 429, {
      "Retry-After": String(wait),
    });
  }

  const body: { message?: string; url?: string; check_redirects: boolean; llm_consent?: true } = {
    check_redirects: live,
  };
  // Only an explicit opt-in from the user may let the gateway call an external LLM.
  if (input.llm_consent === true) body.llm_consent = true;
  if (message.trim()) body.message = message;
  if (url.trim()) body.url = url;

  const result = await analyzeOnGateway(body);
  if (!result.ok) return fail(result.detail, 502);
  return new NextResponse(result.text, {
    status: result.status,
    headers: { "Content-Type": result.contentType, "Cache-Control": "no-store" },
  });
}

/**
 * Whether the optional LLM second opinion is configured on the gateway, so
 * the page can ask for consent first. Fails closed: "unavailable".
 */
export async function GET() {
  const status = await llmStatusOnGateway();
  return NextResponse.json(status, { headers: { "Cache-Control": "no-store" } });
}
