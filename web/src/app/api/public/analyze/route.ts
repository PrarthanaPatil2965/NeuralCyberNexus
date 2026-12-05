import { NextResponse } from "next/server";
import { API_KEY, GATEWAY, clientIp, csrfFailure } from "@/app/api/_lib/proxy-auth";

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
const MAX_MESSAGE_CHARS = 12_000;
const MAX_URL_CHARS = 2_048;
const MAX_BODY_BYTES = 64 * 1024;
const WINDOW_MS = 60_000;

function limitPerMinute(): number {
  const value = Number(process.env.ASG_PUBLIC_ANALYZE_PER_MIN || "");
  return Number.isFinite(value) && value > 0 ? Math.floor(value) : 20;
}

const hits = new Map<string, number[]>();

/** Returns seconds to wait, or 0 if the request may proceed. */
function rateLimited(bucket: string, cost = 1, now = Date.now()): number {
  const limit = limitPerMinute();
  const recent = (hits.get(bucket) ?? []).filter((t) => now - t < WINDOW_MS);
  if (recent.length + cost > limit) {
    hits.set(bucket, recent);
    return Math.max(1, Math.ceil((WINDOW_MS - (now - recent[0])) / 1000));
  }
  for (let i = 0; i < cost; i += 1) recent.push(now);
  hits.set(bucket, recent);
  if (hits.size > 10_000) {
    for (const [key, times] of hits) {
      if (!times.some((t) => now - t < WINDOW_MS)) hits.delete(key);
    }
  }
  return 0;
}

function fail(detail: string, status: number, headers?: Record<string, string>) {
  return NextResponse.json({ detail }, { status, headers: { "Cache-Control": "no-store", ...headers } });
}

export async function POST(request: Request) {
  const csrf = csrfFailure(request);
  if (csrf) return csrf;
  const contentType = (request.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
  if (contentType !== "application/json") return fail("Send the message as JSON.", 415);

  const declared = Number(request.headers.get("content-length") || "0");
  if (declared > MAX_BODY_BYTES) return fail("That message is too long. Paste up to 12,000 characters.", 413);
  const raw = await request.text();
  if (raw.length > MAX_BODY_BYTES) return fail("That message is too long. Paste up to 12,000 characters.", 413);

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
  if (message.length > MAX_MESSAGE_CHARS) return fail("That message is too long. Paste up to 12,000 characters.", 413);
  if (url.length > MAX_URL_CHARS) return fail("That link is too long. Paste up to 2,048 characters.", 413);
  const live = input.check_redirects === true;

  // A live check makes outbound requests, so it costs more of the budget.
  const wait = rateLimited(`analyze:${clientIp(request)}`, live ? 3 : 1);
  if (wait) {
    return fail(`Too many checks from this connection. Try again in ${wait} seconds.`, 429, {
      "Retry-After": String(wait),
    });
  }

  const body: Record<string, unknown> = { check_redirects: live };
  if (message.trim()) body.message = message;
  if (url.trim()) body.url = url;

  try {
    const response = await fetch(`${GATEWAY}/v1/phishing/analyze`, {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        ...(API_KEY ? { "X-API-Key": API_KEY } : {}),
      },
      body: JSON.stringify(body),
      cache: "no-store",
      signal: AbortSignal.timeout(20_000),
    });
    const text = await response.text();
    return new NextResponse(text, {
      status: response.status,
      headers: {
        "Content-Type": response.headers.get("content-type") || "application/json",
        "Cache-Control": "no-store",
      },
    });
  } catch (error) {
    const timedOut = error instanceof DOMException && error.name === "TimeoutError";
    return fail(
      timedOut
        ? "The checker took too long to answer. Try again, or turn off the live link check."
        : "The checker is not reachable right now. Please try again in a minute.",
      502,
    );
  }
}
