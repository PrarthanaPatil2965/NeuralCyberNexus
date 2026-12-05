import { API_KEY, GATEWAY } from "@/app/api/_lib/proxy-auth";

/**
 * Shared by the public, no-login checkers (/api/public/analyze for the web
 * page, /api/public/sms for phone automations). Both forward to one fixed
 * gateway route with the server-held key and share one per-IP budget.
 */
export const MAX_MESSAGE_CHARS = 12_000;
export const MAX_URL_CHARS = 2_048;
export const MAX_BODY_BYTES = 64 * 1024;
const WINDOW_MS = 60_000;

export const TOO_LONG = "That message is too long. Paste up to 12,000 characters.";

function limitPerMinute(): number {
  const value = Number(process.env.ASG_PUBLIC_ANALYZE_PER_MIN || "");
  return Number.isFinite(value) && value > 0 ? Math.floor(value) : 20;
}

const hits = new Map<string, number[]>();

/** Returns seconds to wait, or 0 if the request may proceed. */
export function rateLimited(bucket: string, cost = 1, now = Date.now()): number {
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

/** Reads the body with the size cap; null means too large. */
export async function readCappedBody(request: Request): Promise<string | null> {
  const declared = Number(request.headers.get("content-length") || "0");
  if (declared > MAX_BODY_BYTES) return null;
  const raw = await request.text();
  return raw.length > MAX_BODY_BYTES ? null : raw;
}

export function contentTypeOf(request: Request): string {
  return (request.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
}

export type GatewayResult =
  | { ok: true; status: number; text: string; contentType: string }
  | { ok: false; detail: string };

/** Forwards a rebuilt body (known fields only) to /v1/phishing/analyze. */
export async function analyzeOnGateway(body: {
  message?: string;
  url?: string;
  check_redirects: boolean;
}): Promise<GatewayResult> {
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
    return {
      ok: true,
      status: response.status,
      text: await response.text(),
      contentType: response.headers.get("content-type") || "application/json",
    };
  } catch (error) {
    const timedOut = error instanceof DOMException && error.name === "TimeoutError";
    return {
      ok: false,
      detail: timedOut
        ? "The checker took too long to answer. Try again, or turn off the live link check."
        : "The checker is not reachable right now. Please try again in a minute.",
    };
  }
}
