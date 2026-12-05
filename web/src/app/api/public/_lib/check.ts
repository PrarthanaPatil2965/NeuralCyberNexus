import { API_KEY, GATEWAY } from "@/app/api/_lib/proxy-auth";
import { createSlidingWindowLimiter } from "@/lib/sliding-window";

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

// Per-process budget: the web service runs as a single instance (see
// src/lib/sliding-window.ts for what changes with several instances).
const limiter = createSlidingWindowLimiter(limitPerMinute, WINDOW_MS);

/** Returns seconds to wait, or 0 if the request may proceed. */
export function rateLimited(bucket: string, cost = 1, now = Date.now()): number {
  return limiter.take(bucket, cost, now);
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

export interface LlmDemo {
  id: string;
  label: string;
  label_hi: string;
}

export interface LlmStatus {
  /** Operator enabled it and a key is set: the fictional demos can be sent. */
  available: boolean;
  /** Operator also declared a paid tier: a user's own text may be sent on opt-in. */
  user_text_allowed: boolean;
  provider: string | null;
  provider_name: string | null;
  data_shared: string | null;
  demos: LlmDemo[];
  requires_consent: boolean;
}

const LLM_UNAVAILABLE: LlmStatus = {
  available: false,
  user_text_allowed: false,
  provider: null,
  provider_name: null,
  data_shared: null,
  demos: [],
  requires_consent: true,
};

function isDemo(value: unknown): value is LlmDemo {
  if (!value || typeof value !== "object") return false;
  const item = value as Record<string, unknown>;
  return typeof item.id === "string" && typeof item.label === "string" && typeof item.label_hi === "string";
}

/** The gateway's optional-LLM status; any failure reads as unavailable. */
export async function llmStatusOnGateway(): Promise<LlmStatus> {
  if (!GATEWAY) return LLM_UNAVAILABLE;
  try {
    const response = await fetch(`${GATEWAY}/v1/phishing/llm-status`, {
      headers: { Accept: "application/json", ...(API_KEY ? { "X-API-Key": API_KEY } : {}) },
      cache: "no-store",
      signal: AbortSignal.timeout(5_000),
    });
    if (!response.ok) return LLM_UNAVAILABLE;
    const data = (await response.json()) as Partial<LlmStatus>;
    const available = data.available === true;
    return {
      available,
      user_text_allowed: available && data.user_text_allowed === true,
      provider: typeof data.provider === "string" ? data.provider : null,
      provider_name: typeof data.provider_name === "string" ? data.provider_name : null,
      data_shared: typeof data.data_shared === "string" ? data.data_shared : null,
      demos: available && Array.isArray(data.demos) ? data.demos.filter(isDemo).slice(0, 8) : [],
      requires_consent: true,
    };
  } catch {
    return LLM_UNAVAILABLE;
  }
}

/** Forwards a rebuilt body (known fields only) to /v1/phishing/analyze. */
export async function analyzeOnGateway(body: {
  message?: string;
  url?: string;
  check_redirects: boolean;
  llm_consent?: true;
  second_opinion_demo?: string;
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
