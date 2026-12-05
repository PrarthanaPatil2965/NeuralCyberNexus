/**
 * Client address for rate limiting, without trusting client-controlled
 * headers.
 *
 * X-Forwarded-For is a list each proxy appends to: `client, proxy1, proxy2`.
 * Everything left of what OUR proxies appended can be forged by the client.
 * So the address is read from the right: with N trusted proxy hops in front
 * of this server, the client is the N-th entry from the end. Railway, Render
 * and the compose stack each put exactly one proxy in front (N = 1).
 *
 * Headers are ignored entirely unless the operator says a trusted proxy is
 * in front (ASG_TRUST_PROXY_HEADERS=1); then every request shares one
 * "global" bucket. The RFC 7239 `Forwarded` header is not used: the
 * supported hosts set X-Forwarded-For.
 *
 * Pure (no imports) so it can be unit-tested with `node --test`.
 */
export interface ClientIpOptions {
  trustProxyHeaders: boolean;
  trustedHops: number;
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6 = /^[0-9a-f:]{2,39}$/i;

/** A syntactically valid IPv4/IPv6 literal (port and brackets stripped), else null. */
export function normalizeIp(raw: string): string | null {
  let value = raw.trim();
  if (!value) return null;
  const bracketed = value.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (bracketed) value = bracketed[1];
  else if (/^[\d.]+:\d+$/.test(value)) value = value.slice(0, value.lastIndexOf(":"));
  if (value.toLowerCase().startsWith("::ffff:") && IPV4.test(value.slice(7))) value = value.slice(7);
  if (IPV4.test(value)) return value;
  if (IPV6.test(value) && value.includes(":")) return value.toLowerCase();
  return null;
}

export function optionsFromEnv(env: Record<string, string | undefined>): ClientIpOptions {
  const hops = Number(env.ASG_TRUSTED_PROXY_HOPS || "1");
  return {
    trustProxyHeaders: env.ASG_TRUST_PROXY_HEADERS === "1",
    trustedHops: Number.isInteger(hops) && hops >= 1 && hops <= 5 ? hops : 1,
  };
}

/** The rate-limit bucket key for a request's headers. */
export function clientIpFromHeaders(
  getHeader: (name: string) => string | null,
  options: ClientIpOptions,
): string {
  if (!options.trustProxyHeaders) return "global";
  const forwarded = getHeader("x-forwarded-for");
  if (!forwarded) return "global";
  const entries = forwarded.split(",").map((part) => part.trim()).filter(Boolean);
  if (entries.length < options.trustedHops) return "global";
  const candidate = entries[entries.length - options.trustedHops];
  return normalizeIp(candidate) ?? "global";
}
