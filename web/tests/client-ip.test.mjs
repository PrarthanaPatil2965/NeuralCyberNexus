// Run: npm test  (node --test; Node >= 22.6 strips TypeScript types natively)
import assert from "node:assert/strict";
import test from "node:test";
import { clientIpFromHeaders, normalizeIp, optionsFromEnv } from "../src/lib/client-ip.ts";

const headers = (xff) => (name) => (name === "x-forwarded-for" ? xff : null);
const trusted = { trustProxyHeaders: true, trustedHops: 1 };

test("untrusted mode ignores X-Forwarded-For entirely", () => {
  const opts = optionsFromEnv({});
  assert.equal(opts.trustProxyHeaders, false);
  assert.equal(clientIpFromHeaders(headers("203.0.113.9"), opts), "global");
});

test("trusted mode takes the entry our proxy appended (right-most)", () => {
  assert.equal(clientIpFromHeaders(headers("203.0.113.9"), trusted), "203.0.113.9");
});

test("a client cannot spoof its bucket by prepending addresses", () => {
  // Client sent "X-Forwarded-For: 1.2.3.4"; the proxy appended the real peer.
  assert.equal(clientIpFromHeaders(headers("1.2.3.4, 198.51.100.7"), trusted), "198.51.100.7");
  assert.equal(clientIpFromHeaders(headers("1.1.1.1, 2.2.2.2, 198.51.100.7"), trusted), "198.51.100.7");
});

test("two trusted hops read the second entry from the right", () => {
  const two = { trustProxyHeaders: true, trustedHops: 2 };
  assert.equal(clientIpFromHeaders(headers("1.2.3.4, 198.51.100.7, 10.0.0.2"), two), "198.51.100.7");
  assert.equal(clientIpFromHeaders(headers("10.0.0.2"), two), "global"); // too few entries
});

test("missing, empty or malformed values fall back to the shared bucket", () => {
  assert.equal(clientIpFromHeaders(headers(null), trusted), "global");
  assert.equal(clientIpFromHeaders(headers(" , "), trusted), "global");
  assert.equal(clientIpFromHeaders(headers("1.2.3.4, not-an-ip"), trusted), "global");
  assert.equal(clientIpFromHeaders(headers("1.2.3.4, 999.1.1.1"), trusted), "global");
});

test("addresses are normalised so one client maps to one bucket", () => {
  assert.equal(normalizeIp("203.0.113.9:51234"), "203.0.113.9");
  assert.equal(normalizeIp("::ffff:203.0.113.9"), "203.0.113.9");
  assert.equal(normalizeIp("[2001:DB8::1]:443"), "2001:db8::1");
  assert.equal(normalizeIp("2001:db8::1"), "2001:db8::1");
  assert.equal(normalizeIp("evil.example"), null);
});

test("hop count from env is bounded", () => {
  assert.equal(optionsFromEnv({ ASG_TRUST_PROXY_HEADERS: "1", ASG_TRUSTED_PROXY_HOPS: "2" }).trustedHops, 2);
  assert.equal(optionsFromEnv({ ASG_TRUST_PROXY_HEADERS: "1", ASG_TRUSTED_PROXY_HOPS: "0" }).trustedHops, 1);
  assert.equal(optionsFromEnv({ ASG_TRUST_PROXY_HEADERS: "1", ASG_TRUSTED_PROXY_HOPS: "x" }).trustedHops, 1);
  assert.equal(optionsFromEnv({ ASG_TRUST_PROXY_HEADERS: "true" }).trustProxyHeaders, false);
});
