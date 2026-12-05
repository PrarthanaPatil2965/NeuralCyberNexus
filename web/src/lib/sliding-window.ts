/**
 * In-memory sliding-window limiter. Scope is ONE server process: the web
 * service runs as a single instance on Railway, Render and in compose, so
 * this is the whole budget. Running several web instances would multiply
 * it; that would need a shared store (e.g. Redis) or an edge limiter.
 *
 * Pure (no imports) so it can be unit-tested with `node --test`.
 */
export interface SlidingWindowLimiter {
  /** Seconds to wait, or 0 if `cost` more hits fit in the window. */
  take(bucket: string, cost?: number, now?: number): number;
}

export function createSlidingWindowLimiter(
  limitPerWindow: () => number,
  windowMs = 60_000,
  maxBuckets = 10_000,
): SlidingWindowLimiter {
  const hits = new Map<string, number[]>();
  return {
    take(bucket, cost = 1, now = Date.now()) {
      const limit = limitPerWindow();
      const recent = (hits.get(bucket) ?? []).filter((t) => now - t < windowMs);
      if (cost > limit) {
        hits.set(bucket, recent);
        return Math.ceil(windowMs / 1000);
      }
      if (recent.length + cost > limit) {
        hits.set(bucket, recent);
        // Wait until enough of the oldest hits leave the window.
        const freeAt = recent[recent.length + cost - limit - 1];
        return Math.max(1, Math.ceil((windowMs - (now - freeAt)) / 1000));
      }
      for (let i = 0; i < cost; i += 1) recent.push(now);
      hits.set(bucket, recent);
      if (hits.size > maxBuckets) {
        for (const [key, times] of hits) {
          if (!times.some((t) => now - t < windowMs)) hits.delete(key);
        }
      }
      return 0;
    },
  };
}
