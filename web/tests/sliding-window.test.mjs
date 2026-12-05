import assert from "node:assert/strict";
import test from "node:test";
import { createSlidingWindowLimiter } from "../src/lib/sliding-window.ts";

const T0 = 1_000_000;

test("exactly the limit is allowed; one more is refused", () => {
  const limiter = createSlidingWindowLimiter(() => 3);
  assert.equal(limiter.take("a", 1, T0), 0);
  assert.equal(limiter.take("a", 1, T0 + 1), 0);
  assert.equal(limiter.take("a", 1, T0 + 2), 0);
  assert.equal(limiter.take("a", 1, T0 + 3), 60);
});

test("the window slides: a hit expires exactly windowMs later", () => {
  const limiter = createSlidingWindowLimiter(() => 1);
  assert.equal(limiter.take("a", 1, T0), 0);
  assert.equal(limiter.take("a", 1, T0 + 59_999), 1);
  assert.equal(limiter.take("a", 1, T0 + 60_000), 0);
});

test("buckets are independent", () => {
  const limiter = createSlidingWindowLimiter(() => 1);
  assert.equal(limiter.take("a", 1, T0), 0);
  assert.equal(limiter.take("b", 1, T0), 0);
  assert.ok(limiter.take("a", 1, T0) > 0);
});

test("weighted cost (live link check costs 3) respects the boundary", () => {
  const limiter = createSlidingWindowLimiter(() => 4);
  assert.equal(limiter.take("a", 3, T0), 0);
  assert.ok(limiter.take("a", 3, T0 + 10) > 0); // 3 + 3 > 4
  assert.equal(limiter.take("a", 1, T0 + 20), 0); // 3 + 1 = 4 fits
});

test("a refused request is not counted", () => {
  const limiter = createSlidingWindowLimiter(() => 1);
  limiter.take("a", 1, T0);
  for (let i = 1; i <= 5; i += 1) assert.ok(limiter.take("a", 1, T0 + i) > 0);
  assert.equal(limiter.take("a", 1, T0 + 60_000), 0);
});

test("retry-after waits for enough capacity, and oversize cost never passes", () => {
  const limiter = createSlidingWindowLimiter(() => 2);
  limiter.take("a", 1, T0);
  limiter.take("a", 1, T0 + 30_000);
  assert.equal(limiter.take("a", 2, T0 + 31_000), 59); // needs both slots: wait for the newer one
  assert.equal(limiter.take("b", 3, T0), 60);
});
