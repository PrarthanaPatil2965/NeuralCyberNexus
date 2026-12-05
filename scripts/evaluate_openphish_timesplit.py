"""Bare-URL check on OpenPhish with a time split (nothing is committed).

The feed cache is built from OpenPhish snapshots older than the newest one
(its public GitHub history, 2 snapshots a day); the test set is the newest
snapshot. Two numbers per test set, never mixed:

* heuristics only  - the URL rules, feed lookup disabled
* heuristics + feed - the same rules plus the offline lookup built from the
                      OLDER snapshots only

"new URLs" excludes every URL already present in the older snapshots, so a
feed hit there can only come from a host seen earlier, not from the answer
itself. URL-only input: no page content, no live checks.

    python scripts/evaluate_openphish_timesplit.py [--days 14]
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agentshield import phishing as ph  # noqa: E402

API = "https://api.github.com/repos/openphish/public_feed/commits?path=feed.txt&per_page=100"
RAW = "https://raw.githubusercontent.com/openphish/public_feed/{sha}/feed.txt"


def _get(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "phishing-eval-fetcher/1.0"})
    with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 - fixed HTTPS sources
        return response.read(20 * 1024 * 1024)


def _urls(raw: bytes) -> list[str]:
    return [u.strip() for u in raw.decode("utf-8", "replace").splitlines() if u.strip().startswith("http")]


def _rate(urls: list[str]) -> tuple[int, int]:
    return sum(ph.analyze({"url": u[:2048]})["risk_score"] >= ph.PHISHING_THRESHOLD for u in urls), len(urls)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--days", type=int, default=14, help="history window for the feed cache")
    args = parser.parse_args()
    commits = json.loads(_get(API))[: args.days * 2 + 1]
    newest, older = commits[0], commits[1:]
    test = _urls(_get(RAW.format(sha=newest["sha"])))
    cache: set[str] = set()
    for commit in older:
        cache.update(_urls(_get(RAW.format(sha=commit["sha"]))))
    new = [u for u in test if ph._feed_key(u) not in {ph._feed_key(c) for c in cache}]
    cutoff = older[0]["commit"]["committer"]["date"][:10]

    with tempfile.TemporaryDirectory() as tmp:
        ph.FEEDS_DIR = Path(tmp)  # heuristics only: empty feed folder
        ph._threat_feeds.cache_clear()
        h_all, h_new = _rate(test), _rate(new)
        (Path(tmp) / "OpenPhish.txt").write_text(
            f"# source=OpenPhish fetched={cutoff}\n" + "\n".join(sorted(cache)) + "\n", encoding="utf-8")
        ph._threat_feeds.cache_clear()
        f_all, f_new = _rate(test), _rate(new)
        ph._threat_feeds.cache_clear()

    print(f"Test snapshot: {newest['commit']['committer']['date']} ({len(test)} URLs)")
    print(f"Feed cache: {len(older)} older snapshots up to {cutoff} ({len(cache)} unique URLs)")
    print(f"{'set':<34}{'heuristics only':>18}{'heuristics + feed':>20}")
    for name, h, f in (("newest snapshot, all URLs", h_all, f_all), ("newest snapshot, new URLs only", h_new, f_new)):
        print(f"{name:<34}{f'{h[0]}/{h[1]}':>18}{f'{f[0]}/{f[1]}':>20}")
    print("On 'all URLs', URLs repeated from older snapshots are exact feed hits; "
          "'new URLs only' is the honest generalisation number.")


if __name__ == "__main__":
    main()
