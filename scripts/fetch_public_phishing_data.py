"""Download public phishing / spam corpora for local, uncommitted evaluation.

The files land in ``agentshield/data/eval/public/`` which is git-ignored:
these corpora carry their own licences and are not redistributed here.

Sources (cite them if you publish numbers measured on them):

* UCI SMS Spam Collection - Almeida, T.A., Gomez Hidalgo, J.M., Yamakami, A.
  "Contributions to the Study of SMS Spam Filtering: New Collection and
  Results", ACM DocEng 2011. https://archive.ics.uci.edu/dataset/228/sms+spam+collection
  (CC BY 4.0). Note: "spam" here is mostly marketing spam, not phishing, so a
  phishing detector is not expected to flag all of it.
* OpenPhish community feed - https://openphish.com/feed.txt (live phishing
  URLs; use is subject to OpenPhish terms). URLs are stored, never visited.

Usage:
    python scripts/fetch_public_phishing_data.py            # download
    python scripts/fetch_public_phishing_data.py --evaluate # download + score
    python scripts/fetch_public_phishing_data.py --feeds    # threat-feed snapshots only

--feeds writes compact URL lists to ``agentshield/data/feeds/`` that the
analyzer loads at startup for its offline ``known_phishing_url`` check
(no network at request time). The Docker build runs it; a failed fetch
leaves the check empty, never broken. OpenPhish snapshots stay git-ignored
(its terms); URLhaus (CC0) needs a free Auth-Key in URLHAUS_AUTH_KEY since
October 2026 and is skipped without one.

Scoring is offline (no live URL checks) and the numbers are reported
separately from the hand-written benchmark. Never present them as
real-world rates.
"""
from __future__ import annotations

import argparse
import io
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

OUT = ROOT / "agentshield" / "data" / "eval" / "public"
UCI_URL = "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip"
OPENPHISH_URL = "https://openphish.com/feed.txt"  # redirects to github.com/openphish/public_feed
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.txt"
FEEDS = ROOT / "agentshield" / "data" / "feeds"
MAX_BYTES = 20 * 1024 * 1024


def _download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "phishing-eval-fetcher/1.0"})
    with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 - fixed HTTPS sources
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise RuntimeError(f"{url} is larger than {MAX_BYTES} bytes")
    return data


def fetch() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / ".gitignore").write_text("*\n", encoding="utf-8")
    try:
        with zipfile.ZipFile(io.BytesIO(_download(UCI_URL))) as archive:
            (OUT / "SMSSpamCollection.tsv").write_bytes(archive.read("SMSSpamCollection"))
        print("UCI SMS Spam Collection: saved")
    except Exception as exc:  # pragma: no cover - network dependent
        print(f"UCI SMS Spam Collection: failed ({exc})")
    try:
        (OUT / "openphish_feed.txt").write_bytes(_download(OPENPHISH_URL))
        print("OpenPhish feed: saved")
    except Exception as exc:  # pragma: no cover - network dependent
        print(f"OpenPhish feed: failed ({exc})")


def write_feed(name: str, raw: bytes, fetched: str) -> int:
    """Save one snapshot as '# source=<name> fetched=<date>' plus one URL per line."""
    urls = sorted({line.strip() for line in raw.decode("utf-8", "replace").splitlines()
                   if line.strip().lower().startswith(("http://", "https://"))})
    FEEDS.mkdir(parents=True, exist_ok=True)
    (FEEDS / f"{name}.txt").write_text(f"# source={name} fetched={fetched}\n" + "\n".join(urls) + "\n", encoding="utf-8")
    return len(urls)


def fetch_feeds() -> None:
    import datetime
    import os

    today = datetime.date.today().isoformat()
    try:
        print(f"OpenPhish: {write_feed('OpenPhish', _download(OPENPHISH_URL), today)} URLs")
    except Exception as exc:  # pragma: no cover - network dependent
        print(f"OpenPhish: failed ({exc})")
    key = os.environ.get("URLHAUS_AUTH_KEY", "").strip()
    if not key:
        print("URLhaus: skipped (set URLHAUS_AUTH_KEY; free at https://auth.abuse.ch/)")
        return
    try:
        print(f"URLhaus: {write_feed('URLhaus', _download(URLHAUS_URL.format(key=key)), today)} URLs")
    except Exception as exc:  # pragma: no cover - network dependent
        print(f"URLhaus: failed ({type(exc).__name__})")  # never echo the key-bearing URL


def evaluate() -> None:
    from agentshield.phishing import PHISHING_THRESHOLD, analyze

    sms = OUT / "SMSSpamCollection.tsv"
    if sms.exists():
        counts = {"spam": [0, 0], "ham": [0, 0]}
        for line in sms.read_text(encoding="utf-8", errors="replace").splitlines():
            label, _, text = line.partition("\t")
            if label not in counts or not text.strip():
                continue
            flagged = analyze({"message": text[:12000]})["risk_score"] >= PHISHING_THRESHOLD
            counts[label][0] += 1
            counts[label][1] += flagged
        for label, (n, flagged) in counts.items():
            print(f"UCI SMS {label}: {flagged}/{n} flagged ({flagged / max(n, 1):.1%})")
    feed = OUT / "openphish_feed.txt"
    if feed.exists():
        urls = [u.strip() for u in feed.read_text(encoding="utf-8", errors="replace").splitlines() if u.strip()][:500]
        flagged = sum(analyze({"url": u[:2048]})["risk_score"] >= PHISHING_THRESHOLD for u in urls)
        print(f"OpenPhish URLs (URL-only, no page content): {flagged}/{len(urls)} flagged")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Fetch public phishing corpora (not committed).")
    parser.add_argument("--evaluate", action="store_true")
    parser.add_argument("--feeds", action="store_true", help="only write threat-feed snapshots")
    args = parser.parse_args()
    if args.feeds:
        fetch_feeds()
        sys.exit(0)
    fetch()
    if args.evaluate:
        evaluate()
