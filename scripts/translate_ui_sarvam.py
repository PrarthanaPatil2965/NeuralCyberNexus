"""Machine-translate the phishing checker's fixed English text with Sarvam AI.

    python scripts/translate_ui_sarvam.py              # dry run: counts only
    python scripts/translate_ui_sarvam.py --send       # translate what changed
    python scripts/translate_ui_sarvam.py --send --lang kn --force

What is sent: ONLY the product's own fixed strings. That means the interface
text (web/src/components/phishing/ui-text.ts), the recovery checklist,
example and demo labels, and the indicator explanations, scam summaries and
safe steps (agentshield/phishing_text.py). No user message is ever sent.
The output is checked into the repo, so the deployed site makes no Sarvam
calls and needs no Sarvam key.

Output: web/src/components/phishing/i18n/<code>.json, one file per language,
loaded by the page only when that language is picked. A string whose
placeholders ({brand}), numbers or web addresses do not survive translation
is retried once and otherwise kept in English. Each file lists those
strings under meta.kept_in_english.

Incremental: a string is re-sent only if its English changed since the last
run (web/src/components/phishing/i18n/_source.en.json), unless --force.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import os
import re
import subprocess
import sys
import time
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
PHISHING_UI = ROOT / "web" / "src" / "components" / "phishing"
OUT = PHISHING_UI / "i18n"
SOURCE_SNAPSHOT = OUT / "_source.en.json"

#: Our language code -> Sarvam code. Hindi is hand-written and not generated.
#: Shipped: bn, gu, kn. Add more here and in web/.../languages.ts, then run
#: with --send one language at a time (parallel runs hit Sarvam's rate limit).
LANGS = {"bn": "bn-IN", "gu": "gu-IN", "kn": "kn-IN"}
MODEL = "sarvam-translate:v1"
FALLBACK_MODEL = "mayura:v1"
ENDPOINT = "https://api.sarvam.ai/translate"

_PLACEHOLDER = re.compile(r"\{\w+\}")
_DOMAIN = re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:gov\.in|in|com|org)\b", re.I)
_NUMBER = re.compile(r"\d+")


# ------------------------------------------------------------------ sources

def _web_source() -> dict:
    """Interface strings, read from the TypeScript tables with Node (type
    stripping), so the English stays defined in one place."""
    script = (
        "const u = await import('./ui-text.ts'); const s = await import('./samples.ts');"
        "console.log(JSON.stringify({ui: u.UI.en, recovery: u.RECOVERY.en,"
        " samples: Object.fromEntries(s.PHISHING_SAMPLES.map((x) => [x.id, x.label]))}));"
    )
    out = subprocess.run(["node", "--input-type=module", "-e", script], cwd=PHISHING_UI,
                         capture_output=True, text=True, encoding="utf-8", check=True)
    return json.loads(out.stdout)


def _server_source() -> dict:
    from agentshield import phishing
    from agentshield import phishing_text as t

    steps = {f"scam:{key}": {"title": v["title"], "detail": v["detail"]} for key, v in t.SCAM_STEPS.items()}
    for step_id, table in (("pause", t.STEP_PAUSE), ("codes", t.STEP_CODES), ("verify", t.STEP_VERIFY),
                           ("payment", t.STEP_PAYMENT), ("report", t.STEP_REPORT),
                           ("already_acted", t.STEP_ALREADY_ACTED)):
        steps[step_id] = {"title": table["title"], "detail": table["detail"]}
    return {
        "explain": {key: {"reason": v["en"], "simple": v["simple"]} for key, v in t.EXPLAIN.items()},
        "summaries": {key: v["en"] for key, v in t.SCAM_SUMMARIES.items()},
        "steps": steps,
        "demos": {key: v["label"] for key, v in phishing.SECOND_OPINION_DEMOS.items()},
    }


def _flatten(node, prefix=()) -> dict[tuple, str]:
    out: dict[tuple, str] = {}
    if isinstance(node, dict):
        for key, value in node.items():
            out.update(_flatten(value, prefix + (str(key),)))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            out.update(_flatten(value, prefix + (index,)))
    elif isinstance(node, str):
        out[prefix] = node
    return out


def _unflatten(items: dict[tuple, str]):
    root: dict = {}
    for path, value in items.items():
        cursor = root
        for part, nxt in zip(path, path[1:]):
            cursor = cursor.setdefault(part, {})
        cursor[path[-1]] = value

    def lists(node):  # integer-keyed dicts back to lists
        if isinstance(node, dict):
            if node and all(isinstance(k, int) for k in node):
                return [lists(node[k]) for k in sorted(node)]
            return {k: lists(v) for k, v in node.items()}
        return node
    return lists(root)


def _key(path: tuple) -> str:
    return "/".join(str(p) for p in path)


# ------------------------------------------------------------- translation

def _survives(english: str, translated: str) -> bool:
    if not translated.strip():
        return False
    if sorted(_PLACEHOLDER.findall(english)) != sorted(_PLACEHOLDER.findall(translated)):
        return False
    if {d.lower() for d in _DOMAIN.findall(english)} - {d.lower() for d in _DOMAIN.findall(translated)}:
        return False
    return set(_NUMBER.findall(english)) <= set(_NUMBER.findall(translated))


def _call(client, key: str, text: str, target: str, model: str) -> str:
    for attempt in range(5):
        response = client.post(ENDPOINT, headers={"api-subscription-key": key}, json={
            "input": text, "source_language_code": "en-IN", "target_language_code": target,
            "model": model, "numerals_format": "international",
        }, timeout=30)
        if response.status_code == 429 or response.status_code >= 500:
            time.sleep(3 * (attempt + 1))
            continue
        response.raise_for_status()
        return str(response.json().get("translated_text") or "")
    raise RuntimeError(f"Sarvam kept answering {response.status_code}")


def _translate(client, key: str, text: str, target: str) -> tuple[str, bool]:
    """Returns (text, translated?). Falls back to the English on failure."""
    for model in (MODEL, FALLBACK_MODEL):
        try:
            out = _call(client, key, text, target, model)
        except Exception:  # noqa: BLE001 - keep English for this string
            continue
        if _survives(text, out):
            return out, True
    return text, False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--send", action="store_true", help="actually call Sarvam (otherwise a dry run)")
    parser.add_argument("--lang", action="append", choices=sorted(LANGS), help="only these languages")
    parser.add_argument("--force", action="store_true", help="re-translate every string")
    parser.add_argument("--workers", type=int, default=6)
    args = parser.parse_args()

    source = {**_web_source(), **_server_source()}
    flat = {path: text for path, text in _flatten(source).items() if re.search(r"[A-Za-z]", text)}
    previous = {}
    if SOURCE_SNAPSHOT.exists():
        previous = json.loads(SOURCE_SNAPSHOT.read_text(encoding="utf-8"))
    langs = args.lang or sorted(LANGS)

    plan: dict[str, list[tuple]] = {}
    for lang in langs:
        pack_path = OUT / f"{lang}.json"
        existing = _flatten(json.loads(pack_path.read_text(encoding="utf-8"))) if pack_path.exists() else {}
        kept = set()
        if pack_path.exists():
            kept = set(json.loads(pack_path.read_text(encoding="utf-8")).get("meta", {}).get("kept_in_english", []))
        plan[lang] = [path for path, text in flat.items()
                      if args.force or path not in existing or previous.get(_key(path)) != text
                      or _key(path) in kept]
    total_chars = sum(len(flat[p]) for paths in plan.values() for p in paths)
    print(f"{len(flat)} source strings; to translate: "
          + ", ".join(f"{lang}={len(paths)}" for lang, paths in plan.items())
          + f"; {total_chars:,} characters in all")
    if not args.send:
        print("Dry run. Pass --send to call Sarvam.")
        return 0

    try:
        from dotenv import load_dotenv
        load_dotenv(ROOT / ".env", override=False)
    except ImportError:
        pass
    api_key = os.getenv("SARVAM_API_KEY")
    if not api_key:
        print("SARVAM_API_KEY is not set.", file=sys.stderr)
        return 2

    import httpx

    OUT.mkdir(parents=True, exist_ok=True)
    with httpx.Client() as client:
        for lang in langs:
            pack_path = OUT / f"{lang}.json"
            old = json.loads(pack_path.read_text(encoding="utf-8")) if pack_path.exists() else {}
            items = {path: text for path, text in _flatten({k: v for k, v in old.items() if k != "meta"}).items()
                     if path in flat}
            kept_in_english: list[str] = []
            with cf.ThreadPoolExecutor(max_workers=args.workers) as pool:
                futures = {pool.submit(_translate, client, api_key, flat[path], LANGS[lang]): path
                           for path in plan[lang]}
                for future in cf.as_completed(futures):
                    path = futures[future]
                    text, ok = future.result()
                    items[path] = text
            for path, english in flat.items():
                items.setdefault(path, english)
                if items[path] == english:
                    kept_in_english.append(_key(path))
            pack = _unflatten(items)
            pack["meta"] = {
                "lang": lang, "sarvam_code": LANGS[lang], "model": MODEL,
                "generated": date.today().isoformat(), "machine_translated": True,
                "reviewed": False, "kept_in_english": sorted(kept_in_english),
            }
            pack_path.write_text(json.dumps(pack, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
                                 encoding="utf-8")
            print(f"{lang}: {len(plan[lang])} sent, {len(kept_in_english)} kept in English")
    SOURCE_SNAPSHOT.write_text(json.dumps({_key(p): t for p, t in flat.items()}, ensure_ascii=False,
                                          indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
