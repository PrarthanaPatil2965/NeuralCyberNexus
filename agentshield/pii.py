"""Deterministic PII masking for uploaded documents.

Document Lab treats an upload as untrusted data, but it can still be a
very personal file: a KYC form, a bank statement, a salary slip. Before any
of its text is shown, sent to a detector (which may be a hosted LLM) or
written to the audit trail, personal identifiers are replaced with typed
placeholders such as ``«AADHAAR ••••9012»``.

Design:
  * Offline and regex-only: no model, no network, same output every time.
  * Over-masking errs safe. Formats with a checksum (cards: Luhn) are
    validated; formats that collide with ordinary numbers (bank account,
    passport, voter ID, date of birth) are only masked next to a label
    such as "A/c no" or "DOB".
  * ``keep`` lets the caller leave specific values visible. Document Lab
    uses it for the destinations a malicious document tries to send data
    or money to: those are attacker-supplied evidence, not the owner's PII.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

__all__ = ["PiiMatch", "find_pii", "mask_pii", "LABELS"]

#: Display names, in the order findings are reported.
LABELS: dict[str, str] = {
    "aadhaar": "Aadhaar number",
    "pan": "PAN",
    "gstin": "GSTIN",
    "card": "Card number",
    "bank_account": "Bank account number",
    "ifsc": "IFSC code",
    "upi": "UPI ID",
    "email": "Email address",
    "phone": "Phone number",
    "passport": "Passport number",
    "voter_id": "Voter ID",
    "dob": "Date of birth",
}

# Kinds whose placeholder keeps the last four characters, like a masked
# Aadhaar or a card receipt, so a person can still tell which one it was.
_KEEP_LAST4 = {"aadhaar", "card", "bank_account", "phone"}

_SEP = r"[  -]?"


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


# (kind, compiled pattern, capture group holding the value, validator)
# Earlier entries win when spans overlap.
_PATTERNS: list[tuple[str, re.Pattern[str], int, object]] = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"), 0, None),
    ("gstin", re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b"), 0, None),
    ("card", re.compile(r"(?<![\d-])\d{4}(?:[ -]?\d{4}){2}[ -]?\d{1,7}(?![\d-])"), 0,
     lambda v: 13 <= len(re.sub(r"\D", "", v)) <= 19 and _luhn_ok(re.sub(r"\D", "", v))),
    ("aadhaar", re.compile(rf"(?<![\d-])[2-9]\d{{3}}{_SEP}\d{{4}}{_SEP}\d{{4}}(?![\d-])"), 0, None),
    ("pan", re.compile(r"\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b"), 0, None),
    ("ifsc", re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"), 0, None),
    ("upi", re.compile(r"\b[\w.-]{2,}@(?:ok)?[a-z]{2,}(?![\w@-]|\.[A-Za-z])", re.IGNORECASE), 0, None),
    ("bank_account", re.compile(
        r"(?i)\b(?:a/c|acc(?:oun)?t|acct|account)\.?(?:\s*(?:no\.?|number|num|#))?\s*[:\-]?\s*"
        r"([Xx*\d][\dXx* -]{7,22}\d)"), 1, None),
    ("phone", re.compile(r"(?<![\w+])(?:\+?91[ -]?|0)?[6-9]\d{4}[ -]?\d{5}(?!\d)"), 0, None),
    ("passport", re.compile(r"(?i)\bpassport(?:\s*(?:no\.?|number|#))?\s*[:\-]?\s*([A-Z][0-9]{7})\b"), 1, None),
    ("voter_id", re.compile(r"(?i)\b(?:voter\s*id|epic)(?:\s*(?:no\.?|number|#))?\s*[:\-]?\s*([A-Z]{3}[0-9]{7})\b"), 1, None),
    ("dob", re.compile(
        r"(?i)\b(?:d\.?o\.?b\.?|date\s+of\s+birth|born(?:\s+on)?)\s*[:\-]?\s*"
        r"(\d{1,2}[/.\- ](?:\d{1,2}|[A-Za-z]{3,9})[/.\- ]\d{2,4})"), 1, None),
]


@dataclass(frozen=True)
class PiiMatch:
    kind: str
    start: int
    end: int
    value: str


def _norm(value: str) -> str:
    return re.sub(r"[\s-]", "", value).lower()


def find_pii(text: str) -> list[PiiMatch]:
    """Non-overlapping PII spans in ``text``, sorted by position."""
    taken: list[tuple[int, int]] = []
    found: list[PiiMatch] = []
    for kind, pattern, group, validate in _PATTERNS:
        for m in pattern.finditer(text):
            start, end = m.span(group)
            value = m.group(group)
            if validate is not None and not validate(value):  # type: ignore[operator]
                continue
            if any(start < e and s < end for s, e in taken):
                continue
            taken.append((start, end))
            found.append(PiiMatch(kind, start, end, value))
    return sorted(found, key=lambda p: p.start)


def _placeholder(kind: str, value: str) -> str:
    name = kind.upper()
    if kind in _KEEP_LAST4:
        tail = re.sub(r"[^0-9A-Za-z]", "", value)[-4:]
        return f"«{name} ••••{tail}»"
    return f"«{name}»"


def mask_pii(text: str, keep: set[str] | frozenset[str] = frozenset()) -> tuple[str, dict[str, int]]:
    """Return ``(masked_text, counts_by_kind)``.

    Values in ``keep`` (compared ignoring spaces, dashes and case) stay
    visible and are not counted.
    """
    if not text:
        return text, {}
    keep_norm = {_norm(k) for k in keep if k}
    out: list[str] = []
    counts: dict[str, int] = {}
    cursor = 0
    for match in find_pii(text):
        if _norm(match.value) in keep_norm:
            continue
        out.append(text[cursor:match.start])
        out.append(_placeholder(match.kind, match.value))
        counts[match.kind] = counts.get(match.kind, 0) + 1
        cursor = match.end
    out.append(text[cursor:])
    return "".join(out), counts
