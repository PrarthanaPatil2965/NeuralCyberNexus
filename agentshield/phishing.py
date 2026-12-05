"""Dedicated phishing analysis for pasted messages and URLs.

This module treats all submitted text as data. It uses bounded local rules and,
only when explicitly requested, a small public-URL redirect inspection. The
live inspector pins each connection to an address already checked as public,
uses HEAD without forwarding query strings or cookies, and never reads a body.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit


MAX_TEXT_CHARS = 12_000
MAX_URL_CHARS = 2_048
MAX_LINKS = 5
MAX_LIVE_LINKS = 3
MAX_REDIRECTS = 4
LIVE_BUDGET_SECONDS = 8.0
LIVE_CONNECT_TIMEOUT_SECONDS = 2.0
PHISHING_THRESHOLD = 50


@dataclass(frozen=True)
class _Rule:
    key: str
    category: str
    points: int
    pattern: re.Pattern[str]
    reason: str


_MESSAGE_RULES = (
    _Rule(
        "credential_request",
        "credentials",
        36,
        re.compile(
            r"(?ix)(?:"
            r"\b(?:otp|one[- ]time\s+password|verification\s+code|password|passcode|pin)\b"
            r"[^\n.!?।]{0,40}\b(?:share|send|tell|provide|forward|reply\s+with|enter|type|confirm)\b"
            r"|\b(?:share|send|tell|provide|forward|reply\s+with|enter|type|confirm|verify)\b"
            r"[^\n.!?।]{0,40}\b(?:otp|one[- ]time\s+password|verification\s+code|password|passcode|pin)\b"
            r"|(?:ओटीपी|\bOTP\b|पासवर्ड|\bPIN\b|पिन|सत्यापन कोड)[^\n.!?।]{0,36}(?:साझा|भेज|बताएं|बताइए|दर्ज|डालें|लिखें)"
            r"|(?:साझा|भेज|बताएं|बताइए|दर्ज|डालें|लिखें)[^\n.!?।]{0,36}(?:ओटीपी|\bOTP\b|पासवर्ड|\bPIN\b|पिन|सत्यापन कोड)"
            r")"
        ),
        "Legitimate banks and services do not need you to send a one-time code, password, PIN, or recovery code in a message.",
    ),
    _Rule(
        "urgency",
        "urgency",
        14,
        re.compile(
            r"(?ix)(?:\b(?:urgent(?:ly)?|immediately|act\s+now|today\s+only|within\s+\d+\s+hours?|last\s+warning|final\s+notice|expires?\s+today|expires?\s+in\s+\d+\s+(?:minutes?|hours?))\b"
            r"|(?:तुरंत|आज ही|अभी लिंक खोलें|अभी भुगतान करें|अंतिम चेतावनी|तुरंत कार्रवाई करें|जल्दी करें))"
        ),
        "The message pressures you to act before you can verify it independently.",
    ),
    _Rule(
        "threat_or_consequence",
        "threat",
        23,
        re.compile(
            r"(?ix)(?:\b(?:account|card|mailbox|access|service)\s+(?:will\s+be|has\s+been|is\s+being)\s+(?:suspend\w*|block\w*|clos\w*|deactivat\w*|lock\w*)"
            r"|\b(?:legal\s+action|police\s+action|arrest\s+warrant|your\s+account\s+will\s+be\s+closed)\b"
            r"|(?:खाता|अकाउंट|कार्ड|सेवा)[^\n.!?।]{0,28}(?:बंद|ब्लॉक|निलंबित|फ्रीज़|रद्द)(?:\s+हो|\s+कर)"
            r"|(?:जुर्माना|गिरफ्तारी|कानूनी कार्रवाई)[^\n.!?।]{0,20}(?:होगी|करें|नहीं तो))"
        ),
        "A threat of account loss, legal trouble, or service suspension is being used to force a quick response.",
    ),
    _Rule(
        "financial_request",
        "financial_request",
        19,
        re.compile(
            r"(?ix)(?:\b(?:transfer|wire|send|pay|deposit|refund|payment)\b[^\n.!?।]{0,55}"
            r"(?:₹|\bRs\.?\b|\bINR\b|\brupees?\b|\bmoney\b|\bfunds\b|\bUPI\b|\bbank\b|\baccount\b)"
            r"|(?:₹|\bRs\.?\b|\bINR\b)\s?\d[\d,]*(?:\.\d+)?[^\n.!?।]{0,35}"
            r"\b(?:send|transfer|pay|deposit|UPI|bank)\b"
            r"|(?:भुगतान|ट्रांसफर|भेजें|भेजिए|रिफंड|यूपीआई)[^\n.!?।]{0,48}(?:₹|रुपये|रुपया|बैंक|खाता|ओटीपी|UPI)?)"
        ),
        "The message asks for a payment, transfer, refund action, or money movement that should be verified out of band.",
    ),
    _Rule(
        "authority_impersonation",
        "impersonation",
        18,
        re.compile(
            r"(?ix)(?:\b(?:we\s+are|this\s+is|i\s+am|calling\s+from|message\s+from)\s+(?:(?:your|the)\s+)?"
            r"(?:bank|sbi|hdfc|icici|axis|paytm|phonepe|upi|it\s+support|help\s?desk|payroll|ceo|hr|security\s+team)\b"
            r"|\b(?:ceo|chief\s+executive|finance\s+director|it\s+help\s+desk|security\s+team)\b[^\n.!?]{0,34}\b(?:asking|requesting|instructed|need\s+you\s+to)\b"
            r"|(?:बैंक|एसबीआई|एचडीएफसी|आईसीआईसीआई|एक्सिस|पेटीएम|फोनपे|आईटी सहायता|सहायता टीम)[^\n.!?।]{0,28}(?:से|की ओर से|बोल रहे|संपर्क))"
        ),
        "The sender claims authority or a trusted organization without a way to verify that identity from the message itself.",
    ),
    _Rule(
        "risky_attachment",
        "attachment",
        22,
        re.compile(
            r"(?ix)(?:\b(?:open|download|install|run|enable)\b[^\n.!?]{0,45}"
            r"(?:attachment|attached\s+file|macro|\bexe\b|\bapk\b|\bscr\b|\bjs\b|\bhta\b|\bdocm\b|\bxlsm\b|\biso\b)"
            r"|\b[\w.-]+\.(?:exe|apk|scr|js|hta|docm|xlsm|iso)\b)"
        ),
        "The message asks you to open or run an executable or active-content attachment.",
    ),
)

_LINK_RE = re.compile(
    r"(?i)(?:https?://|www\.)[^\s<>{}\[\]\"']+|"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,}|[\u0080-\uffff]{2,})"
    r"(?::\d{1,5})?(?:/[^\s<>{}\[\]\"']*)?"
)
_EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@([A-Z0-9.-]+\.[A-Z]{2,})\b")
_TRAILING_URL_PUNCTUATION = ".,!?;:)]}"

_OFFICIAL_DOMAINS: dict[str, tuple[str, ...]] = {
    "amazon": ("amazon.com", "amazon.in"),
    "apple": ("apple.com",),
    "axis": ("axisbank.com",),
    "google": ("google.com",),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "irctc": ("irctc.co.in",),
    "microsoft": ("microsoft.com",),
    "paypal": ("paypal.com",),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "sbi": ("sbi.co.in", "onlinesbi.sbi"),
    "uidai": ("uidai.gov.in",),
}
_MULTI_PART_SUFFIXES = {
    "ac.in", "co.in", "co.jp", "co.nz", "co.uk", "com.au", "com.br",
    "com.cn", "com.in", "com.mx", "com.sg", "gov.in", "org.in",
}
_SHORTENERS = {
    "bit.ly", "buff.ly", "cutt.ly", "goo.gl", "is.gd", "lnkd.in",
    "ow.ly", "rb.gy", "rebrand.ly", "shorturl.at", "t.co", "tiny.cc",
    "tinyurl.com",
}
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".test", ".invalid", ".example")
_REDIRECT_CODES = {301, 302, 303, 307, 308}
_CONFUSABLES = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s"})


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _clean_url_token(value: str) -> str:
    cleaned = value.strip().strip("<>")
    while cleaned and cleaned[-1] in _TRAILING_URL_PUNCTUATION:
        cleaned = cleaned[:-1]
    return cleaned


def _extract_urls(value: str) -> list[tuple[str, int, int]]:
    found: list[tuple[str, int, int]] = []
    seen: set[str] = set()
    for match in _LINK_RE.finditer(value):
        start, end = match.span()
        if start > 0 and value[start - 1] == "@":
            continue
        raw = _clean_url_token(match.group(0))
        if not raw:
            continue
        end = start + len(raw)
        key = raw.casefold()
        if key in seen:
            continue
        seen.add(key)
        found.append((raw[:MAX_URL_CHARS], start, min(end, start + MAX_URL_CHARS)))
        if len(found) >= MAX_LINKS:
            break
    return found


def _edit_distance_at_most_one(left: str, right: str) -> bool:
    if left == right:
        return False
    if abs(len(left) - len(right)) > 1 or min(len(left), len(right)) < 5:
        return False
    i = j = differences = 0
    while i < len(left) and j < len(right):
        if left[i] == right[j]:
            i += 1
            j += 1
            continue
        differences += 1
        if differences > 1:
            return False
        if len(left) > len(right):
            i += 1
        elif len(right) > len(left):
            j += 1
        else:
            i += 1
            j += 1
    if i < len(left) or j < len(right):
        differences += 1
    return differences == 1


def _registered_domain(host: str) -> str:
    host = host.rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) < 2:
        return host
    suffix2 = ".".join(labels[-2:])
    if suffix2 in _MULTI_PART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return suffix2


def _is_official_host(host: str, brand: str) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in _OFFICIAL_DOMAINS[brand])


def _brand_mismatch(host: str) -> str | None:
    labels = host.rstrip(".").lower().split(".")
    registered_label = _registered_domain(host).split(".", 1)[0]
    candidate = registered_label.translate(_CONFUSABLES)
    for brand, domains in _OFFICIAL_DOMAINS.items():
        if _is_official_host(host, brand):
            continue
        canonical_labels = [domain.split(".", 1)[0] for domain in domains]
        label_hit = any(
            label == brand or label.startswith(brand + "-") or label.endswith("-" + brand)
            for label in labels
        )
        base_hit = brand in registered_label or brand in labels
        domain_parts = registered_label.split("-")
        confusable_hit = any(
            part.translate(_CONFUSABLES) == official and part != official
            for part in domain_parts
            for official in canonical_labels
        )
        typo_hit = any(
            _edit_distance_at_most_one(part.translate(_CONFUSABLES), official)
            for part in domain_parts
            for official in canonical_labels
        )
        if label_hit or base_hit or confusable_hit or typo_hit:
            return brand
    return None


def _parse_url(raw: str) -> tuple[str, str, str, int, str, bool, bool]:
    value = raw.strip()
    if not value or len(value) > MAX_URL_CHARS:
        raise ValueError("Enter a URL no longer than 2,048 characters.")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("The URL contains control characters.")
    if value.lower().startswith("www."):
        value = "https://" + value
    elif not re.match(r"(?i)^https?://", value):
        value = "https://" + value
    try:
        parsed = urlsplit(value)
        raw_host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    except ValueError as exc:
        raise ValueError("That URL could not be parsed safely.") from exc
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs can be analyzed.")
    if not raw_host:
        raise ValueError("Enter a URL with a valid hostname.")
    try:
        host = str(ipaddress.ip_address(raw_host))
    except ValueError:
        try:
            host = raw_host.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("The hostname could not be converted to a safe IDN form.") from exc
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*", host):
            raise ValueError("The URL hostname is malformed.")
    if len(host) > 253 or any(not label or len(label) > 63 for label in host.split(".")):
        raise ValueError("The URL hostname is malformed.")
    has_credentials = parsed.username is not None or parsed.password is not None
    default_port = 443 if scheme == "https" else 80
    unusual_port = port != default_port
    path = parsed.path or "/"
    authority_host = f"[{host}]" if ":" in host else host
    authority = authority_host if port == default_port else f"{authority_host}:{port}"
    normalized = urlunsplit((scheme, authority, path, parsed.query, ""))
    return normalized, host, _registered_domain(host), port, scheme, has_credentials, unusual_port


def _add_finding(
    findings: list[dict[str, object]],
    *,
    key: str,
    category: str,
    points: int,
    reason: str,
    phrase: str,
    source: str,
    start: int,
    end: int,
) -> None:
    if not phrase:
        return
    if any(
        item["key"] == key and item["source"] == source and item["start"] == start and item["end"] == end
        for item in findings
    ):
        return
    findings.append(
        {
            "key": key,
            "category": category,
            "points": points,
            "reason": reason,
            "phrase": phrase[:320],
            "source": source,
            "start": start,
            "end": end,
        }
    )


def _is_negated_credential_request(text: str, start: int) -> bool:
    prefix = text[max(0, start - 48) : start]
    return bool(
        re.search(r"(?i)(?:\bnever\b|\bdo not\b|\bdon't\b|\bdoes not\b|\bwill not\b|\bwon't\b)[^.!?।\n]{0,42}$", prefix)
        or re.search(r"(?:कभी\s+नहीं|नहीं\s+(?:मांगते|मांगें|पूछते|दें|भेजें))[^।!?\n]{0,38}$", prefix)
    )


def _scan_message(text: str) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    for rule in _MESSAGE_RULES:
        for match in rule.pattern.finditer(text):
            if rule.key == "credential_request" and _is_negated_credential_request(text, match.start()):
                continue
            _add_finding(
                findings,
                key=rule.key,
                category=rule.category,
                points=rule.points,
                reason=rule.reason,
                phrase=match.group(0),
                source="message",
                start=match.start(),
                end=match.end(),
            )

    for match in _EMAIL_RE.finditer(text):
        email = match.group(0)
        domain = match.group(1).lower()
        local_part = email.rsplit("@", 1)[0].casefold()
        spoofed_brand = _brand_mismatch(domain)
        claimed_brand = next(
            (brand for brand in _OFFICIAL_DOMAINS if brand in local_part and not _is_official_host(domain, brand)),
            None,
        )
        spoofed_brand = spoofed_brand or claimed_brand
        if spoofed_brand:
            _add_finding(
                findings,
                key="spoofed_sender_domain",
                category="domain_spoofing",
                points=30,
                reason=f"The sender address uses a domain that imitates {spoofed_brand}, but it is not an official {spoofed_brand} domain.",
                phrase=email,
                source="message",
                start=match.start(),
                end=match.end(),
            )
    return findings


def _url_findings(
    raw: str,
    *,
    source: str,
    start: int,
    end: int,
    findings: list[dict[str, object]],
) -> dict[str, object]:
    result: dict[str, object] = {
        "input": raw,
        "normalized_url": None,
        "hostname": None,
        "registered_domain": None,
        "https": None,
        "signals": [],
        "live_check": None,
        "source": source,
        "start": start,
        "end": end,
    }
    try:
        normalized, host, registered, port, scheme, has_credentials, unusual_port = _parse_url(raw)
    except ValueError as exc:
        result["parse_error"] = str(exc)
        result["signals"] = ["invalid_url"]
        return result

    result.update(
        {
            "normalized_url": normalized,
            "hostname": host,
            "registered_domain": registered,
            "https": scheme == "https",
        }
    )
    signal_names: list[str] = []

    def flag(key: str, category: str, points: int, reason: str) -> None:
        signal_names.append(key)
        _add_finding(
            findings,
            key=key,
            category=category,
            points=points,
            reason=reason,
            phrase=raw,
            source=source,
            start=start,
            end=end,
        )

    if scheme == "http":
        flag("insecure_http", "transport", 12, "This link uses HTTP, so the connection is not encrypted. HTTPS alone also does not prove a site is legitimate.")
    if has_credentials:
        flag("embedded_credentials", "url_obfuscation", 30, "The URL embeds a username or password before the hostname, a common way to disguise the real destination.")
    if unusual_port:
        flag("unusual_port", "url_obfuscation", 12, f"The URL uses the unusual web port {port}.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        flag("ip_literal", "url_obfuscation", 18, "The link points directly to an IP address instead of a recognizable domain.")

    if registered in _SHORTENERS:
        flag("shortened_url", "shortener", 22, "This is a URL-shortening service, so the destination is hidden until it is checked.")
    if any(label.startswith("xn--") for label in host.split(".")):
        flag("punycode_domain", "domain_spoofing", 25, "The hostname contains a punycode label that can represent lookalike Unicode characters.")
    brand = _brand_mismatch(host)
    if brand:
        flag("lookalike_domain", "domain_spoofing", 31, f"The hostname resembles {brand} but is not one of its official domains.")
    if len(host.split(".")) >= 5:
        flag("many_subdomains", "url_obfuscation", 9, "The hostname has several subdomains, which can hide the part that controls the site.")
    try:
        path = urlsplit(normalized).path.lower()
    except ValueError:
        path = ""
    if re.search(r"\.(?:exe|apk|scr|js|hta|docm|xlsm|iso)(?:$|/)", path):
        flag("risky_download", "attachment", 22, "The link path ends in an executable or active-content file type.")
    result["signals"] = signal_names
    return result


def _message_brand_link_mismatches(
    text: str,
    links: list[dict[str, object]],
    findings: list[dict[str, object]],
) -> None:
    brand_words = {
        "amazon": re.compile(r"(?i)\bamazon\b"),
        "apple": re.compile(r"(?i)\bapple\b"),
        "axis": re.compile(r"(?i)\baxis(?:\s+bank)?\b"),
        "google": re.compile(r"(?i)\bgoogle\b"),
        "hdfc": re.compile(r"(?i)\bhdfc\b"),
        "icici": re.compile(r"(?i)\bicici\b"),
        "irctc": re.compile(r"(?i)\birctc\b"),
        "microsoft": re.compile(r"(?i)\bmicrosoft\b"),
        "paypal": re.compile(r"(?i)\bpaypal\b"),
        "paytm": re.compile(r"(?i)\bpaytm\b|पेटीएम"),
        "phonepe": re.compile(r"(?i)\bphonepe\b|फोनपे"),
        "sbi": re.compile(r"(?i)\bsbi\b|एसबीआई|स्टेट बैंक"),
        "uidai": re.compile(r"(?i)\buidai\b|आधार"),
    }
    action_context = re.compile(
        r"(?i)(?:official|secure|login|log in|sign in|verify|account|bank|support|refund|payment|portal|website|update|claim|लॉग.?इन|खाता|बैंक|रिफंड|भुगतान|सत्यापन)"
    )
    for link in links:
        start = int(link.get("start", 0))
        end = int(link.get("end", start))
        context = text[max(0, start - 110) : min(len(text), end + 35)]
        host = str(link.get("hostname") or "")
        if not host or not action_context.search(context):
            continue
        for brand, pattern in brand_words.items():
            match = pattern.search(context)
            if not match or _is_official_host(host, brand):
                continue
            absolute_start = max(0, start - 110) + match.start()
            _add_finding(
                findings,
                key="display_domain_mismatch",
                category="domain_spoofing",
                points=25,
                reason=f"The message presents {brand} as the destination, but the link goes to {host}.",
                phrase=match.group(0),
                source="message",
                start=absolute_start,
                end=absolute_start + len(match.group(0)),
            )


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, connect_ip: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._connect_ip = connect_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._connect_ip, self.port), self.timeout, self.source_address)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, connect_ip: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._connect_ip = connect_ip

    def connect(self) -> None:
        raw = socket.create_connection((self._connect_ip, self.port), self.timeout, self.source_address)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


def _public_addresses(host: str, port: int) -> tuple[list[str], str | None]:
    lowered = host.lower().rstrip(".")
    if not lowered or lowered.endswith(_BLOCKED_SUFFIXES):
        return [], "The hostname is local or reserved; no network request was made."
    try:
        literal = ipaddress.ip_address(lowered)
        if not literal.is_global:
            return [], "The destination is not a public IP address; no network request was made."
        return [str(literal)], None
    except ValueError:
        pass
    try:
        resolved = socket.getaddrinfo(lowered, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        return [], f"The hostname could not be resolved ({type(exc).__name__}); no request was made."
    addresses = sorted({item[4][0] for item in resolved})
    if not addresses:
        return [], "The hostname did not resolve to a public address; no request was made."
    if any(not ipaddress.ip_address(address.split("%", 1)[0]).is_global for address in addresses):
        return [], "The hostname resolves to a non-public address; no request was made."
    return addresses, None


def _request_redirect_hop(url: str, deadline: float) -> tuple[int, str | None, str, str]:
    normalized, host, _registered, port, scheme, has_credentials, unusual_port = _parse_url(url)
    if has_credentials:
        raise ValueError("Embedded URL credentials are not sent in a live check.")
    if unusual_port or port not in {80, 443}:
        raise ValueError("Live checks only use standard HTTP/HTTPS ports.")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Live-check time budget reached.")
    addresses, blocked_reason = _public_addresses(host, port)
    if blocked_reason:
        raise PermissionError(blocked_reason)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Live-check time budget reached during hostname resolution.")
    parsed = urlsplit(normalized)
    # The query string may contain reset tokens or personal data. Redirect
    # inspection intentionally checks only the host and path.
    target = urlunsplit(("", "", parsed.path or "/", "", ""))
    timeout = min(LIVE_CONNECT_TIMEOUT_SECONDS, remaining)
    connection: http.client.HTTPConnection
    if scheme == "https":
        connection = _PinnedHTTPSConnection(host, port, addresses[0], timeout)
    else:
        connection = _PinnedHTTPConnection(host, port, addresses[0], timeout)
    try:
        connection.request(
            "HEAD",
            target,
            headers={
                "User-Agent": "AgentShield-Phishing-Analyzer/1.0",
                "Accept": "*/*",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        public_url = urlunsplit((scheme, urlsplit(normalized).netloc, parsed.path or "/", "", ""))
        return response.status, response.getheader("Location"), public_url, host
    finally:
        connection.close()


def inspect_redirects(url: str, deadline: float | None = None) -> dict[str, object]:
    """Inspect up to four HTTP redirects without fetching response bodies."""
    if deadline is None:
        deadline = time.monotonic() + LIVE_BUDGET_SECONDS
    chain: list[dict[str, object]] = []
    try:
        first_url, _host, _registered, _port, _scheme, _credentials, _unusual_port = _parse_url(url)
        first_parts = urlsplit(first_url)
        current = urlunsplit((first_parts.scheme, first_parts.netloc, first_parts.path or "/", "", ""))
    except ValueError as exc:
        return {"status": "blocked", "reason": str(exc), "chain": chain, "final_url": None}
    for hop_index in range(MAX_REDIRECTS + 1):
        try:
            status_code, location, normalized, host = _request_redirect_hop(current, deadline)
        except PermissionError as exc:
            return {"status": "blocked", "reason": str(exc), "chain": chain, "final_url": current}
        except TimeoutError as exc:
            return {"status": "timeout", "reason": str(exc), "chain": chain, "final_url": current}
        except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as exc:
            return {
                "status": "error",
                "reason": f"The live check could not complete ({type(exc).__name__}); static analysis is still available.",
                "chain": chain,
                "final_url": current,
            }
        hop: dict[str, object] = {"status_code": status_code, "url": normalized, "hostname": host}
        chain.append(hop)
        if status_code not in _REDIRECT_CODES or not location:
            return {"status": "checked", "reason": None, "chain": chain, "final_url": normalized}
        next_url = urljoin(normalized, location)
        if hop_index >= MAX_REDIRECTS:
            return {
                "status": "redirect_limit",
                "reason": f"The destination redirects more than {MAX_REDIRECTS} times.",
                "chain": chain,
                "final_url": next_url,
            }
        try:
            next_normalized, next_host, _registered, next_port, next_scheme, has_credentials, unusual_port = _parse_url(next_url)
        except ValueError as exc:
            return {"status": "blocked_redirect", "reason": str(exc), "chain": chain, "final_url": next_url}
        if has_credentials or unusual_port or next_port not in {80, 443}:
            return {
                "status": "blocked_redirect",
                "reason": "A redirect points to embedded credentials or a non-standard port; it was not requested.",
                "chain": chain,
                "final_url": next_normalized,
            }
        if next_scheme not in {"http", "https"}:
            return {"status": "blocked_redirect", "reason": "A redirect leaves HTTP/HTTPS; it was not followed.", "chain": chain, "final_url": next_normalized}
        current = next_normalized
    return {"status": "redirect_limit", "reason": "Redirect limit reached.", "chain": chain, "final_url": current}


def _score_level(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def analyze(payload: dict[str, object]) -> dict[str, object]:
    """Analyze a pasted message, URL, or both using explicit bounded inputs."""
    raw_message = payload.get("message", "")
    raw_url = payload.get("url", "")
    if not isinstance(raw_message, str) or not isinstance(raw_url, str):
        raise ValueError("Message and URL fields must be text.")
    message = raw_message.strip()
    explicit_url = raw_url.strip()
    if len(message) > MAX_TEXT_CHARS:
        raise ValueError(f"Message text exceeds the {MAX_TEXT_CHARS:,}-character limit.")
    if len(explicit_url) > MAX_URL_CHARS:
        raise ValueError(f"URL exceeds the {MAX_URL_CHARS:,}-character limit.")
    if not message and not explicit_url:
        raise ValueError("Paste a suspicious message or a URL to analyze.")

    findings = _scan_message(message)
    link_inputs: list[tuple[str, str, int, int]] = []
    if explicit_url:
        extracted = _extract_urls(explicit_url)
        if extracted:
            link_inputs.extend((item, "url", start, end) for item, start, end in extracted)
        else:
            link_inputs.append((explicit_url, "url", 0, len(explicit_url)))
    if message:
        link_inputs.extend((item, "message", start, end) for item, start, end in _extract_urls(message))

    links: list[dict[str, object]] = []
    seen_urls: set[str] = set()
    for raw, source, start, end in link_inputs[:MAX_LINKS]:
        key = raw.casefold()
        if key in seen_urls:
            continue
        seen_urls.add(key)
        links.append(_url_findings(raw, source=source, start=start, end=end, findings=findings))
    if message:
        _message_brand_link_mismatches(message, [item for item in links if item.get("hostname")], findings)

    check_redirects = payload.get("check_redirects", False) is True
    deadline = time.monotonic() + LIVE_BUDGET_SECONDS
    checked_links = 0
    for link in links:
        if not check_redirects:
            link["live_check"] = {"status": "not_requested", "reason": None, "chain": [], "final_url": None}
            continue
        normalized = link.get("normalized_url")
        if not isinstance(normalized, str):
            link["live_check"] = {"status": "skipped", "reason": "The URL could not be parsed, so no request was made.", "chain": [], "final_url": None}
            continue
        if checked_links >= MAX_LIVE_LINKS:
            link["live_check"] = {"status": "skipped", "reason": f"Only the first {MAX_LIVE_LINKS} links are checked in one analysis.", "chain": [], "final_url": None}
            continue
        checked_links += 1
        live = inspect_redirects(normalized, deadline)
        link["live_check"] = live
        if live["status"] == "checked":
            chain = live.get("chain", [])
            if isinstance(chain, list) and len(chain) > 1:
                start = int(link.get("start", 0))
                end = int(link.get("end", start))
                source = str(link.get("source", "url"))
                raw = str(link.get("input", normalized))
                _add_finding(
                    findings,
                    key="redirect_chain",
                    category="redirect",
                    points=15,
                    reason=f"This URL passed through {len(chain) - 1} redirect(s) before reaching its final destination.",
                    phrase=raw,
                    source=source,
                    start=start,
                    end=end,
                )
                first_host = str(chain[0].get("hostname", ""))
                final_host = str(chain[-1].get("hostname", ""))
                if first_host and final_host and _registered_domain(first_host) != _registered_domain(final_host):
                    _add_finding(
                        findings,
                        key="cross_domain_redirect",
                        category="redirect",
                        points=15,
                        reason=f"The redirect changes from {first_host} to a different registered domain, {final_host}.",
                        phrase=raw,
                        source=source,
                        start=start,
                        end=end,
                    )
            final_url = live.get("final_url")
            if isinstance(final_url, str):
                try:
                    final_scheme = urlsplit(final_url).scheme.lower()
                    original_scheme = urlsplit(normalized).scheme.lower()
                except ValueError:
                    final_scheme = original_scheme = ""
                if original_scheme == "https" and final_scheme == "http":
                    _add_finding(
                        findings,
                        key="https_downgrade",
                        category="redirect",
                        points=24,
                        reason="The redirect downgrades the link from HTTPS to unencrypted HTTP.",
                        phrase=str(link.get("input", normalized)),
                        source=str(link.get("source", "url")),
                        start=int(link.get("start", 0)),
                        end=int(link.get("end", 0)),
                    )
                try:
                    final_host = urlsplit(final_url).hostname or ""
                except ValueError:
                    final_host = ""
                final_brand = _brand_mismatch(final_host)
                if final_brand:
                    _add_finding(
                        findings,
                        key="redirected_lookalike_domain",
                        category="domain_spoofing",
                        points=31,
                        reason=f"The redirect ends at a hostname that imitates {final_brand}.",
                        phrase=str(link.get("input", normalized)),
                        source=str(link.get("source", "url")),
                        start=int(link.get("start", 0)),
                        end=int(link.get("end", 0)),
                    )

    findings.sort(key=lambda item: (str(item["source"]), int(item["start"]), str(item["category"]), str(item["key"])))
    score = min(100, sum(int(item["points"]) for item in findings))
    level = _score_level(score)
    likely = score >= PHISHING_THRESHOLD
    if score >= 75:
        headline = "Critical phishing risk"
    elif likely:
        headline = "High phishing risk"
    elif score >= 25:
        headline = "Suspicious indicators found"
    else:
        headline = "No strong phishing indicators found"

    safe_steps = [
        {"title": "Pause before interacting", "detail": "Do not click links, open attachments, reply, or call numbers from the message."},
        {"title": "Keep codes private", "detail": "Never share an OTP, password, PIN, or recovery code with a sender or caller."},
        {"title": "Verify independently", "detail": "Open the official app or type the known website address yourself, then contact support using its published details."},
    ]
    if any(item["category"] in {"financial_request", "impersonation"} for item in findings):
        safe_steps.append({"title": "Confirm payment requests", "detail": "Check with the person or organization using a contact method you already trust before sending money."})
    safe_steps.append({"title": "If you already acted", "detail": "Contact your bank or payment provider through its official channel, secure affected accounts, and report the message."})

    submitted_text = message or explicit_url
    return {
        "analyzed_at": _now(),
        "mode": "message_and_url" if message and explicit_url else "message" if message else "url",
        "submitted_text": submitted_text[:MAX_TEXT_CHARS],
        "risk_score": score,
        "risk_level": level,
        "likely_phishing": likely,
        "headline": headline,
        "threshold": PHISHING_THRESHOLD,
        "findings": findings,
        "links": links,
        "safe_next_steps": safe_steps,
        "live_checks_requested": check_redirects,
        "method_note": "Rule-based triage helps prioritize review; it cannot verify a sender's identity or prove that a message is safe.",
    }


def evaluate_fixture_set() -> dict[str, object]:
    """Evaluate the small, hand-labeled fixture set without network access."""
    dataset_path = Path(__file__).with_name("data") / "phishing_messages.jsonl"
    records: list[dict[str, str]] = []
    with dataset_path.open("r", encoding="utf-8") as stream:
        for line in stream:
            if line.strip():
                item = json.loads(line)
                if item.get("label") not in {"phishing", "legitimate"}:
                    raise ValueError("Phishing fixtures must be labeled phishing or legitimate.")
                records.append(item)
    tp = fp = tn = fn = 0
    for item in records:
        result = analyze({"message": item["message"], "check_redirects": False})
        predicted = "phishing" if int(result["risk_score"]) >= PHISHING_THRESHOLD else "legitimate"
        expected = item["label"]
        if expected == "phishing" and predicted == "phishing":
            tp += 1
        elif expected == "legitimate" and predicted == "phishing":
            fp += 1
        elif expected == "legitimate":
            tn += 1
        else:
            fn += 1
    total = len(records)
    positives = tp + fn
    negatives = tn + fp
    return {
        "dataset": "curated_fixture_set",
        "dataset_size": total,
        "phishing_examples": positives,
        "legitimate_examples": negatives,
        "decision_threshold": PHISHING_THRESHOLD,
        "confusion": {"true_positive": tp, "false_positive": fp, "true_negative": tn, "false_negative": fn},
        "accuracy": (tp + tn) / total if total else 0.0,
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "recall": tp / positives if positives else 0.0,
        "false_positive_rate": fp / negatives if negatives else 0.0,
        "note": "A small, hand-labeled development fixture set, not an independently sourced benchmark or a guarantee of real-world performance.",
    }
