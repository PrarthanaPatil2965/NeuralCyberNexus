# Phishing Analyzer

The workspace phishing analyzer is separate from Document Lab. Document Lab
looks for instructions embedded in untrusted files. Phishing Analyzer looks
for message and link signals such as credential requests, pressure, payment
requests, impersonation, suspicious attachment types, lookalike domains,
shorteners, and insecure transport.

## Risk score

The analyzer adds the visible points for each matched signal and caps the
result at 100. The bands are Low (0–24), Medium (25–49), High (50–74), and
Critical (75–100). A score of 50 or higher is treated as likely phishing in
the fixture evaluation. Each finding includes the exact matched phrase, points,
and a short explanation. These are triage heuristics, not proof of sender
identity or proof that an unflagged message is safe.

## Live URL checks

Live redirect inspection is requested explicitly from the analyzer screen. It
checks up to three links and four redirects within an eight-second connection
budget; DNS lookup time is managed by the operating system. It
uses a HEAD request for each host/path, omits the query string, sends no
cookies or credentials, and does not read a response body. Each hostname is resolved before connecting; the
connection is pinned to a checked public address. Local, reserved, private,
loopback, link-local, multicast, non-standard-port, and non-HTTP(S) targets are
not followed. Redirect destinations are revalidated before each request.

This is a bounded redirect check, not a reputation lookup. Some sites respond
differently to HEAD than to browser GET requests. The analyzer does not execute
JavaScript, inspect page content, or prove that a site is safe. HTTPS encrypts
a connection but does not establish that a domain is trustworthy.

## Labeled fixtures

`agentshield/data/phishing_messages.jsonl` contains a small, balanced English
and Hindi development fixture set. Run the local evaluation with:

```powershell
python scripts/evaluate_phishing.py
```

The fixture metrics help catch obvious false positives during development.
They are not an independently sourced benchmark and should not be presented as
real-world detection rates.
