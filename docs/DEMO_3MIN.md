# 3-minute demo: Phishing Message & Link Risk Analyzer

**Setup.** Either open the live demo,
<https://web-production-c579bffb.up.railway.app/analyze>, or run it locally
(see "Run it locally" in the README) and open `http://localhost:3000` in a
phone-sized window; it redirects to `/analyze`. No login is needed. The live
demo is deployed from the `hackathon` branch by hand, so it may lag the
latest commit; the local run always matches the source.

## 0:00–0:20 · The problem

"Most of us get messages like these every week. The person reading them
decides in seconds, often in Hindi, often on a phone. Our checker explains
*this* message and says what to do."

## 0:20–1:00 · A Hindi UPI refund scam

1. Tap **UPI refund (Hindi)**.
2. Point at the verdict card:
   - **Scam: do not respond**, score 100;
   - "Looks like: UPI refund / collect scam";
   - a one-sentence summary;
   - the top 3 reasons (OTP request, paytm lookalike domain, brand/link
     mismatch).
3. Toggle **हिं** and **Explain simply** to show the same verdict in plain
   Hindi.
4. Scroll to **Links**. The URL is defanged (`hxxp://paytm-refund-support[.]in`),
   not clickable, and has a **Copy** button.

## 1:00–1:30 · A genuine message stays green

Tap **Real bank OTP**. It shows **Low risk, 0**: "Do not share" is understood
as a negation, not a request. Then tap **Real order update**. It is also low.
Point at the line under the verdict: *no known phishing indicators raised the
risk; this does not guarantee the message is safe.*

"False alarms make people ignore warnings. On our held-out set, which was
never used for tuning, we had zero false positives, and we publish every
miss."

## 1:30–2:10 · Someone already paid

1. Tap **I already clicked, paid or shared an OTP**.
2. Show the checklist:
   - bank on its official number;
   - block cards and UPI;
   - change passwords;
   - **1930**;
   - **cybercrime.gov.in**;
   - **Sanchar Saathi (Chakshu)**.
3. Tap **Download report** to get a one-page printout to take to the bank or
   police.

## 2:10–2:45 · The AI-assistant angle

1. Tap **Email: urgent vendor payment**. It is flagged as CEO / vendor payment
   fraud, and the Reply-To mismatch is caught.
2. Tap **If an AI assistant read this**. The `transfer_funds` action this email
   asks for goes to AgentShield as an untrusted request. It is **BLOCKED**.

"AI email assistants read the same scams. AgentShield sits below the model,
so a scam email cannot make it pay."

## 2:45–3:00 · Trust

- The rules are transparent and run offline by default. The live link check
  is opt-in and SSRF-safe.
- Held-out results: precision 1.00, recall 0.80, below our 0.85 target. It
  is a small hand-written set, so we do not claim real-world rates. On a
  fresh OpenPhish snapshot of bare links (no message text) it caught very
  few, and we say so.
- CI fails if recall or false positives regress.
