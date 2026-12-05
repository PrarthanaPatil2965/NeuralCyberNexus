# Check every incoming SMS automatically (Android)

When an SMS arrives, your phone sends its text to the checker and shows the
risk level as a notification. It uses the free app **MacroDroid** and the
phone-friendly route `/api/public/sms`.

## The route

```text
POST https://<your-site>/api/public/sms        (add ?lang=hi for Hindi)
Content-Type: text/plain
Origin: https://<your-site>

<the SMS text, exactly as received>
```

The reply is one line:

```text
🚨 CRITICAL 100/100 · Fake KYC / account update · This looks like a fake KYC ...
✅ LOW 0/100 · No known phishing indicators were detected. This does not guarantee the message is safe.
```

The level word (`LOW`, `MEDIUM`, `HIGH` or `CRITICAL`) is always in English
capitals, so the automation can branch on it even when the reply is in Hindi.
Errors start with `ERROR:`. The checker does not store messages.

## Setup in MacroDroid

1. Install **MacroDroid** from the Play Store and open it. Allow it to read
   SMS and to post notifications when asked.
2. Tap **Add Macro**.
3. **Trigger:** tap **+**, search for **SMS Received**, and choose **Any
   number**.
4. **Action 1:** tap **+**, search for **HTTP Request**, and set:
   - **Method:** `POST`
   - **URL:** `https://<your-site>/api/public/sms`
     (add `?lang=hi` at the end for Hindi)
   - **Headers:** add `Origin` = `https://<your-site>`
   - **Content body:** type **Text** (`text/plain`), content `[sms_message]`
     (pick it from the magic-text list)
   - **Save response body** to a new string variable named `verdict`
5. **Action 2:** search for **Display Notification**. Title `Scam check`,
   text `[lv=verdict]`.
6. *(Optional, fewer alerts)* Put Action 2 inside an **If** block with the
   condition *Variable `verdict` contains `CRITICAL`* **or** *contains
   `HIGH`*, so you are only alerted about likely scams.
7. Name the macro (e.g. `Scam check`) and save it.

**Test it:** send yourself an SMS such as
`Your SBI KYC is pending. Update now at http://sbi-kyc-update.xyz or your account will be blocked.`
A notification starting with 🚨 should appear within a few seconds.

## Privacy

Every SMS that matches the trigger is sent to the server, including real
bank OTPs. The checker keeps no copy, but to send less:

- Add a trigger constraint so only messages containing `http`, `www`, `.in`
  or `.com` are checked (most scam SMS carry a link), **or**
- exclude your bank's sender IDs (e.g. `HDFCBK`, `SBIINB`).

## Limits

- By default 20 checks per minute per client (shared with the web page).
- Free hosting may sleep when idle; the first check after a pause can take
  longer.
- A `LOW` result means no known phishing indicator raised the risk. It is not
  proof that a message is safe, and a message that is only a bare link
  usually scores `LOW` (see docs/BENCHMARK_PHISHING.md).
