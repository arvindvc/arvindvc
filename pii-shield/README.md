# PII Shield for AI Chat (MVP)

A Chrome extension for US accounting, tax and legal firms. It strips Social Security numbers, EINs, bank details and client names out of text **before** it reaches ChatGPT, Claude, Gemini, Copilot or Perplexity. It also produces a monthly report the firm can file with its Written Information Security Plan (WISP).

All detection runs inside the browser. No server, no account, no data leaves the machine except the redacted text the user chooses to send.

![Paste redacted](docs/paste-redacted.png)

## What it does

| Feature | How |
|---|---|
| **Redact on paste** | Catches the paste before the chat site sees it and inserts the redacted text instead. Works with plain text boxes and rich editors (ProseMirror, etc.). |
| **Consistent placeholders** | `Jane Doe` → `[CLIENT_1]` everywhere in the browser session, so the AI can still reason about "client 1 vs client 2". |
| **Real values on your screen** | Placeholders in AI replies are swapped back to real values **on screen only** and highlighted. The AI never sees them. |
| **Typed-data guard** | If someone *types* an SSN, a banner appears and Enter-to-send is blocked until they click **Redact now**. |
| **Client list** | Paste or import a CSV of client names (people and businesses). Matching is whole-word and case-insensitive. |
| **Audit log + monthly report** | Logs counts, site and time (**never values**). Printable "AI Data Protection Report" with a sign-off line, plus CSV export. |

### Detectors

| Type | Rule (to keep false positives low) |
|---|---|
| SSN / ITIN | `123-45-6789` with SSA validity rules (no 000/666/9xx area, 00 group, 0000 serial); bare 9 digits only near "SSN", "social security", "TIN" |
| EIN | `12-3456789` with an IRS-valid prefix; bare 9 digits only near "EIN"/"FEIN" |
| Routing number | 9 digits near "routing"/"ABA" **and** a valid ABA checksum |
| Account number | 6–17 digits after "account"/"acct" |
| Card number | 13–19 digits, Luhn-valid |
| Date of birth | A date after "DOB", "date of birth" or "born" (other dates are left alone) |
| Email, phone | Standard US formats |
| Client name | From the firm's list |

Dollar amounts, invoice numbers and ordinary dates are deliberately left alone, so the AI stays useful for tax work.

## Install (developer mode)

1. Open `chrome://extensions`, turn on **Developer mode**.
2. **Load unpacked** → choose this `pii-shield` folder.
3. The settings page opens. Add client names, set the firm name, then **Save**.

Works in Chrome, Edge and Brave (any Chromium browser).

## Tests

```bash
node --test tests/detectors.test.js   # 12 detection/tokenization tests
node --test tests/extension.e2e.js    # 7 end-to-end tests: loads the real extension in Chromium (Playwright)
```

The e2e suite serves a fake chat page at `https://chatgpt.com` (intercepted locally). It covers paste into a textarea and a rich editor, blocking Enter on typed SSNs, showing real values in replies, checking that the audit log holds no raw values, and the options, report and popup pages.

## Files

```
manifest.json   MV3 manifest; content script only on AI chat domains; only "storage" permission
detectors.js    detection + tokenization engine (pure JS, shared by every page and Node tests)
content.js      paste/typing interception, on-screen value swap, toast/banner UI
background.js   audit log writer (counts only); lets content scripts use session storage
options.*       settings, client list import, try-it box, activity log
report.*        printable monthly compliance report
popup.*         toolbar popup: on/off + monthly count
```

## Privacy model

- **Placeholder↔value map:** kept in `chrome.storage.session`, which is in memory only and cleared when the browser closes.
- **Client list and settings:** `chrome.storage.local`, on this device only.
- **Audit log:** `{time, site, event, counts per type}`. No values, no message text.
- **Permissions:** `storage` only, with no host permissions beyond the AI chat sites the content script runs on.

## Known limits (next steps)

- **Files, images and PDFs** uploaded to the chat are not scanned yet. Next: intercept file inputs and drag-drop, and extract text from PDFs.
- **Names not on the client list** aren't caught. Next: optional on-device name detection (small NER model via WebAssembly).
- **The chat site's own Copy button** copies the placeholder version.
- **Clicking the Send button** (rather than pressing Enter) after *typing* PII shows a warning but doesn't block. Paste is always redacted.
- **Rolling out to a whole firm:** Chrome Web Store listing plus Google Admin / Intune force-install policy, and a small backend so the owner sees every seat's report in one place. That's the paid tier.

## Positioning (for the landing page)

> **Let your staff use ChatGPT this tax season without leaking a single SSN.**
> Installs in 2 minutes. Redacts client data before it leaves the browser. Gives you a monthly report for your WISP.

Target: 5–50 person CPA, EA and tax-prep firms. They're covered by the FTC Safeguards Rule and must keep a WISP. Price idea: $12/user/month, $99/month minimum, free 14-day trial during tax season.

*This tool supports a firm's safeguards. It is not legal advice and does not by itself establish compliance.*
