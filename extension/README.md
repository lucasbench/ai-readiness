# AI Guard (Prototype)

A small Chrome extension that warns you before you paste personal data or suspicious instructions into an AI chat (ChatGPT, Claude, Gemini, Microsoft Copilot).

It is a first working example, not a finished product.

## What it does

- Flags email addresses, Social Security numbers, card-like numbers (checked with the Luhn test), API keys, and password-like text.
- Flags common prompt-injection phrases such as "ignore previous instructions."
- **On paste:** shows a heads-up banner. It never blocks the paste.
- **On send (v0.3.0):** checks the whole message, typed or pasted, when you press Enter or click the send button.
  - **API key, card, SSN, password or injection phrase:** the send is paused. Choose **Edit message** or **Send anyway**. You always decide; "Send anyway" lets that exact message through once, and any edit means it is checked again.
  - **Email address only:** the message is sent, with a banner afterwards.
- Banners list the categories found and never repeat the sensitive value.

### Detection rules (v0.2.1)

- **API keys and tokens:** OpenAI and Anthropic (`sk-`), Stripe (`sk_live_`, `sk_test_`, `rk_…`), AWS (`AKIA`, `ASIA`), GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), Slack (`xox…`), Google (`AIza`), JWTs, and PEM private keys.
- **Passwords:** `password: x`, `pwd=x` and sentences like "my password is x". Common UI text such as "your password is incorrect" is ignored.
- **Cards:** 13 to 19 digits with any spacing, Luhn-checked.
- **SSNs:** `123-45-6789`, or 9 digits after "SSN" or "social security". Numbers the SSA never issues (area 000, 666, 9xx) are ignored.
- **Exfiltration:** only when something worth stealing is named (conversation, history, keys, credentials, "all the data"…) and sent to a URL, webhook or email address. "Send the report to bob@company.com" no longer triggers it.
- **Quoted examples:** injection phrases inside quotes ("attackers write 'ignore previous instructions'") are skipped. This cuts noise for people pasting security articles, but it also means an attacker could wrap a phrase in quotes to avoid the warning.

## Breach checks (popup)

Click the AI Guard toolbar icon to open the popup.

- **Password check:** uses the free Pwned Passwords range API. Your browser hashes the password with SHA-1 and sends only the first 5 characters. The password itself never leaves the browser.
- **Email check:** uses the Have I Been Pwned v3 API. This needs your own HIBP API key (a paid subscription), and it sends your email address to HIBP, so the popup requires you to tick a consent box first. Nothing is saved.
- **Limit:** this checks breaches HIBP has indexed. It does not monitor the dark web, and a clean result does not mean your data was never exposed.

## What it does not do (yet)

- It does not scan pages or documents you upload or visit.
- The send check depends on each site's send button and chat box. If a site changes its layout, Enter is still checked, and "Send anyway" falls back to "Press Enter to send". Tested so far on a local imitation page only, not on the live ChatGPT, Claude, Gemini or Copilot sites. Copilot's send button label is a guess; when a site's label is unknown, a submit button in the chat box's form is used instead.
- It has no server, no account, and no analytics. Text checks run in your browser. The breach checks contact Pwned Passwords and HIBP only when you click.
- Detection is pattern-based, so it will miss things and sometimes flag harmless text.

## Install (developer mode)

1. Open `chrome://extensions` and turn on **Developer mode**.
2. Click **Load unpacked** and select this folder.
3. Open ChatGPT, Claude, Gemini or Copilot and paste something like a fake card number to see the banner.

## Run the tests

```
node test/detector.test.js
node test/breach.test.js
```

## Files

- `manifest.json`: Chrome extension settings (Manifest V3).
- `detector.js`: pattern checks. Pure functions, easy to test.
- `content.js`: watches paste events and shows the banner.
- `banner.css`: banner styling.
- `breach.js`, `popup.html`, `popup.js`: breach checks and the toolbar popup.
- `test/breach.test.js`: tests for the hashing and range parsing.
- `test/detector.test.js`: tests for the checks.

## Next steps

- Add a settings page so users can choose which categories to check.
- Measure false positives and false negatives on a labeled sample.
- Scan uploaded files and pages, not just pasted text.
- Publish a privacy statement that describes exactly what is stored (currently nothing).
