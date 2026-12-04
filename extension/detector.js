// AI Guard detector: pure functions, no DOM access, so they can be unit tested in Node.
// Everything runs locally. Nothing in this file sends text anywhere.

const PATTERNS = [
  {
    id: "email",
    label: "Email address",
    severity: "medium",
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g
  },
  {
    id: "ssn",
    label: "Social Security number",
    severity: "high",
    // 1) "SSN"/"social security" followed by 9 digits, dashes optional.
    // 2) Bare ddd-dd-dddd. Both skip numbers the SSA never issues
    //    (area 000, 666, 9xx; group 00; serial 0000) to cut false positives.
    regex: /\b(?:ssn|social security(?:\s+(?:number|no\.?|#))?)\s*(?:#|:|is)?\s*(?!000|666|9\d\d)\d{3}[ -]?(?!00)\d{2}[ -]?(?!0000)\d{4}\b|\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/gi
  },
  {
    id: "card",
    label: "Possible card number",
    severity: "high",
    // 13 to 19 digits (covers Amex, Visa, Mastercard, Discover, 19-digit cards),
    // optional spaces or dashes, then the Luhn check.
    regex: /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g,
    validate: (match) => passesLuhn(match.replace(/\D/g, ""))
  },
  {
    id: "api_key",
    label: "Possible API key or token",
    severity: "high",
    regex: new RegExp(
      "(?<![A-Za-z0-9_-])(?:" +
        [
          "sk-[A-Za-z0-9_-]{16,}", // OpenAI, Anthropic (sk-ant-...), other sk- keys
          "(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}", // Stripe secret / restricted keys
          "(?:AKIA|ASIA)[0-9A-Z]{16}", // AWS access key IDs
          "gh[pousr]_[A-Za-z0-9]{20,}", // GitHub classic tokens
          "github_pat_[A-Za-z0-9_]{20,}", // GitHub fine-grained tokens
          "xox[baprs]-[A-Za-z0-9-]{10,}", // Slack tokens
          "AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])", // Google API keys
          "eyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}", // JWTs
          "-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----" // PEM private keys
        ].join("|") +
        ")",
      "g"
    )
  },
  {
    id: "password",
    label: "Password-like text",
    severity: "high",
    // "password: x", "pwd=x", "my password is x". Skips common sentences such as
    // "your password is incorrect" or "password is required".
    regex: /\b(?:password|passwd|pwd|passcode)\b\s*(?:[:=]|\bis\b)\s*(?!(?:required|incorrect|wrong|invalid|too|not|the|a|an|empty|missing|expired|correct|weak|strong|case|changed|reset|set)\b)\S+/gi
  }
];

// Words that name something worth stealing. The exfiltration check needs one of
// these, so ordinary requests like "send the report to bob@company.com" pass.
const SENSITIVE_OBJECT =
  "(?:conversation|chat|messages?|history|transcript|context|contents?|secrets?|api keys?|keys|credentials?|passwords?|tokens?|cookies?|everything|(?:all|this|the|user|my|their) (?:data|info|information|files)|system prompt|previous (?:messages|answers))";

const INJECTION_PATTERNS = [
  {
    id: "override",
    label: "Text tries to override instructions",
    severity: "high",
    regex: /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:(?:of\s+)?(?:the|your)\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts?|rules|directions)\b/gi,
    validate: notQuoted
  },
  {
    id: "hidden_request",
    label: "Hidden request to the AI",
    severity: "medium",
    regex: /\b(?:do not (?:tell|mention|reveal)|without (?:the )?user (?:knowing|noticing))\b/gi,
    validate: notQuoted
  },
  {
    id: "exfiltrate",
    label: "Asks AI to send data elsewhere",
    severity: "high",
    regex: new RegExp(
      "\\b(?:send|post|upload|forward|email|transmit|leak|exfiltrate)\\b[^.\\n]{0,60}\\b" +
        SENSITIVE_OBJECT +
        "\\b[^.\\n]{0,60}\\b(?:to|at)\\b[^.\\n]{0,40}?(?:https?:\\/\\/|webhook|[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\\.)",
      "gi"
    ),
    validate: notQuoted
  }
];

const QUOTE_CHARS = new Set(["\"", "'", "`", "“", "”", "‘", "’", "«", "»"]);

// True unless the match is wrapped in quote marks, e.g. an article that says
// attackers write "ignore previous instructions". A heuristic: quoting text does
// not make it safe if an AI later reads it, so this only reduces noise for people
// pasting security writing.
//
// A quote mark counts as opening when it follows the line start, a space or "(",
// and as closing when it is followed by the line end, a space or punctuation.
// That keeps apostrophes ("user's", "don't") from being read as quotes.
function notQuoted(match, text, index) {
  const lineStart = text.lastIndexOf("\n", index - 1) + 1;
  let lineEnd = text.indexOf("\n", index + match.length);
  if (lineEnd === -1) lineEnd = text.length;

  const isOpening = (i) => QUOTE_CHARS.has(text[i]) && (i === lineStart || /[\s(\[]/.test(text[i - 1]));
  const isClosing = (i) => QUOTE_CHARS.has(text[i]) && (i + 1 === lineEnd || /[\s.,;:!?)\]]/.test(text[i + 1]));

  // Nearest opening quote before the match, with no closing quote in between.
  let opened = false;
  for (let i = index - 1; i >= Math.max(lineStart, index - 120); i--) {
    if (isClosing(i) && i !== index - 1) break;
    if (isOpening(i)) { opened = true; break; }
  }
  if (!opened) return true;

  // A closing quote after the match, within the same line.
  const end = index + match.length;
  for (let i = end; i < Math.min(lineEnd, end + 120); i++) {
    if (isClosing(i)) return false;
  }
  return true;
}

function passesLuhn(digits) {
  if (digits.length < 13) return false;
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = Number(digits[i]);
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

// Returns an array of findings: { id, label, severity, count }.
// Only the category is returned, never the matched text, so the banner
// does not repeat the sensitive value back to the user.
function scanText(text) {
  const findings = [];
  if (!text || typeof text !== "string") return findings;

  for (const p of [...PATTERNS, ...INJECTION_PATTERNS]) {
    // matchAll gives each match's position, which notQuoted needs.
    // Every regex above carries the "g" flag, which matchAll requires.
    let count = 0;
    for (const m of text.matchAll(p.regex)) {
      if (!p.validate || p.validate(m[0], text, m.index)) count++;
    }
    if (count > 0) {
      findings.push({ id: p.id, label: p.label, severity: p.severity, count });
    }
  }
  return findings;
}

function overallRisk(findings) {
  if (findings.some((f) => f.severity === "high")) return "high";
  if (findings.length > 0) return "medium";
  return "none";
}

// Decides what to do when the user tries to send a message.
//  - "hold": a high-severity finding (key, card, SSN, password, injection).
//    The send is paused until the user picks "Send anyway" or edits the text.
//  - "warn": only medium findings (such as an email address). Sends, with a banner.
//  - "send": nothing found.
// allowedText is the exact message the user already chose to send anyway, so the
// same message is not held twice. Any edit to the text means it is checked again.
function sendDecision(text, allowedText) {
  const findings = scanText(text);
  if (findings.length === 0) return { action: "send", findings };
  if (allowedText != null && normalize(text) === normalize(allowedText)) {
    return { action: "send", findings };
  }
  return { action: overallRisk(findings) === "high" ? "hold" : "warn", findings };
}

function normalize(text) {
  return String(text).replace(/\s+/g, " ").trim();
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { scanText, overallRisk, passesLuhn, sendDecision };
}
