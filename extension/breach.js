// AI Guard breach checks.
// Two checks, both started only when the user clicks in the popup:
//  1. Password check (Pwned Passwords, free, no key). Only the first 5 hex
//     characters of the SHA-1 hash leave the browser (k-anonymity).
//  2. Email breach check (Have I Been Pwned v3, needs the user's own API key).
//     The email address is sent to HIBP, so the popup asks for consent first.
// This is NOT dark web monitoring. It reports known breaches that HIBP has indexed.

const PWNED_PASSWORDS_BASE = "https://api.pwnedpasswords.com/range/";
const HIBP_BREACHED_ACCOUNT = "https://haveibeenpwned.com/api/v3/breachedaccount/";

async function sha1Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-1", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
}

// Splits a SHA-1 hash into the prefix sent to the server and the suffix kept local.
function splitHash(sha1) {
  return { prefix: sha1.slice(0, 5), suffix: sha1.slice(5) };
}

// The range API returns lines like "SUFFIX:COUNT". Find our suffix in them.
function countFromRange(responseText, suffix) {
  for (const line of responseText.split(/\r?\n/)) {
    const [hashSuffix, count] = line.trim().split(":");
    if (hashSuffix === suffix) {
      return Number(count) || 0;
    }
  }
  return 0;
}

async function checkPasswordBreached(password) {
  const { prefix, suffix } = splitHash(await sha1Hex(password));
  const res = await fetch(PWNED_PASSWORDS_BASE + prefix, {
    headers: { "Add-Padding": "true" }
  });
  if (!res.ok) throw new Error(`Password check failed: HTTP ${res.status}`);
  const count = countFromRange(await res.text(), suffix);
  return { breached: count > 0, count };
}

// Returns an array of breach names, or [] if none. Throws on other errors.
// HIBP returns 404 when an address has no known breaches.
async function checkEmailBreaches(email, apiKey) {
  if (!apiKey) throw new Error("An HIBP API key is required for email checks.");
  const res = await fetch(
    HIBP_BREACHED_ACCOUNT + encodeURIComponent(email) + "?truncate=true",
    {
      headers: {
        "hibp-api-key": apiKey,
        "user-agent": "ai-guard-prototype"
      }
    }
  );
  if (res.status === 404) return [];
  if (res.status === 401) throw new Error("The HIBP API key was rejected.");
  if (res.status === 429) throw new Error("Rate limit reached. Try again in a minute.");
  if (!res.ok) throw new Error(`Email check failed: HTTP ${res.status}`);
  const breaches = await res.json();
  return breaches.map((b) => b.Name);
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { sha1Hex, splitHash, countFromRange };
}
