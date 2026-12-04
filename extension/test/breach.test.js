// Run with: node test/breach.test.js
const assert = require("node:assert");
const { sha1Hex, splitHash, countFromRange } = require("../breach.js");

(async () => {
  // Known SHA-1 test vector: "password" -> 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
  const hash = await sha1Hex("password");
  assert.strictEqual(hash, "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");

  // Only the 5-character prefix is sent to the server.
  const { prefix, suffix } = splitHash(hash);
  assert.strictEqual(prefix, "5BAA6");
  assert.strictEqual(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");

  // Parse a range response (suffix:count lines).
  const body = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\r\nFFFF:0";
  assert.strictEqual(countFromRange(body, suffix), 3861493);
  assert.strictEqual(countFromRange(body, "ABCDEF0000000000000000000000000000000"), 0);

  console.log("All breach tests passed.");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
