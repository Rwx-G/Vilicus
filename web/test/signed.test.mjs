// Story 7.7, AC2 and AC8: what the browser signs is what the Core verifies. The vectors are made by vilicus-proto.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";

import { base64UrlFromBytes, bytesFromBase64Url } from "../src/api/values.ts";
import { openingBytes, possessionBytes, requestBytes } from "../src/signed.ts";
import { codeDigits, numberOf, sentDigits } from "../src/pair-number.ts";
import { notPairingCodes, pairings, signedOpenings, signedRequests } from "./samples.generated.ts";

test("a request is signed as the bytes that the Core makes of it", () => {
  assert.ok(signedRequests.length > 0);
  for (const { session, counter, method, path, body, bytes } of signedRequests) {
    const hash = createHash("sha256").update(body).digest();
    const made = requestBytes(bytesFromBase64Url(session), counter, method, path, hash);
    assert.equal(base64UrlFromBytes(made), bytes, path);
  }
});

// Story 9.7, AC2.
test("the number a browser shows for its key is the one the Core has", async () => {
  assert.ok(pairings.length > 0 && notPairingCodes.length > 0);
  for (const { typed, digits, sent, key, number } of pairings) {
    assert.equal(codeDigits(typed), digits);
    assert.equal(sentDigits(digits), sent);
    assert.equal(await numberOf(digits, key), number, typed);
  }
  for (const typed of notPairingCodes) {
    assert.equal(codeDigits(typed), null, typed);
  }
});

test("so are the opening of a session and the pairing of a device", () => {
  const { device, nonce, opening, context, key, possession } = signedOpenings;
  assert.equal(base64UrlFromBytes(openingBytes(device, bytesFromBase64Url(nonce))), opening);
  const made = possessionBytes(new TextEncoder().encode(context), bytesFromBase64Url(key));
  assert.equal(base64UrlFromBytes(made), possession);
});
