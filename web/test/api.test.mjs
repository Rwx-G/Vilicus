// Story 7.2: the vectors of crates/vilicus-proto/src/client/tests.rs, as JavaScript sees them. The compiler has
// checked the values of samples.generated.ts against the generated types before this runs.
import assert from "node:assert/strict";
import { test } from "node:test";

import { routes } from "../src/api/client-api.generated.ts";
import * as values from "../src/api/values.ts";
import * as samples from "./samples.generated.ts";

test("JavaScript writes the JSON the Core writes, and reads the same value from it", () => {
  assert.ok(samples.accepted.length > 0);
  assert.equal(samples.accepted.length, samples.acceptedJson.length);
  samples.accepted.forEach((sample, index) => {
    assert.equal(JSON.stringify(sample), samples.acceptedJson[index]);
    assert.deepEqual(JSON.parse(samples.acceptedJson[index]), sample);
  });
});

test("a number JavaScript rounds is among those the Core refuses", () => {
  const rounded = samples.refusedJson.filter(([, json]) => {
    const [, small] = /"small":(\d+)/.exec(json) ?? [];
    return small !== undefined && String(Number(small)) !== small;
  });
  assert.ok(rounded.length > 0);
});

test("an instant is what Date reads and writes", () => {
  for (const [text, milliseconds] of samples.instants) {
    assert.equal(Date.parse(text), milliseconds);
    assert.equal(new Date(milliseconds).toISOString(), text);
  }
});

test("a 64-bit integer keeps each of its digits", () => {
  for (const [value, text] of samples.integers) {
    assert.equal(values.uint64FromBigInt(value), text);
    assert.equal(values.bigIntFromUint64(text), value);
  }
  for (const text of samples.notUint64) {
    assert.throws(() => values.bigIntFromUint64(text), RangeError, text);
  }
  for (const value of [-1n, 2n ** 64n]) {
    assert.throws(() => values.uint64FromBigInt(value), RangeError);
  }
});

test("bytes have one text", () => {
  for (const [bytes, text] of samples.byteStrings) {
    assert.equal(values.base64UrlFromBytes(Uint8Array.from(bytes)), text);
    assert.deepEqual([...values.bytesFromBase64Url(text)], bytes);
  }
  for (const text of samples.notBase64Url) {
    assert.throws(() => values.bytesFromBase64Url(text), text);
  }
});

test("the table of routes says how each is called", () => {
  assert.deepEqual(routes.instance, { method: "GET", path: "/api/v1/instance", changesState: false });
});
