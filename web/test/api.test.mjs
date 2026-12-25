// Story 7.2: the vectors of crates/vilicus-proto/src/client/tests.rs, as JavaScript sees them. The compiler has
// checked the values of samples.generated.ts against the generated types before this runs.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { routes } from "../src/api/client-api.generated.ts";
import { ANSWER_MS } from "../src/api/request.ts";
import * as values from "../src/api/values.ts";
import * as older from "./older-client.ts";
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

test("an answer has longer than the Gateway waits for a place and then for the Core", () => {
  const gateway = readFileSync(new URL("../../crates/vilicus-gateway/src/client.rs", import.meta.url), "utf8");
  const [place, answer] = ["PLACE", "ANSWER"].map((name) => {
    const [, seconds] = new RegExp(`^const ${name}: Duration = Duration::from_secs\\((\\d+)\\);$`, "m").exec(gateway);
    return Number(seconds);
  });
  assert.ok(ANSWER_MS > (place + answer) * 1000);
});

test("an instant is what Date reads and writes, from year 0 to 9999", () => {
  for (const [text, milliseconds] of samples.instants) {
    assert.equal(values.dateFromTimestamp(text).getTime(), milliseconds);
    assert.equal(values.timestampFromDate(new Date(milliseconds)), text);
  }
  for (const text of samples.notInstants) {
    assert.throws(() => values.dateFromTimestamp(text), RangeError, text);
  }
  const times = samples.instants.map(([, milliseconds]) => milliseconds);
  for (const outside of [Math.min(...times) - 1, Math.max(...times) + 1, NaN]) {
    assert.throws(() => values.timestampFromDate(new Date(outside)), RangeError);
  }
});

test("an id is taken in its one text", () => {
  for (const text of samples.ids) {
    assert.equal(values.idFromText(text), text);
  }
  for (const text of samples.notIds) {
    assert.throws(() => values.idFromText(text), RangeError, text);
  }
});

test("a call has a new id each time, in the form the Core reads", () => {
  const form = samples.change.call_id.replaceAll(/[0-9a-f]/g, "x");
  const ids = Array.from({ length: 100 }, () => values.newCallId());
  assert.equal(new Set(ids).size, ids.length);
  for (const id of ids) {
    assert.equal(id.replaceAll(/[0-9a-f]/g, "x"), form);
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

test("an error of a newer server is handled without a case of its own", () => {
  const newer = { code: "newer.code", message_key: "error.newer.code", retry_class: "newer_class" };
  assert.equal(older.mayBeSentAgain(newer), false);
  assert.equal(older.mayBeSentAgain({ ...newer, retry_class: "retryable" }), true);
  assert.equal(older.isMissing(newer), false);
});

test("the table of routes says how each is called", () => {
  const { method, path } = routes.instance;
  assert.deepEqual([method, path], ["GET", "/api/v1/instance"]);
  assert.deepEqual(routes.instance, { method, path, takesId: false, changesState: false, inSession: false });
  assert.equal(routes.session.inSession, true);
});
