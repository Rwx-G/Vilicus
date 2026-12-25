// Story 7.6: what a member is shown before they confirm is read of the bytes the Core executes. The vectors of the
// encoding are those that vilicus-proto replays.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { bytesOf, decodeCbor, fieldsOf, textOf } from "../src/api/cbor.ts";
import { base64UrlFromBytes, bytesFromBase64Url } from "../src/api/values.ts";
import { readingOf } from "../src/asked.ts";
import { stepUp } from "./samples.generated.ts";

const vectors = (name) => {
  const path = `../../crates/vilicus-proto/tests/data/canonical-cbor/${name}.json`;
  return JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8")).items;
};

/** The value that the notation of the vectors says, or nothing when it has a key that is no text. */
function valueOf(notation) {
  const [[kind, given]] = Object.entries(notation);
  switch (kind) {
    case "int":
      return BigInt(given);
    case "bytes":
      return Uint8Array.fromHex(given);
    case "text":
      return given;
    case "array":
      return given.map(valueOf);
    case "map":
      return new Map(
        given.map(([key, value]) => {
          if (!Object.hasOwn(key, "text")) {
            throw new Error("no text");
          }
          return [key.text, valueOf(value)];
        }),
      );
    case "simple":
      return { true: true, false: false, null: null }[given];
    default:
      assert.fail(kind);
  }
}

test("the canonical encoding is read as the Core writes it", () => {
  let read = 0;
  let refused = 0;
  for (const { id, hex, value } of vectors("corpus")) {
    let expected;
    try {
      expected = valueOf(value);
    } catch {
      refused += 1;
      assert.throws(() => decodeCbor(Uint8Array.fromHex(hex)), RangeError, id);
      continue;
    }
    read += 1;
    assert.deepEqual(decodeCbor(Uint8Array.fromHex(hex)), expected, id);
  }
  assert.ok(read > 0 && refused > 0);
});

test("what the Core refuses to read is not read here either, but for the form of a text", () => {
  const items = vectors("invalid");
  assert.ok(items.length > 0);
  for (const { name, hex, rule } of items) {
    const read = () => decodeCbor(Uint8Array.fromHex(hex));
    if (rule === "text in NFC") {
      assert.doesNotThrow(read, name);
    } else {
      assert.throws(read, name);
    }
  }
});

test("a value is read as deep as the Core reads one", () => {
  const nested = (depth) => Uint8Array.from([...Array(depth).fill(0x81), 0xf6]);
  assert.doesNotThrow(() => decodeCbor(nested(32)));
  assert.throws(() => decodeCbor(nested(33)), /too deep/);
  const maps = (depth) => Uint8Array.from([...Array(depth).fill([0xa1, 0x60]).flat(), 0xf6]);
  assert.doesNotThrow(() => decodeCbor(maps(32)));
  assert.throws(() => decodeCbor(maps(33)), /too deep/);
});

test("a length that is not said is refused, whatever follows, and so is one that goes past the end", () => {
  for (const kind of [0, 1, 2, 3, 4, 5]) {
    for (const short of [28, 29, 30, 31]) {
      const width = 2 ** (short - 24);
      const bytes = Uint8Array.of(kind * 32 + short, 1, ...Array(width - 1).fill(0));
      assert.throws(() => decodeCbor(bytes), /not said/, `${kind} ${short}`);
    }
    if (kind > 1) {
      const most = Uint8Array.of(kind * 32 + 27, ...Array(8).fill(0xff), 0xf6);
      assert.throws(() => decodeCbor(most), kind < 5 ? /too early/ : /no text/, `${kind}`);
    }
  }
});

test("a byte order mark is not lost from a text", () => {
  assert.equal(decodeCbor(Uint8Array.of(0x64, 0xef, 0xbb, 0xbf, 0x61)), "\ufeffa");
});

test("a value of another type is no text and no bytes", () => {
  const values = [1n, "a", Uint8Array.of(1), ["a"], new Map(), true, false, null];
  for (const value of values) {
    const isText = typeof value === "string";
    const isBytes = value instanceof Uint8Array;
    if (isText) {
      assert.deepEqual(textOf(value), { foreign: value });
    } else {
      assert.throws(() => textOf(value), String(value));
    }
    if (isBytes) {
      assert.equal(bytesOf(value), value);
    } else {
      assert.throws(() => bytesOf(value), String(value));
    }
  }
});

const understand = (parameters) => textOf(fieldsOf(parameters, ["text"])("text"));
const prompt = { request_id: "a", request: stepUp.request, challenge: "a", rp_id: "a", timeout_seconds: 1 };

test("a confirmation shows what the bytes of its request say", () => {
  const reading = readingOf(prompt, stepUp.action, understand);
  assert.deepEqual(reading.what, { foreign: stepUp.text });
  assert.deepEqual(reading.given, prompt);
});

test("what was read stays what is confirmed when the prompt is changed", () => {
  const given = { ...prompt };
  const reading = readingOf(given, stepUp.action, understand);
  given.request = "AA";
  assert.equal(reading.given.request, stepUp.request);
});

test("a request that this client cannot show has nothing to confirm", () => {
  const bytes = bytesFromBase64Url(stepUp.request);
  const other = (change) => ({ ...prompt, request: base64UrlFromBytes(change(bytes)) });
  assert.equal(readingOf(prompt, "testbed.other", understand), null, "another action");
  assert.equal(readingOf(other((all) => all.slice(0, -1)), stepUp.action, understand), null, "cut");
  assert.equal(readingOf(other((all) => Uint8Array.of(...all, 0)), stepUp.action, understand), null, "longer");
  assert.equal(readingOf({ ...prompt, request: "?" }, stepUp.action, understand), null, "no bytes");
  for (const names of [[], ["other"], ["text", "other"]]) {
    const read = (parameters) => fieldsOf(parameters, names);
    assert.equal(readingOf(prompt, stepUp.action, read), null, `fields ${names}`);
  }
  // A request with a field more than this client knows.
  const more = Uint8Array.of(0xa5, ...bytes.slice(1), 0x6a, ...new TextEncoder().encode("parameterz"), 0xf6);
  assert.ok(decodeCbor(more).has("parameterz"));
  assert.equal(readingOf(other(() => more), stepUp.action, understand), null, "a field more");
});
