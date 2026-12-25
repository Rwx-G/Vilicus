// Story 7.8: the events of the change stream, in whatever pieces they come.
import assert from "node:assert/strict";
import { test } from "node:test";

import { Events } from "../src/api/events.ts";
import { isChanged } from "../src/api/request.ts";

const bytesOf = (text) => new TextEncoder().encode(text);

test("an event is given once it is whole, wherever the pieces are cut", () => {
  const sent = bytesOf('data: {"a":"\u00e9"}\n\n:\n\ndata: 1\n\ndata: 2\n\ndata: 3');
  const expected = ['{"a":"\u00e9"}', "1", "2"];
  for (let length = 1; length <= sent.length; length += 1) {
    const events = new Events();
    const given = [];
    for (let start = 0; start < sent.length; start += length) {
      given.push(...events.endedBy(sent.subarray(start, start + length)));
    }
    assert.deepEqual(given, expected, String(length));
  }
});

test("what the Gateway does not write is no event", () => {
  for (const sent of ["event: a\ndata: 1\n\n", "data: 1\ndata: 2\n\n", "data:1\n\n", "\n\n", "id: 1\n\n"]) {
    assert.throws(() => new Events().endedBy(bytesOf(sent)), RangeError, sent);
  }
  assert.throws(() => new Events().endedBy(Uint8Array.of(0xff)), TypeError);
  const endless = new Events();
  assert.throws(() => {
    for (;;) {
      endless.endedBy(new Uint8Array(10_000).fill(0x61));
    }
  }, RangeError);
});

test("a notice is one of the declared type, and nothing else", () => {
  const id = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f";
  const good = { everything: false, records: [{ id, version: "1" }] };
  assert.ok(isChanged(good));
  assert.ok(isChanged({ ...good, later: 1 }), "a field that this client does not know");
  for (const other of [
    null,
    [],
    {},
    { ...good, everything: 1 },
    { ...good, records: undefined },
    { ...good, records: {} },
    { ...good, records: [null] },
    { ...good, records: [{ id }] },
    { ...good, records: [{ id, version: 1 }] },
    { ...good, records: [{ id: 1, version: "1" }] },
  ]) {
    assert.ok(!isChanged(other), JSON.stringify(other));
  }
});
