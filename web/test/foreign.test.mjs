// What a member decides by may hold a text that somebody else wrote: nothing in it is hidden, and nothing turns the
// text around it.
import assert from "node:assert/strict";
import { test } from "node:test";

import { piecesOf } from "../src/foreign.ts";

const drawn = (value) => piecesOf(value).map(({ shown, isMark }) => (isMark ? `[${shown}]` : shown)).join("");

test("an ordinary text is shown as it is", () => {
  const texts = [
    "a",
    "L\u2019\u00e9t\u00e9\u202f: 10\u00a0% <b>&amp;</b>",
    "\u05e9\u05dc\u05d5\u05dd",
    "one line\nanother",
    // Emoji that hold characters which are marked elsewhere: a heart, a family, a flag, a keycap.
    "\u2764\ufe0f",
    "\u{1f468}\u200d\u{1f469}\u200d\u{1f467}",
    "\u{1f3f4}\u{e0067}\u{e0062}\u{e0073}\u{e0063}\u{e0074}\u{e007f}",
    "1\ufe0f\u20e3",
    "a ".repeat(100_000),
  ];
  for (const text of texts) {
    assert.deepEqual(piecesOf(text), [{ shown: text, isMark: false }], text.slice(0, 20));
  }
  assert.deepEqual(piecesOf(""), []);
});

test("each character that nobody sees, or that turns a text, has a mark in its place", () => {
  assert.equal(drawn("pay \u202e01"), "pay [U+202E]01");
  assert.equal(drawn("\0a\r\t"), "[U+0000]a[U+000D][U+0009]");
  // Every one of the kinds that the Unicode data has.
  let marked = 0;
  for (let code = 0; code <= 0x10ffff; code += 1) {
    const one = String.fromCodePoint(code);
    const isOdd = /[\p{Bidi_Control}\p{Default_Ignorable_Code_Point}\p{C}\p{Zl}\p{Zp}\u2800]/u.test(one) && one !== "\n";
    const pieces = piecesOf(`a${one}b`);
    assert.equal(pieces.length === 3 && pieces[1].isMark, isOdd, code.toString(16));
    marked += isOdd ? 1 : 0;
  }
  assert.ok(marked > 0);
  // One that belongs to an emoji is marked where there is none.
  assert.equal(drawn("a\ufe0fb\u200dc"), "a[U+FE0F]b[U+200D]c");
  assert.equal(drawn("\u2764\ufe0f\ufe0f"), "\u2764\ufe0f[U+FE0F]");
});
