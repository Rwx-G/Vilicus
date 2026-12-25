// Story 7.3: each pair of colours that stand on each other has the contrast WCAG 2.2 asks of it, in both schemes.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const css = readFileSync(new URL("../src/client.css", import.meta.url), "utf8");
const colours = Object.fromEntries(
  [...css.matchAll(/--([\w-]+): light-dark\((#[0-9a-f]{6}), (#[0-9a-f]{6})\);/g)].map(([, name, light, dark]) => {
    return [name, { light, dark }];
  }),
);

/** WCAG 2.2, relative luminance and contrast ratio. */
function luminance(colour) {
  const [red, green, blue] = [1, 3, 5].map((at) => {
    const part = Number.parseInt(colour.slice(at, at + 2), 16) / 255;
    return part <= 0.04045 ? part / 12.92 : ((part + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
}
function contrast(one, other) {
  const [low, high] = [luminance(one), luminance(other)].sort((a, b) => a - b);
  return (high + 0.05) / (low + 0.05);
}

const TEXT = 4.5;
const SHAPE = 3;
const PAIRS = [
  ["ink", "paper", TEXT],
  ["ink", "surface", TEXT],
  ["quiet", "paper", TEXT],
  ["accent-text", "paper", TEXT],
  ["on-accent", "accent", TEXT],
  ["on-accent", "accent-hover", TEXT],
  ["accent", "paper", SHAPE],
  ["focus", "paper", SHAPE],
  ["focus", "surface", SHAPE],
];

test("the measure is that of WCAG", () => {
  assert.equal(contrast("#000000", "#ffffff"), 21);
  assert.equal(contrast("#767676", "#ffffff").toFixed(2), "4.54");
});

for (const [front, back, least] of PAIRS) {
  test(`${front} on ${back}`, () => {
    for (const scheme of ["light", "dark"]) {
      const found = contrast(colours[front][scheme], colours[back][scheme]);
      assert.ok(found >= least, `${scheme}: ${found.toFixed(2)}`);
    }
  });
}

test("no colour is left out, and none is written beside the others", () => {
  // It only parts two surfaces that their colours part already.
  const decorative = ["line"];
  const paired = new Set([...PAIRS.flatMap(([front, back]) => [front, back]), ...decorative]);
  assert.deepEqual(Object.keys(colours).sort(), [...paired].sort());
  const shell = readFileSync(new URL("../src/shell.ts", import.meta.url), "utf8");
  assert.doesNotMatch(shell, /#[0-9a-f]{3,8}\b|\brgb|\bhsl|\boklch/i);
});
