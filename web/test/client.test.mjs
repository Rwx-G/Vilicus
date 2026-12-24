// Story 7.3: what the client makes of an answer, and what its bundle is.
import assert from "node:assert/strict";
import { rmSync, writeFileSync } from "node:fs";
import { test } from "node:test";

import { bundle, client } from "../build.mjs";
import { isInstanceState } from "../src/api/request.ts";
import { viewOf } from "../src/instance.ts";
import { pageAt, pages } from "../src/pages.ts";
import { errorTextKey } from "../src/text.ts";

const refused = (message_key, retry_class) => ({
  kind: "refused",
  error: { code: "newer.code", message_key, retry_class },
});

test("an error is told by its key, and one that is not known by its retry class", () => {
  const key = (message_key, retry_class) => errorTextKey(refused(message_key, retry_class).error);
  assert.equal(key("error.core.busy", "retryable"), "error.core.busy");
  assert.equal(key("error.newer", "retryable"), "error.retryable");
  assert.equal(key("error.newer", "not_retryable"), "error.not_retryable");
  assert.equal(key("error.newer", "unknown_outcome"), "error.unknown_outcome");
  assert.equal(key("error.newer", "newer_class"), "error.unknown_outcome");
  // A key of a text that is no error, or of no text, is not one that is known.
  for (const other of ["name", "toString", "__proto__", "error.toString"]) {
    assert.equal(key(other, "retryable"), "error.retryable", other);
  }
});

test("only what may be over by itself is asked again without the member", () => {
  const again = (outcome) => viewOf(outcome).again;
  assert.equal(again({ kind: "no_answer" }), "by_itself");
  assert.equal(again({ kind: "answered", answer: { bootstrap_complete: false } }), "by_itself");
  assert.equal(again({ kind: "answered", answer: { bootstrap_complete: true } }), "never");
  assert.equal(again(refused("error.newer", "retryable")), "by_itself");
  assert.equal(again(refused("error.newer", "not_retryable")), "never");
  assert.equal(again(refused("error.newer", "newer_class")), "on_demand");
});

test("an answer is taken for one only when it is of its type", () => {
  assert.ok(isInstanceState({ bootstrap_complete: true, newer: 1 }));
  for (const other of [null, undefined, "true", [], {}, { bootstrap_complete: "true" }, { bootstrap_complete: null }]) {
    assert.ok(!isInstanceState(other), JSON.stringify(other));
  }
});

test("a path that no page has is that of none", () => {
  for (const path of Object.keys(pages)) {
    assert.notEqual(pageAt(path), "not_found");
  }
  for (const path of ["/nothing", "", "//", "toString", "/index.html"]) {
    assert.equal(pageAt(path), "not_found", path);
  }
});

test("AC6: Lit makes its policy before a line of the client runs, and nothing else makes one", async () => {
  const files = await client();
  const scripts = [...files.keys()].filter((path) => path.endsWith(".js"));
  assert.equal(scripts.length, 1);
  const script = new TextDecoder().decode(files.get(scripts[0]));
  const policies = [...script.matchAll(/createPolicy\(\s*(?:"([^"]*)")?/g)];
  assert.deepEqual(policies.map(([, name]) => name), ["lit-html"]);
  const ofClient = script.search(/^\/\/ (src|\.\.\/doc)\//m);
  assert.ok(ofClient > policies[0].index);
  const document = files.get("index.html").toString();
  assert.equal(document.match(/<script/g).length, 1);
  assert.match(document, /<script type="module" src="[^"]+"><\/script>/);
  // With the nonce of the policy, this script could import a module of any origin.
  assert.doesNotMatch(document, /nonce/i);
});

test("the bundle holds nothing but the client, the logo and Lit", async () => {
  const { metafile } = await bundle([{ in: "test/older-client.ts", out: "other" }]);
  assert.ok("test/older-client.ts" in metafile.inputs);
  await assert.rejects(client([{ in: "test/older-client.ts", out: "other" }]), /what is not the client: test\/older/);
});

test("a source with the line ends of Windows is refused, as its bundle would be another", async () => {
  const path = new URL("../src/line-ends.svg", import.meta.url);
  writeFileSync(path, "<svg>\r\n</svg>\r\n");
  try {
    await assert.rejects(client([{ in: "src/line-ends.svg", out: "icon" }]), /has a carriage return/);
  } finally {
    rmSync(path);
  }
});
