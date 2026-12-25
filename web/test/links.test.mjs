// Story 7.5, AC3: what a member reads of a link is where it leads, whatever the content makes of it.
import assert from "node:assert/strict";
import { test } from "node:test";

import { isExternalLinks, linkViewOf } from "../src/links.ts";

const view = (address, shown = "x") => linkViewOf({ shown, ...(address === undefined ? {} : { address }) });

test("a website is told by its host, and its address is whole", () => {
  assert.deepEqual(view("https://example.com/a?b=1#c", "My bank"), {
    shown: "My bank",
    address: "https://example.com/a?b=1#c",
    host: "example.com",
    what: "content.link.web",
    warnings: [],
  });
  assert.equal(view("HTTPS://EXAMPLE.com:8443").host, "example.com:8443");
  const long = `https://example.com/${"a".repeat(4000)}`;
  assert.equal(view(long).address, long);
});

test("a host that only looks like another is told as what it is", () => {
  const { host, address, warnings } = view("https://%D0%B0pple.com/");
  assert.match(host, /^xn--/);
  assert.equal(address, `https://${host}/`);
  assert.deepEqual(warnings, ["content.link.lookalike"]);
  assert.equal(view("https://example.com.attacker.example/example.com").host, "example.com.attacker.example");
  // What a browser takes for a number is told as the address it is.
  assert.equal(view("https://3221225994/").host, "192.0.2.10");
});

test("what stands before the host is no host", () => {
  for (const address of ["https://example.com@attacker.example/", "https://example.com:443@attacker.example/", "https://:x@attacker.example/"]) {
    const { host, warnings } = view(address);
    assert.equal(host, "attacker.example", address);
    assert.deepEqual(warnings, ["content.link.user"], address);
  }
  // A backslash ends a host in a browser.
  assert.equal(view("https://attacker.example\\@example.com/").host, "attacker.example");
});

test("what is no website is told as such, with no host", () => {
  for (const [address, what] of [
    ["mailto:user@example.com", "content.link.mail"],
    ["tel:+15550100", "content.link.phone"],
    ["javascript:alert(1)//https://example.com", "content.link.script"],
    ["JavaScript:alert(1)", "content.link.script"],
    ["data:text/html,x", "content.link.script"],
    ["vbscript:x", "content.link.script"],
    ["intent://example.com/#Intent;end", "content.link.app"],
    ["file:///path/to/file", "content.link.app"],
    ["ftp://example.com/", "content.link.app"],
    ["example.com/path", "content.link.incomplete"],
    ["//example.com/path", "content.link.incomplete"],
    ["https://", "content.link.incomplete"],
    ["https://exa mple.com/", "content.link.incomplete"],
  ]) {
    const link = view(address);
    assert.equal(link.what, what, address);
    assert.equal(link.host, null, address);
    assert.equal(link.address.toLowerCase(), address.toLowerCase());
  }
  assert.deepEqual(view(undefined), { shown: "x", address: null, host: null, what: "content.link.too_long", warnings: [] });
});

test("an answer of another form is none", () => {
  assert.ok(isExternalLinks({ links: [{ shown: "" }, { shown: "x", address: "y", newer: 1 }], is_whole: true }));
  for (const value of [
    null,
    {},
    { links: [], is_whole: 1 },
    { links: {}, is_whole: true },
    { links: [{}], is_whole: true },
    { links: [{ shown: "x", address: null }], is_whole: true },
  ]) {
    assert.equal(isExternalLinks(value), false, JSON.stringify(value));
  }
});
