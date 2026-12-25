// Story 7.5, AC3: what a member reads of a link is where it leads, whatever the content makes of it.
import assert from "node:assert/strict";
import { test } from "node:test";

import { isExternalLinks, linkViewOf } from "../src/links.ts";

/** The host of a view, whole. */
const whole = ({ host }) => host && host.beginning + host.ending;
const view = (address, shown = "x") => linkViewOf({ shown, ...(address === undefined ? {} : { address }) });

test("a website is told by its host, and its address is whole", () => {
  assert.deepEqual(view("https://example.com/a?b=1#c", "My bank"), {
    shown: "My bank",
    address: "https://example.com/a?b=1#c",
    host: { beginning: "", ending: "example.com" },
    what: "content.link.web",
    warnings: [],
    isToCopy: true,
  });
  assert.equal(whole(view("HTTPS://EXAMPLE.com:8443")), "example.com:8443");
  const long = `https://example.com/${"a".repeat(4000)}`;
  assert.equal(view(long).address, long);
});

test("a host that only looks like another is told as what it is", () => {
  for (const address of ["https://%D0%B0pple.com/", "https://caf%C3%A9.example/", "https://www.%D0%B0pple.com/", "https://a.%D0%B0/"]) {
    const link = view(address);
    assert.match(whole(link), /(^|\.)xn--/);
    assert.equal(link.address, `https://${whole(link)}/`);
    assert.deepEqual(link.warnings, ["content.link.lookalike"]);
  }
  assert.deepEqual(view("https://axn--b.example/").warnings, []);
  // What a browser takes for a number is told as the address it is.
  assert.equal(whole(view("https://3221225994/")), "192.0.2.10");
});

test("of a long host the end stands out, where the name is that somebody registered", () => {
  for (const [name, beginning, ending, isWarned = beginning !== ""] of [
    ["www.bank.example.login.evil.example", "www.bank.example.", "login.evil.example"],
    ["example.com.evil.co.uk", "example.com.", "evil.co.uk"],
    ["a.b.evil.example.", "a.", "b.evil.example."],
    ["a.b.evil.example:8443", "a.", "b.evil.example:8443"],
    ["www.example.com", "", "www.example.com"],
    ["www.example.co.uk", "www.", "example.co.uk", false],
    ["www.www.example.co.uk", "www.www.", "example.co.uk"],
    ["mail.example.co.uk", "mail.", "example.co.uk"],
    ["localhost", "", "localhost"],
    ["192.0.2.10", "", "192.0.2.10"],
    ["192.0.2.10:8443", "", "192.0.2.10:8443"],
    ["[2001:db8::1]:8443", "", "[2001:db8::1]:8443"],
  ]) {
    const { host, warnings } = view(`https://${name}/www.bank.example`);
    assert.deepEqual(host, { beginning, ending }, name);
    assert.deepEqual(warnings, isWarned ? ["content.link.long_name"] : [], name);
  }
});

test("what stands before the host is no host", () => {
  for (const address of ["https://example.com@attacker.example/", "https://example.com:443@attacker.example/", "https://:x@attacker.example/", "ftp://example.com@attacker.example/", "ssh://example.com@attacker.example/"]) {
    const link = view(address);
    assert.equal(whole(link), "attacker.example", address);
    const warnings = address.startsWith("https:") ? [] : ["content.link.runs"];
    assert.deepEqual(link.warnings, [...warnings, "content.link.user"], address);
  }
  // A backslash ends a host in a browser.
  assert.equal(whole(view("https://attacker.example\\@example.com/")), "attacker.example");
});

test("what is no website is told as such, with the host it has", () => {
  for (const [address, what, host = null, warnings = []] of [
    ["mailto:user@example.com", "content.link.mail"],
    ["tel:+15550100", "content.link.phone"],
    ["sms:+15550100", "content.link.phone"],
    ["blob:https://example.com/x", "content.link.script", null, ["content.link.runs"]],
    ["javascript:alert(1)//https://example.com", "content.link.script", null, ["content.link.runs"]],
    ["JavaScript:alert(1)", "content.link.script", null, ["content.link.runs"]],
    ["data:text/html,x", "content.link.script", null, ["content.link.runs"]],
    ["vbscript:x", "content.link.script", null, ["content.link.runs"]],
    ["filesystem:https://example.com/x", "content.link.app", null, ["content.link.runs"]],
    ["view-source:https://example.com/", "content.link.app", null, ["content.link.runs"]],
    ["ms-msdt:/id", "content.link.app", null, ["content.link.runs"]],
    ["search-ms:query=x", "content.link.app", null, ["content.link.runs"]],
    ["intent://example.com/#Intent;end", "content.link.app", "example.com", ["content.link.runs"]],
    ["file:///path/to/file", "content.link.app", null, ["content.link.runs"]],
    ["file://example.com/x.exe", "content.link.app", "example.com", ["content.link.runs"]],
    ["ftp://example.com/", "content.link.app", "example.com", ["content.link.runs"]],
    // What only begins as one that may be copied.
    ["httpsx://example.com/", "content.link.app", "example.com", ["content.link.runs"]],
    ["telnet://example.com/", "content.link.app", "example.com", ["content.link.runs"]],
    ["example.com/path", "content.link.incomplete"],
    ["//example.com/path", "content.link.incomplete"],
    ["https://", "content.link.incomplete"],
    ["https://exa mple.com/", "content.link.incomplete"],
  ]) {
    const link = view(address);
    assert.equal(link.what, what, address);
    assert.equal(whole(link), host, address);
    assert.deepEqual(link.warnings, warnings, address);
    assert.equal(link.isToCopy, /web|mail|phone/.test(what), address);
    assert.equal(link.address.toLowerCase(), address.toLowerCase());
  }
  assert.deepEqual(view(undefined), { shown: "x", address: null, host: null, what: "content.link.too_long", warnings: [], isToCopy: false });
});

test("an answer of another form is none", () => {
  const flags = { is_whole: true, has_all_links: true };
  assert.ok(isExternalLinks({ links: [{ shown: "" }, { shown: "x", address: "y", newer: 1 }], ...flags }));
  for (const flag of Object.keys(flags)) {
    assert.equal(isExternalLinks({ links: [], ...flags, [flag]: 1 }), false, flag);
    assert.equal(isExternalLinks({ links: [], ...flags, [flag]: undefined }), false, flag);
  }
  assert.ok(isExternalLinks({ links: [], ...flags, frame_ticket: "a" }));
  for (const value of [
    { links: [], ...flags, frame_ticket: 1 },
    { links: [], ...flags, frame_ticket: null },
    null,
    {},
    { links: {}, ...flags },
    { links: [{}], ...flags },
    { links: [{ shown: "x", address: null }], ...flags },
  ]) {
    assert.equal(isExternalLinks(value), false, JSON.stringify(value));
  }
});
