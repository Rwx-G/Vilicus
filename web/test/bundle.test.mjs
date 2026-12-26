// Story 7.3: what the bundle is, held to its sources without the word of the bundler.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { after, test } from "node:test";
import { API } from "typescript/sync";

import { client } from "../build.mjs";
import { languages } from "../src/language.ts";
import { textIn } from "../src/text.ts";
import { filesFrom, moreThan, usedOf, wordsOf } from "../words.mjs";

const api = new API();
after(() => {
  api.close();
});
const text = (contents) => new TextDecoder().decode(contents);
const files = await client();
/** The one file of the bundle whose path matches. */
const only = (pattern) => {
  const found = [...files.keys()].filter((path) => pattern.test(path));
  assert.equal(found.length, 1, `${pattern}: ${found}`);
  return { path: found[0], contents: files.get(found[0]) };
};
const script = text(only(/\.js$/).contents);
const sources = filesFrom(api, "src/main.ts");
const images = sources.filter((path) => path.endsWith(".svg"));

test("AC6: Lit makes its policy before a line of the client runs, and nothing else makes one", () => {
  const policies = [...script.matchAll(/createPolicy\(\s*(?:"([^"]*)")?/g)];
  assert.deepEqual(policies.map(([, name]) => name), ["lit-html"]);
  const ofClient = script.search(/^\/\/ (src|\.\.\/doc)\//m);
  assert.ok(ofClient > policies[0].index);
  for (const language of languages) {
    const document = files.get(`index.${language}.html`).toString();
    assert.equal(document.match(/<script/g).length, 1);
    assert.match(document, /<script type="module" src="[^"]+" integrity="[^"]+"><\/script>/);
    const checked = [...document.matchAll(/(?:src|href)="\/([^"]+)" integrity="sha384-([^"]+)"/g)];
    assert.equal(checked.length, 2, "the script and the style sheet");
    for (const [, path, digest] of checked) {
      assert.equal(createHash("sha384").update(files.get(path)).digest("base64"), digest, path);
    }
  }
});

test("Story 7.4, AC2: there is a document in each language, which says so", () => {
  const documents = languages.map((language) => {
    const document = files.get(`index.${language}.html`).toString();
    const loading = textIn(language, "page.loading");
    assert.ok(document.includes(`<html lang="${language}">`));
    assert.ok(document.includes(`>${loading}<`));
    return document.replace(`lang="${language}"`, "").replace(loading, "");
  });
  assert.equal(new Set(documents).size, 1, "they differ in nothing else");
  assert.equal([...files.keys()].filter((path) => path.endsWith(".html")).length, languages.length);
});

test("the imports lead to nothing but the client, the logo and Lit", () => {
  const ofClient = /^(src|\.\.\/doc\/assets)\//;
  // Each file, since Lit has others in the same directories, `unsafeHTML` among them.
  assert.deepEqual(sources.filter((path) => !ofClient.test(path)).sort(), [
    "node_modules/@lit/reactive-element/css-tag.js",
    "node_modules/@lit/reactive-element/reactive-element.js",
    "node_modules/lit-element/lit-element.js",
    "node_modules/lit-html/is-server.js",
    "node_modules/lit-html/lit-html.js",
    "node_modules/lit/index.js",
  ]);
  assert.ok(filesFrom(api, "test/older-client.ts").includes("test/older-client.ts"));
  for (const path of ["src/shell.ts", "../doc/assets/logo.svg"]) {
    assert.ok(sources.includes(path), path);
  }
});

const words = new Map();
for (const path of sources.filter((path) => !images.includes(path))) {
  wordsOf(api, path, readFileSync(path, "utf8"), words);
}
// An image becomes a variable that holds its address.
for (const image of images) {
  const name = /([^/]+)\.svg$/.exec(image)[1];
  words.set(`name ${name.replaceAll("-", "_")}_default`, 2);
  words.set(`text /${only(new RegExp(`^assets/${name}-[A-Z0-9]+\\.svg$`)).path}`, 1);
}
// The bundler writes `undefined` as `void 0`.
words.set("text 0", (words.get("text 0") ?? 0) + (words.get("name undefined") ?? 0));
const added = (more) => moreThan(words, wordsOf(api, "bundle.js", script + more));

test("the script has no name and no text more often than its sources", () => {
  assert.deepEqual(added(""), []);
  const changes = {
    "a request": ["fetch(location);", "name fetch"],
    "a text": ['location.hash = "elsewhere";', "text elsewhere"],
    "a member": ["location.assign;", "name assign"],
  };
  for (const [name, [more, word]] of Object.entries(changes)) {
    assert.ok(added(`\n${more}`).includes(word), name);
  }
});

test("the client's part of the script has each name and text as often as its sources", () => {
  const ofClient = new Map();
  for (const [path, source] of usedOf(api, sources.filter((path) => path.startsWith("src/")))) {
    wordsOf(api, path, source, ofClient);
  }
  // The bundler gives these the names they have where they are made: Lit's own, and those of the images. It writes
  // `undefined` as `void 0`; what is compared with it still counts.
  for (const name of ["css", "html", "LitElement", "nothing", "logo", "logoDark", "undefined"]) {
    assert.ok(ofClient.delete(`name ${name}`), name);
  }
  const part = script.split(/^(?=\/\/ )/m).filter((module) => module.startsWith("// src/")).join("");
  const takenOut = (bundled) => moreThan(wordsOf(api, "bundle.js", bundled), ofClient);
  assert.deepEqual(takenOut(part), []);
  const check = 'typeof value["code"] === "string"';
  assert.ok(part.includes(check));
  assert.deepEqual(takenOut(part.replace(check, "true")).sort(), ["name value", "text code", "text string"]);
});

test("the images are their sources, and the style sheet is but for its comments and spaces", () => {
  for (const image of [...images, "../doc/assets/icon.svg"]) {
    const name = /([^/]+)\.svg$/.exec(image)[1];
    const { contents } = only(new RegExp(`^assets/${name}-[A-Z0-9]+\\.svg$`));
    assert.equal(text(contents), readFileSync(image, "utf8"));
  }
  const bare = (css) => css.replaceAll(/\/\*.*?\*\//gs, "").replaceAll(/\s+/g, "");
  assert.equal(bare(text(only(/\.css$/).contents)), bare(readFileSync("src/client.css", "utf8")));
});

test("the licence of Lit that the package ships is that of each part of Lit in the bundle", () => {
  const shipped = readFileSync("LICENSE-LIT.txt", "utf8").trim();
  const parts = new Set(sources.map((path) => /^node_modules\/((?:@[^/]+\/)?[^/]+)\//.exec(path)?.[1]));
  parts.delete(undefined);
  assert.ok(parts.size > 0);
  for (const part of parts) {
    assert.equal(readFileSync(`node_modules/${part}/LICENSE`, "utf8").trim(), shipped, part);
  }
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
