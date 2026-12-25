// Story 7.3, AC3: each way from a string to HTML or script is refused, and the client has none.
import assert from "node:assert/strict";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { API } from "typescript/sync";

import { ALLOWED, platformMembers, violations, violationsOf } from "../lint.mjs";

const api = new API();
after(() => {
  api.close();
});
const found = (source) => violations(api, "module.ts", source);
/** What the cases below call their own, so that none is refused for another name than the one it is about. */
const OWN = `import { html } from "lit"; const svg = 1;
  const element = 1, key = 1, lit = 1, link = 1, made = 1, range = 1, rules = 1, script = 1, strings = 1, value = 1;`;

test("the client has no way from a string to HTML or script", () => {
  assert.deepEqual(violationsOf(fileURLToPath(new URL("../src", import.meta.url))), []);
});

const REFUSED = {
  "Lit's unsafe directives": 'import { unsafeHTML } from "lit/directives/unsafe-html.js";',
  "one under another name": 'import { unsafeSVG as shown } from "lit";',
  "a namespace of them": 'import * as directives from "lit/directives/unsafe-html.js";',
  "one that is passed on": 'export * from "lit/directives/unsafe-svg.js";',
  "a static template": 'import { html } from "lit/static-html.js";',
  "another package": 'import { shown } from "other";',
  "an unsafe directive by its path": 'import { unsafeHTML } from "../node_modules/lit-html/directives/unsafe-html.js";',
  "one by a path that begins in the client": 'import { unsafeHTML } from "./a/../../node_modules/lit-html/directives/unsafe-html.js";',
  "one that is passed on by its path": 'export * from "../node_modules/lit-html/directives/unsafe-html.js";',
  "a module of the tests": 'import { shown } from "../test/older-client.ts";',
  "a script beside the logos": 'import { shown } from "../../doc/assets/shown.js";',
  "an image from elsewhere": 'import shown from "../../doc/other/logo.svg";',
  "a global hidden in another part of the module": "{ const localStorage = 1; } localStorage.token = value;",
  "a function made of a string, hidden so": "{ const Function = 1; } Function(value)();",
  "a table whose name is also a parameter": "const table = {}; const put = (table) => { table[key] = value; }; put(element);",
  "a table that becomes something else": "let table = {}; table = element; table[key] = value;",
  "a module named as the program runs": "await import(name);",
  "a property": "element.innerHTML = value;",
  "a property by its text": 'element["outerHTML"] = value;',
  "a property by an escaped name": "element.\\u0069nnerHTML = value;",
  "a property by an escaped text": 'element["\\x69nnerHTML"] = value;',
  "a property by a template": "element[`innerHTML`] = value;",
  "a property taken apart": "const { innerHTML: shown } = element;",
  "an assignment to many": "Object.assign(element, { innerHTML: value });",
  "a property bound in a template": "html`<p .innerHTML=${value}></p>`;",
  "the document of a frame": "html`<iframe srcdoc=${value}></iframe>`;",
  "a frame without a sandbox": "html`<iframe src=${value}></iframe>`;",
  "a frame whose sandbox lets something through": 'html`<iframe sandbox="allow-scripts" src=${value}></iframe>`;',
  "a frame whose sandbox may change": "html`<iframe sandbox=${value} src=${value}></iframe>`;",
  "a template called as a function": "html(strings, value);",
  "a template under another name": "const shown = html;",
  "a template imported under another name": 'import { html as shown } from "lit";',
  "a template of a namespace": "lit.html(strings);",
  "a handler in a template": "html`<p onclick=${value}></p>`;",
  "a script in a template": "html`<script src=${value}></script>`;",
  "HTML beside an element": 'element.insertAdjacentHTML("beforeend", value);',
  "a parser": 'new DOMParser().parseFromString(value, "text/html");',
  "a fragment of a range": "range.createContextualFragment(value);",
  "a document written": "document.write(value);",
  "HTML of an element that says it is unsafe": "element.setHTMLUnsafe(value);",
  "eval": "eval(value);",
  "eval by its text": 'globalThis["eval"](value);',
  "a function made of a string": "new Function(value);",
  "a timer that is given a string": 'setTimeout("run()", 1);',
  "a timer that is given a sum": 'window.setInterval("run" + "()", 1);',
  "a link that is script": 'link.href = "javascript:run()";',
  "a policy": 'trustedTypes.createPolicy("lit-html", rules);',
  "a store any script reads": 'localStorage.setItem("token", value);',
  "a store of the window": 'globalThis["sessionStorage"].token = value;',
  "a store under a name of the module": "const { localStorage: store } = globalThis;",
  "a global that the module says is there": "declare const caches: any; caches;",
  "a cookie": "document.cookie = value;",
  "a database": 'indexedDB.open("x");',
  "a cache": 'caches.open("x");',
  "a template made by hand": 'const t = { ["_$litType$"]: 1, strings, values: [] };',
  "one with its key written plain": "const t = { _$litType$: 1, strings, values: [] };",
  "one whose key is put together": 'const t = { ["_$lit" + "Type$"]: 1, strings, values: [] };',
  "one that is assigned": 'made["_$litType$"] = 1;',
  "the raw texts of a template made by hand": "const strings = Object.assign([value], { raw: [value] });",
  "raw texts alone": "const strings = { raw: [value] };",
  "raw texts of a class": "class Strings { raw = [value]; }",
  "a member of any name": "element[key] = value;",
  "a member whose name is put together": 'element["inner" + "HTML"] = value;',
  "a member taken out by any name": "const { [key]: shown } = element;",
  "a member taken out by its text": 'const { "innerHTML": shown } = element;',
  "a member taken out without another name": "const { write } = document;",
  "a member taken out by a parameter": "const shown = ({ cookie }) => cookie;",
  "a member taken out by an assignment": "({ write: shown } = document);",
  "a member taken out by a loop": "for ({ write: shown } of [document]);",
  "a document written by its text": 'document["write"](value);',
  "a handler as an attribute": 'element.setAttribute("onclick", value);',
  "a handler as a property": "element.onclick = value;",
  "the text of a script": "script.text = value;",
  "a command of the editor": 'document.execCommand("insertHTML", false, value);',
  "the constructor of a function": "(() => {}).constructor(value)();",
  "a timer by its text": 'globalThis["setTimeout"](value);',
  "a timer called through another": "setTimeout.call(null, value);",
  "a timer under another name": "const later = setTimeout;",
  "a timer that is given a name": "setTimeout(value);",
  "an address with a script and a line end": 'link.href = "java\\nscript:run()";',
  "the document of a frame in other letters": "html`<iframe srcDoc=${value}></iframe>`;",
  "a frame": "html`<iframe src=${value}></iframe>`;",
  "a handler after a slash": "html`<svg/onload=${value}>`;",
  "a handler after a quote": 'html`<p title=""onclick=${value}></p>`;',
  "a handler in other letters": "html`<p ONCLICK=${value}></p>`;",
  "a style of an element": "html`<p style=${value}></p>`;",
  "an element of any name": "html`<${key}></${key}>`;",
  "an attribute of any name": "html`<p ${key}=${value}></p>`;",
  "a comment in a template": "html`<!-- ${value} -->`;",
  "an element that does not end": "html`<p`;",
  "a template of SVG with a script": "svg`<script>${value}</script>`;",
  "a part of Lit that nobody read": 'import { render } from "lit";',
  "Lit as a whole": 'import * as lit from "lit";',
};
for (const [name, source] of Object.entries(REFUSED)) {
  test(`refused: ${name}`, () => {
    assert.notDeepEqual(found(`${OWN}${source}`), []);
  });
}

// Each of them is refused for itself, and not for a name around it.
test("what is around the refused passes", () => {
  const source = `${OWN}
    const shown = { strings, values: [value], "other": 1 };
    link.href = value;
    element.focus(script, key, made);
  `;
  assert.deepEqual(found(source), []);
});

test("what the client is written with passes", () => {
  const source = `
    import { css, html, LitElement } from "lit";
    import { text } from "./text.ts";
    import logo from "../../doc/assets/logo.svg";
    const run = () => {}, value = 1, key = 1, id = 1;
    // element.innerHTML = value; is a comment
    const shown = html\`<p class="a > b" @click=\${run}>\${text("name")}, once, on = off, innerHTML</p>\`;
    const styles = css\`p { color: red; }\`;
    const table = { a: 1 } as const satisfies Record<string, number>;
    const { ofOurs, title: ours } = value;
    table[key];
    value[0];
    value["ofOurs"];
    setTimeout(() => run(), 1);
    this.next = setTimeout(this.ask, 1);
    interface Strings { innerHTML: string; raw: string }
  `;
  assert.deepEqual(found(source), []);
});

test("a violation says where it is", () => {
  assert.match(found("const element = 1;\n\nelement.innerHTML = 1;")[0], /^module\.ts:3: innerHTML /);
});

test("the members of the platform are those of the compiler's declarations", () => {
  const some = ["innerHTML", "write", "setAttribute", "onclick", "cookie", "constructor", "call", "assign", "raw", "srcdoc"];
  for (const name of [...some, "setHTMLUnsafe", "localStorage", "execCommand"]) {
    assert.ok(platformMembers.has(name), name);
    assert.ok(!ALLOWED.members.includes(name), name);
  }
});

test("what is allowed and used by nothing is refused", () => {
  const allowed = { ...ALLOWED, members: [...ALLOWED.members, "innerHTML"] };
  const left = violationsOf(fileURLToPath(new URL("../src", import.meta.url)), allowed);
  assert.deepEqual(left, ["the lint allows innerHTML (members), which nothing uses"]);
});
