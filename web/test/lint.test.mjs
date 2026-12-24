// Story 7.3, AC3: each way from a string to HTML or script is refused, and the client has none.
import assert from "node:assert/strict";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { API } from "typescript/sync";

import { violations, violationsOf } from "../lint.mjs";

const api = new API();
after(() => {
  api.close();
});
const found = (source) => violations(api, "module.ts", source);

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
};
for (const [name, source] of Object.entries(REFUSED)) {
  test(`refused: ${name}`, () => {
    assert.notDeepEqual(found(source), []);
  });
}

test("what the client is written with passes", () => {
  const source = `
    import { css, html, LitElement } from "lit";
    import { text } from "./text.ts";
    // element.innerHTML = value; is a comment
    const shown = html\`<p .value=\${value} @click=\${run}>\${text("name")}, once, on = off</p>\`;
    const styles = css\`p { color: red; }\`;
    setTimeout(run, 1);
    setTimeout(() => run(), 1);
    this.next = setTimeout(this.ask, 1);
    element.textContent = value;
  `;
  assert.deepEqual(found(source), []);
});

test("a violation says where it is", () => {
  assert.match(found("\n\nelement.innerHTML = value;")[0], /^module\.ts:3: innerHTML /);
});
