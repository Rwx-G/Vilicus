// Story 7.3, AC3: each way from a string to HTML or script is refused, and the client has none.
import assert from "node:assert/strict";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { API } from "typescript/sync";

import { ALLOWED, platformMembers, violations, violationsOf, wordsOutside } from "../lint.mjs";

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
    import { css, html } from "lit";
    import { text } from "./text.ts";
    import logo from "../../doc/assets/logo.svg";
    const run = () => {}, value = 1, key = 1, id = 1;
    // element.innerHTML = value; is a comment
    const shown = html\`<p class="a > b" @click=\${run}>\${text("name")}</p>\`;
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

/** What a module that shows something has. */
const SHOWS = `import { css, html, nothing } from "lit"; import { text } from "./text.ts";
  const element = 1, isIn = 1, link = 1, shown = 1;`;
const ofTexts = (source) => found(SHOWS + source).filter((violation) => /catalog/.test(violation));

const style = (rules) => `css\`${rules}\`;`;
const UNTRANSLATED = {
  "words in a template": "html`<p>Sign in</p>`;",
  "one word": "html`<p>Retry</p>`;",
  "a mark between two texts": 'html`<p>${text("name")} - ${text("name")}</p>`;',
  "an entity": "html`<p>&copy;</p>`;",
  "a literal in a template": 'html`<p>${"retry"}</p>`;',
  "one of two": 'html`<p>${isIn ? text("name") : "retry"}</p>`;',
  "a name that holds one": 'const label = "retry"; html`<p>${label}</p>`;',
  "a member that holds one": "html`<p>${this.label}</p>`;",
  "a function that gives one": "html`<p>${this.label()}</p>`;",
  "a method that gives a string": 'class A { label(): string { return "retry"; } shown() { return html`<p>${this.label()}</p>`; } }',
  "a template of texts": 'html`<p>${`${text("name")}!`}</p>`;',
  "an attribute": 'html`<img alt="Logo" />`;',
  "an attribute without quotes": "html`<img alt=Logo />`;",
  "an attribute in other letters": 'html`<img ALT="Logo" />`;',
  "an attribute that is given a literal": 'html`<img alt=${"logo"} />`;',
  "a part of an attribute": 'html`<img alt="Logo ${text("name")}" />`;',
  "a label that is read out": 'html`<p aria-label="retry"></p>`;',
  "a property of an element": 'html`<p .title=${"retry"}></p>`;',
  "a member that is shown": 'document.title = "retry";',
  "a member by its text": 'document["title"] = "retry";',
  "a member that is read out": 'element.ariaLabel = "retry";',
  "the content of an element": "element.textContent = shown;",
  "words given to a text": 'html`<p>${text("page.title", { page: "retry" })}</p>`;',
  "words given to a text within a sum": 'document.title = text("page.title", { page: isIn + "retry" });',
  "a sentence anywhere else": 'const label = "Sign in";',
  "a sentence in a template of strings": "const label = `Sign in ${shown}`;",
  "a string that render gives": 'class A { render() { return "retry"; } }',
  "a name that render gives": 'class A { render() { const label = "retry"; return label; } }',
  "a list of strings": 'html`<p>${shown.map((each) => "retry")}</p>`;',
  "a list of what is not known": "html`<p>${shown.map((each) => each.label)}</p>`;",
  "a list by a function that is not looked into": 'html`<p>${shown.map((each) => { return "retry"; })}</p>`;',
  "a list by a function with a name": "html`<p>${shown.map(link)}</p>`;",
  "a list that render gives": 'class A { render() { return [text("name"), "retry"]; } }',
  "a string that render gives in one case": 'class A { render() { if (isIn) { return "retry"; } return nothing; } }',
  "a render that is no method": 'class A { render = () => "retry"; }',
  "a string under the type of a template": 'class A { part(): TemplateResult { return "retry" as unknown as TemplateResult; } }',
  "what is added to a member": 'document.title += "retry";',
  "a member that had nothing": 'document.title ||= "retry";',
  "a member that was not there": 'document.title ??= "retry";',
  "a constant given to a text": 'const page = "retry"; text("page.title", { page });',
  "a constant given under another name": 'const label = "retry"; text("page.title", { page: label });',
  "a constant that holds what is given": 'const values = { page: "retry" }; text("page.title", values);',
  "a constant that is spread": 'const values = { page: "retry" }; text("page.title", { ...values });',
  "a constant made of another": 'const label = "retry", page = label; text("page.title", { page });',
  "a text of a style sheet": style('p::before { content: "New"; }'),
  "one that a property of the client holds": style('p { --l: "New"; } p::before { content: var(--l); }'),
  "a mark of a list": style('li { list-style-type: "New"; }'),
  "quotation marks": style('p { quotes: "New" ""; } p::before { content: open-quote; }'),
  "a value in a style sheet": style("p::before { content: ${shown}; }"),
  "an attribute that a style sheet shows": style("p::before { content: attr(class); }"),
  "a string of a property with the name of another": style('p { --font-family: "New"; } p::before { content: var(--font-family); }'),
  "a string beside a font": style('p { font-family: "Inter"; } p::before { content: "New"; }'),
  "a value within a declaration": style("p { color: red; content: ${shown}; }"),
  "the value of a field": 'html`<p value="retry"></p>`;',
  "one case of what is given": 'const page = isIn ? text("name") : "retry"; text("page.title", { page });',
  "what is given if there is nothing else": 'text("page.title", { page: shown ?? "retry" });',
  "the other thing that is given": 'text("page.title", { page: shown || "retry" });',
  "what is given on a condition": 'text("page.title", { page: isIn && "retry" });',
  "what is given under another type": 'text("page.title", { page: ("retry" as string) });',
  "a template of strings that is given": "text(\"page.title\", { page: `${shown} days` });",
  "a member of a table that is given": 'const labels = { open: "retry" }; text("page.title", { page: labels.open });',
  "some member of a table that is given": 'const labels = { open: "retry" }; text("page.title", { page: labels[link] });',
};
/** Ordinary code, which holds no text of its own. */
const PASSES = {
  "a comparison on the way to a number": `const open = shown.filter((each) => each.state === "open");
    text("list.lines", { count: open.length });`,
  "a comparison that chooses a number": `const seconds = shown.state === "slow" ? 30 : 10;
    text("instance.asks_again", { seconds });`,
  "a name that something else has too": `const a = () => { const page = "home"; return page; };
    const b = (page: string) => text("page.title", { page });`,
  "a word given to a call": 'const count = shown.countOf("open"); text("list.lines", { count });',
  "another member of a table": 'const list = { state: "open", count: 3 }; text("list.lines", { count: list.count });',
  "a list of templates": 'html`<p>${shown.map((each) => html`<p>${text("name")}</p>`)}</p>`;',
  "an empty field": 'html`<p value=""></p>`; element.title = "";',
  "areas of a grid": style('main { grid-template-areas: "a b" "c d"; }'),
  "the name of a font": style('p { font-family: "Inter", sans-serif; }'),
  "a part that style sheets share": style("${shown} p { color: red; ${link} } ${element}"),
};
for (const [name, source] of Object.entries(PASSES)) {
  test(`Story 7.4, AC1: passes, since it shows no text: ${name}`, () => {
    assert.deepEqual(ofTexts(source), []);
  });
}
for (const [name, source] of Object.entries(UNTRANSLATED)) {
  test(`Story 7.4, AC1: refused outside the catalogs: ${name}`, () => {
    assert.notDeepEqual(ofTexts(source), []);
  });
}

test("Story 7.4, AC1: another text() than that of the catalogs is none", () => {
  const shown = 'html`<p>${text("name")}</p>`;';
  const own = `import { html } from "lit"; const text = (key) => key; ${shown}`;
  const other = `import { html } from "lit"; import { text } from "./other.ts"; ${shown}`;
  const renamed = `import { html } from "lit"; import { textIn as text } from "./text.ts"; ${shown}`;
  for (const source of [own, other, renamed]) {
    assert.match(found(source).join(), /no text of the catalogs/, source);
  }
  assert.deepEqual(violations(api, "pages/one.ts", `import { html } from "lit"; import { text } from "../text.ts"; ${shown}`), []);
});

test("Story 7.4, AC1: nothing and html are those of Lit", () => {
  const from = 'import { text } from "./text.ts";';
  const own = [
    `import { html } from "lit"; ${from} const nothing = "retry"; html\`<p>\${nothing}</p>\`;`,
    `${from} const html = () => "retry"; class A { render() { return html\`\`; } }`,
  ];
  for (const source of own) {
    assert.match(found(source).join(), /no text of the catalogs/, source);
  }
});

test("Story 7.4: nothing but its own modules reads or sets the language", () => {
  const writes = 'document.documentElement.lang = "de";';
  for (const source of [writes, writes.replace("=", "||="), 'document.documentElement["lang"] = "de";']) {
    assert.match(found(source).join(), /language\.ts/, source);
  }
  assert.deepEqual(violations(api, "set-language.ts", writes), []);
});

test("Story 7.7: one module keeps something in the browser", () => {
  const source = 'indexedDB.open("a", 1);';
  assert.match(found(source).join(), /device\.ts/);
  assert.deepEqual(violations(api, "device.ts", source), []);
});

test("Story 7.4: each component follows the language", () => {
  const source = 'import { LitElement } from "lit"; class A extends LitElement {}';
  assert.match(found(source).join(), /component\.ts/);
  assert.deepEqual(violations(api, "component.ts", source), []);
});

test("Story 7.4, AC1: what comes from the catalogs passes, and so does a literal nobody is shown", () => {
  const source = `
    class A {
      part(): TemplateResult {
        return html\`<p class="quiet \${isIn ? "one two" : "three"}">\${isIn ? text("name") : nothing}</p>\`;
      }
      whole(): TemplateResult {
        document.title = text("page.title", { page: text("name") });
        return html\`
          <img alt="" title=\${text("name")} />
          \${isIn === "a" ? this.part() : html\`<p>\${text("instance.asks_again", { seconds: 10 })}</p>\`}
        \`;
      }
    }
    if (isIn) { throw new RangeError("not the digits of an integer"); }
    const kinds = { kind: "no_answer", title: "instance.failed", type: "text/html" };
    const seconds = 10;
    text("instance.asks_again", { seconds });
    css\`/* the browser's */ p::after { content: ""; }\`;
  `;
  assert.deepEqual(ofTexts(source), []);
});

test("Story 7.4, AC1: a sentence belongs in a catalog, and only there", () => {
  const source = 'export const texts = { "name": "Sign in" };';
  assert.deepEqual(violations(api, "text/fr.ts", source), []);
  assert.notDeepEqual(violations(api, "text/other.ts", source), []);
});

test("Story 7.4, AC1: the document and the style sheet have no words of their own", () => {
  assert.deepEqual(wordsOutside("index.html", '<html lang="{{language}}"><title>{{name}}</title><img alt="" /></html>'), []);
  assert.deepEqual(wordsOutside("client.css", '/* content: "x" */ p::after { content: ""; }'), []);
  for (const html of ["<title>Vilicus</title>", '<img alt="Logo" />', "<p>{{name}}!</p>"]) {
    assert.equal(wordsOutside("index.html", html).length, 1, html);
  }
  for (const css of ["p::after { content: 'New'; }", 'p { --l: "New"; }', "p::after { content: attr(class); }"]) {
    assert.equal(wordsOutside("client.css", css).length, 1, css);
  }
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
