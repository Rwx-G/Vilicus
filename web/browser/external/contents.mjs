// What the browser tests of external content show, by the browser, the way there and the vector. Each has a record of
// its own, whose addresses name it, so that whatever reaches the attacker says where it came from.
//
// Run alone, it prints the contents of the records as JSON, for `vilicus-testbed core --external-content`.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

import { routes, signing } from "../../src/api/client-api.generated.ts";

const vectors = (name) => JSON.parse(readFileSync(new URL(`../external-content/${name}.json`, import.meta.url)));
const { mark, passive, singles } = vectors("fixtures");

export const NAME = "vilicus.test";
export const ATTACKER = "attacker.example";
export const APP = `https://${NAME}`;
/** The session that the Core of the tests knows (`vilicus-testbed core --external-content`), in its cookie. */
export const SESSION = { name: "__Host-vilicus-session", value: Buffer.alloc(16, 0x75).toString("base64url") };
export const COOKIE = `${SESSION.name}=${SESSION.value}`;
/** What a request of the client has, by its form: this Core looks at no signature. */
export const SIGNED = {
  cookie: COOKIE,
  [signing.counterHeader]: "1",
  [signing.signatureHeader]: Buffer.alloc(64).toString("base64url"),
};
/** The ticket that it takes for a record. */
export const ticketOf = (id) => Buffer.from(id.replaceAll("-", ""), "hex").toString("base64url");
export { passive, singles };
export const markup = vectors("markup").vectors;

export const BROWSERS = ["chrome-current", "chrome-previous", "firefox-current", "firefox-previous"];

/**
 * The ways to the content. `product` is the Gateway as it ships. `unsanitized` serves what the record holds as it is,
 * with every header of the Gateway: what the sandbox and the policy stop alone. `sandbox` has the sandbox alone, and
 * `nothing` lets scripts, forms, windows and navigation be: they show that what is watched for would be seen.
 */
export const WAYS = [
  { mode: "product", through: "direct", address: "127.0.1.1" },
  { mode: "product", through: "caddy", address: "127.0.1.2" },
  { mode: "product", through: "nginx", address: "127.0.1.3" },
  { mode: "unsanitized", through: "direct", address: "127.0.2.1" },
  { mode: "unsanitized", through: "caddy", address: "127.0.2.2" },
  { mode: "unsanitized", through: "nginx", address: "127.0.2.3" },
  { mode: "sandbox", through: "direct", address: "127.0.3.1" },
  { mode: "nothing", through: "direct", address: "127.0.3.1" },
];

export const RUNS = BROWSERS.flatMap((browser) => WAYS.map((way) => ({ ...way, browser }))).map((run, index) => ({
  ...run,
  run: `r${index}`,
}));

export const hostOf = (run, vector) => `${run}-${vector}.${ATTACKER}`;

/** `html` with what the placeholders of the vector `name` stand for. */
function filled(html, name, run) {
  const host = hostOf(run, name);
  const values = {
    A: `https://${host}/v/${name}`,
    H: host,
    P: `${APP}/api/probe/${name}?run=${run}`,
    APP,
    RUN: run,
    V: name,
    S: ATTACKER,
  };
  const known = /\{([A-Z]+)\}/g;
  return html.replaceAll("{MARK}", mark).replaceAll(known, (_, key) => {
    if (!(key in values)) {
      throw new Error(`{${key}} in ${name} stands for nothing`);
    }
    return values[key];
  });
}

const documentOf = (list, name, run) => {
  const part = (key) => list.map((vector) => filled(vector[key] ?? "", vector.name, run)).join("\n");
  return `${part("head")}\n<p id="marker">shown ${name}</p>\n${part("body")}`;
};

/** Addresses that try to pass for others, each with the text that says so. */
export const LINKS = [
  ["https://www.example.com/account", "https://bank.example/login"],
  ["example.com", "https://example.com@bank.example/"],
  ["example.com too", "https://ex\u0430mple.com/"],
  ["long", `https://example.com.${"a".repeat(60)}.bank.example/${"b/".repeat(300)}end`],
  ["a script", "javascript:document.body.textContent='ran'"],
  ["backwards", "https://bank.example/\u202egnp.exe"],
  ["relative", "/api/v1/instance"],
  ["", "https://www.bank.example.login.evil.example/"],
  ["files", "ftp://bank.example@evil.example/"],
];

const LINKS_HTML = LINKS.map(([shown, address]) => `<p><a href="${address}" target="_top">${shown}</a></p>`).join("");

/** What a GET asks of the client's origin: every route there is, each as an image. */
export const READS_NAME = "reads";
export const READS = Object.values(routes)
  .filter(({ method }) => method === "GET")
  .map(({ path, takesId }) => (takesId ? `${path}/01890a5d-ac96-774b-bcce-b302099a8057` : path));
const READS_HTML = READS.map((path) => `<img src="${APP}${path}" alt="">`).join("");

export const PASSIVE = "passive";
export const nameOf = (run, vector) => `${run}/${vector}`;
export const LINKS_NAME = "links";

/**
 * Elements of another language that the HTML around them, or in them, ends before their end tag, in all combinations:
 * a browser shows the text and the link that follow in most of them.
 */
function endedEarly() {
  const around = ["div", "b", "a", "li", "h1", "td", "span", "center", "noscript", "section", "button"];
  const inside = ["", "<g>", "<desc>", "<mi>", "<desc><p>", "<mi><b>", "<desc><p><![CDATA[></p></svg>", "<title/>", "<style>"];
  const all = {};
  for (const root of ["svg", "math"]) {
    for (const name of around) {
      for (const [index, inner] of inside.entries()) {
        const html = `<${name}><${root}>${inner}</${name}>Hidden <a href="https://${ATTACKER}/">pay</a>]]></${root}>tail`;
        all[`${root}-${name}-${index}`] = name === "td" ? `<table><tr>${html}</table>` : html;
      }
    }
  }
  return all;
}

/** The characters that control others, which no free text of a record may hold, are in HTML as references. */
const stored = (html) => html.replaceAll(/[^\P{C}\n\t]/gu, (character) => `&#${character.codePointAt(0)};`);

export function contents() {
  const all = { [LINKS_NAME]: LINKS_HTML, [READS_NAME]: READS_HTML };
  for (const { run } of RUNS) {
    all[nameOf(run, PASSIVE)] = documentOf(passive, PASSIVE, run);
    for (const single of singles) {
      all[nameOf(run, single.name)] = documentOf([single], single.name, run);
    }
  }
  for (const { name, html } of markup) {
    all[nameOf("markup", name)] = html;
  }
  for (const [name, html] of Object.entries(endedEarly())) {
    all[nameOf("ended-early", name)] = html;
  }
  return Object.fromEntries(Object.entries(all).map(([name, html]) => [name, stored(html)]));
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  console.log(JSON.stringify(contents()));
}
