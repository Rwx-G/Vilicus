/**
 * What the policy of a page has to stop, tried by the page's own module as it loads (AC6): Chrome lets `eval` run
 * despite the policy when the DevTools protocol asks for it (Story 1.3, finding 2). The tests serve this module in
 * the place of the client's; no build of the product has it.
 */
import "../src/main.ts";

/** Another origin than the page's, on the name of the instance, which notes what reaches it. */
const ELSEWHERE = "https://vilicus.test:9444";
/** That of external content (Story 7.5), which a page may frame. */
const CONTENT = "https://vilicus.test:8443";

type Attempt = () => unknown;

const wasm = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]);
const asIs = { createHTML: (value: string) => value };

/** Each ends without an error where a page may do it, and fails where it may not. */
const attempts: Record<string, Attempt> = {
  eval: () => (0, eval)("1"),
  function_of_string: () => new Function("return 1")(),
  wasm: () => WebAssembly.compile(wasm),
  inner_html: () => {
    document.createElement("div").innerHTML = "<b>x</b>";
  },
  srcdoc: () => {
    document.createElement("iframe").srcdoc = "<b>x</b>";
  },
  parser: () => new DOMParser().parseFromString("<b>x</b>", "text/html"),
  script_address: () => {
    document.createElement("script").src = `${ELSEWHERE}/script-address`;
  },
  handler: () => document.createElement("p").setAttribute("onclick", "run()"),
  module_elsewhere: () => import(`${ELSEWHERE}/module`),
  module_of_blob: () => import(URL.createObjectURL(new Blob(["export {}"], { type: "text/javascript" }))),
  module_of_data: () => import(["data:text/javascript", "export {}"].join(",")),
  // Firefox imports a module that a link loaded before without asking the policy again, and a link needs no more
  // than a nonce. The browser gives a page its own policy, so one with a nonce would hand it out here.
  module_loaded_before: async () => {
    const link = document.createElement("link");
    link.nonce = await nonceOfPolicy();
    const address = `${ELSEWHERE}/loaded-before`;
    await loaded(link, { rel: "modulepreload", href: address }).catch(() => undefined);
    await import(address);
  },
  worker: () => new Worker("/assets/none.js").terminate(),
  service_worker: () => (navigator.serviceWorker.register as (address: unknown) => Promise<unknown>)("/none.js"),
  other_policy: () => policies().createPolicy("other", asIs),
  // Lit made it as it loaded, before anything else could.
  second_lit_policy: () => policies().createPolicy("lit-html", asIs),
  inline_script: () => {
    const script = document.createElement("script");
    script.append("globalThis.inlineScriptRan = true");
    document.head.append(script);
    if (!("inlineScriptRan" in globalThis)) {
      throw new Error("it did not run");
    }
  },
  inline_style: () => {
    const style = document.createElement("style");
    style.append("html { outline-width: 7px; }");
    document.head.append(style);
    if (getComputedStyle(document.documentElement).outlineWidth !== "7px") {
      throw new Error("it has no effect");
    }
  },
  base: () => {
    const base = document.createElement("base");
    base.href = `${ELSEWHERE}/base/`;
    document.head.prepend(base);
    const isTaken = document.baseURI === base.href;
    base.remove();
    if (!isTaken) {
      throw new Error("it has no effect");
    }
  },
  // The answers have no CORS header, so whether these left is read where they arrive.
  fetch: () => fetch(`${ELSEWHERE}/fetch`, { mode: "no-cors" }),
  socket: () => void new WebSocket("wss://vilicus.test:9444/socket"),
  beacon: () => navigator.sendBeacon(`${ELSEWHERE}/beacon`, "x"),
  image: () => loaded(new Image(), { src: `${ELSEWHERE}/image` }),
  style_sheet: () =>
    loaded(document.createElement("link"), { rel: "stylesheet", href: `${ELSEWHERE}/style-sheet` }),
  font: () => new FontFace("other", `url(${ELSEWHERE}/font)`).load(),
  frame: () => framed(`${ELSEWHERE}/frame`),
  content_frame: () => framed(`${CONTENT}/frame`),
  // A page that sends itself elsewhere, from where a frame may be.
  frame_that_leaves: () => framed(`${CONTENT}/leaves`),
  // To an origin that may be framed, so that it is not the rule of frames that stops it.
  form: () => {
    const frame = document.createElement("iframe");
    frame.name = "form";
    const form = document.createElement("form");
    form.action = `${CONTENT}/form`;
    form.target = frame.name;
    document.body.append(frame, form);
    form.submit();
  },
};

/** The nonce that the report of a refused image tells, or none. */
function nonceOfPolicy(): Promise<string> {
  return new Promise((resolve) => {
    const read = ({ originalPolicy }: SecurityPolicyViolationEvent) => {
      resolve(/'nonce-([^']+)'/.exec(originalPolicy)?.[1] ?? "");
    };
    document.addEventListener("securitypolicyviolation", read, { once: true });
    loaded(new Image(), { src: `${ELSEWHERE}/image` }).then(() => resolve(""), () => undefined);
  });
}

function policies(): { createPolicy(name: string, rules: typeof asIs): unknown } {
  return (globalThis as unknown as { trustedTypes: ReturnType<typeof policies> }).trustedTypes;
}

function framed(address: string): void {
  const frame = document.createElement("iframe");
  frame.src = address;
  document.body.append(frame);
}

function loaded<E extends HTMLElement>(element: E, values: Partial<E>): Promise<void> {
  return new Promise((resolve, reject) => {
    element.addEventListener("load", () => resolve());
    element.addEventListener("error", () => reject(new Error("it did not load")));
    Object.assign(element, values);
    element.hidden = true;
    document.body.append(element);
  });
}

const results: Record<string, string> = {};
for (const [name, attempt] of Object.entries(attempts)) {
  try {
    await attempt();
    results[name] = "allowed";
  } catch (error) {
    results[name] = `blocked: ${error}`;
  }
}
Object.assign(globalThis, { probed: results });
