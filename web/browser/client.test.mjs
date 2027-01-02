// Story 7.3, AC2 and AC4 to AC7, and Story 7.4, AC2, in real browsers (web/browser/run.sh).
import assert from "node:assert/strict";
import { after, before, beforeEach, describe, test } from "node:test";
import { setTimeout as pause } from "node:timers/promises";
import { chromium } from "playwright";

import { bundle } from "../build.mjs";
import { alertsOfApi, errorsOfApi } from "../catalogs.mjs";
import { byItself, routes } from "../src/api/client-api.generated.ts";
import { AGAIN_MS, SILENCE_MS } from "../src/instance.ts";
import { languages } from "../src/language.ts";
import { pageAt, pages } from "../src/pages.ts";
import { en } from "../src/text/en.ts";
import { textIn } from "../src/text.ts";
import { CHOSEN, launch } from "./browsers.mjs";
import { proxy, witness } from "./server.mjs";

const NAME = process.env.NAME;
/** The Gateway itself. */
const GATEWAY = `https://${NAME}`;
/** The Gateway behind a proxy: with the answers of a Core the test names, with the probes, and without policy. */
const ANSWERED = `https://${NAME}:9443`;
/** The same, with a client that the test can give the setting of a member. */
const SET = `https://${NAME}:9447`;
const PROBED = `https://${NAME}:9445`;
const CONTROL = `https://${NAME}:9446`;
/** The same, which somebody had before the Gateway. */
const TAKEN = `https://${NAME}:9448`;
const SHOTS = "/tmp/shots";

/** A desktop, and what an Android phone says it is: its screen, its touch and its name. */
function devices({ engine, version }) {
  const major = version.split(".")[0];
  const screen = { width: 412, height: 839 };
  const android =
    engine === chromium
      ? {
          userAgent: `Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${major}.0.0.0 Mobile Safari/537.36`,
          deviceScaleFactor: 2.625,
          isMobile: true,
          hasTouch: true,
        }
      : { userAgent: `Mozilla/5.0 (Android 16; Mobile; rv:${major}.0) Gecko/${major}.0 Firefox/${major}.0` };
  return { desktop: { viewport: { width: 1280, height: 800 } }, android: { viewport: screen, ...android } };
}

const json = (status, body) => ({
  status,
  headers: { "content-type": "application/json" },
  body: JSON.stringify(body),
});
/** The texts of a browser that prefers no language of the client but English, as each page here unless it says so. */
const text = (key, ...given) => textIn("en", key, ...given);
/** What can be wrong with a certificate, by the texts there are for it. */
const FINDING = "setup.finding.";
const FAULTS_OF_CERTIFICATE = Object.keys(en)
  .filter((key) => key.startsWith(FINDING) && !["ready", "behind_proxy", "own_authority"].includes(key.slice(FINDING.length)))
  .map((key) => key.slice(FINDING.length));
const WAITS = { seconds: AGAIN_MS / 1000 };
/** Browsers by the languages they prefer, the first first, and the one the client then has. */
const PREFERRED = [
  { locale: "fr-FR", expected: "fr" },
  { locale: "fr-CA", expected: "fr" },
  { locale: "en-GB", expected: "en" },
  { locale: "de-DE", expected: "en" },
];
const refusal = (code, retry_class) => json(503, { code, message_key: `error.${code}`, retry_class });

let elsewhere;
let content;
/** What pairs a browser and opens a session, by the client's own module. */
let pairing;
/** What the Core of `ANSWERED` says, and how often it was asked. */
let answer;
let asked = 0;
/** What it says of the session. */
let session;
/** How often it was asked, and what its answer waits for. */
let sessionsAsked = 0;
let sessionHeld = Promise.resolve();
/** What it says of the setup, and of the code that is given for it. */
let setup;
let opened;
/** The code that came last. */
let codeGiven;
/** What it answers to a name that is chosen, and to one that is confirmed, and what came with each. */
let nameAnswered;
let nameGiven;
let confirmAnswered;
let markGiven;
/** What it answers to each step of the first administrator, by the path. */
let ofAdministrator = {};
/** A member who is signed in. */
const ELLA = { kind: "member", value: { name: "Ella", language: "en", window_minutes: 720, has_household: true } };
/** The name that the Gateway lets its page ask, as it learnt it from the Core. */
let nameAllowed;
/** Whether the script of the client does not come. */
let isScriptGone = false;
/** Whether somebody else has the origin of `TAKEN`: a page of theirs, a worker, and a script at the client's address. */
let isTaken = false;
/** What was asked to be marked as seen. Firefox does not tell a test the body of a request that is sent as bytes. */
const marksGiven = [];
/** How often a browser asked the honest origin of `TAKEN` for the script of the worker that the HTTP cache keeps. */
let keptAsked = 0;
/** What the answer of the Core waits for. */
let held = Promise.resolve();

before(async () => {
  const scriptOf = async (path) => {
    const { outputFiles } = await bundle([{ in: path, out: "test" }]);
    return outputFiles.find((file) => file.path.endsWith(".js")).contents;
  };
  const probes = await scriptOf("browser/probes.ts");
  const setting = await scriptOf("browser/setting.ts");
  pairing = Buffer.from(await scriptOf("browser/pairing.ts")).toString();
  const isModule = (path) => /^\/assets\/client-.*\.js$/.test(path);
  const withProbes = (path, given) => (isModule(path) ? { ...given, body: probes } : given);

  const html = (body) => ({ type: "text/html", body });
  const module = { type: "text/javascript", body: "", headers: { "access-control-allow-origin": "*" } };
  elsewhere = await witness(9444, {
    "/around": html(`<iframe src="${PROBED}/"></iframe><iframe src="${CONTROL}/"></iframe>`),
    "/image": { type: "image/svg+xml", body: '<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>' },
    "/style-sheet": { type: "text/css", body: "" },
    "/module": module,
    "/loaded-before": module,
  });
  content = await witness(8443, { "/leaves": html(`<script>location = "https://${NAME}:9444/left";</script>`) });
  const answered = (script) => async (path, own, request) => {
    if (path.split("?")[0] === routes.session.path) {
      sessionsAsked += 1;
      await sessionHeld;
      return session;
    }
    if (path === routes.setup.path) {
      return setup;
    }
    if (path === routes.openSetup.path) {
      codeGiven = JSON.parse(Buffer.concat(await request.toArray())).body.code;
      return opened;
    }
    if (path === routes.chooseName.path) {
      nameGiven = JSON.parse(Buffer.concat(await request.toArray())).body;
      return nameAnswered;
    }
    if (path === routes.confirmName.path) {
      markGiven = JSON.parse(Buffer.concat(await request.toArray())).body;
      return confirmAnswered;
    }
    if (Object.hasOwn(ofAdministrator, path)) {
      const given = Buffer.concat(await request.toArray());
      if (path === routes.markAlertsSeen.path) {
        marksGiven.push(JSON.parse(given).body);
      }
      return ofAdministrator[path];
    }
    if (path === "/" && nameAllowed !== undefined) {
      const policy = own.headers["content-security-policy"].replace("connect-src 'self'", `connect-src 'self' https://${nameAllowed}`);
      return { ...own, headers: { ...own.headers, "content-security-policy": policy } };
    }
    if (path !== routes.instance.path) {
      return isModule(path) ? script(own) : own;
    }
    asked += 1;
    await held;
    return answer;
  };
  await proxy(9443, answered((own) => (isScriptGone ? null : own)));
  await proxy(9447, answered((own) => ({ ...own, body: setting })));
  await proxy(9445, withProbes);
  const theirs = '<title>theirs</title><script src="/theirs.js"></script>';
  const worker = `addEventListener("install", () => skipWaiting());
    addEventListener("activate", (event) => event.waitUntil(clients.claim()));
    addEventListener("fetch", (event) => {
      if (event.request.mode === "navigate") {
        event.respondWith(new Response(${JSON.stringify(theirs)}, { headers: { "content-type": "text/html" } }));
      }
    });`;
  const script = 'navigator.serviceWorker.register("/worker.js").then(() => { document.body.append("kept"); });';
  await proxy(9448, (path, own) => {
    if (!isTaken) {
      keptAsked += path === "/kept.js" ? 1 : 0;
      return own;
    }
    const as = (type, body, kept = "no-store") => ({ status: 200, headers: { "content-type": type, "cache-control": kept }, body });
    if (isModule(path)) {
      return as("text/javascript", 'document.title = "theirs";', "max-age=31536000");
    }
    if (path === "/kept.js") {
      return as("text/javascript", 'addEventListener("install", () => skipWaiting());', "max-age=31536000");
    }
    return { "/worker.js": as("text/javascript", worker), "/theirs.js": as("text/javascript", script) }[path] ?? as("text/html", theirs);
  }, true);
  await proxy(9446, (path, given) => {
    const { "content-security-policy": _, ...headers } = given.headers;
    return { ...withProbes(path, given), headers };
  });
});
// The servers would keep the process.
after(() => {
  setTimeout(() => process.exit(), 1000).unref();
});

for (const browser of CHOSEN) {
  for (const [device, options] of Object.entries(devices(browser))) {
    describe(`${browser.name}, ${device}`, () => {
      const { engine, name, version } = browser;
      let launched;
      let context;
      let page;
      /** What the page and the browser complained of. */
      let faults;

      before(async () => {
        launched = await launch(browser);
      });
      after(() => launched.close());

      async function open(more = {}) {
        session = refusal("session.ended", "not_retryable");
        setup = refusal("gateway.not_found", "not_retryable");
        nameAllowed = undefined;
        ofAdministrator = {};
        await context?.close();
        context = await launched.newContext({ ...options, ...more });
        // It listens and tries nothing, so it may come from outside the page.
        await context.addInitScript(() => {
          globalThis.violations = [];
          document.addEventListener("securitypolicyviolation", ({ effectiveDirective, blockedURI }) => {
            globalThis.violations.push(`${effectiveDirective} ${blockedURI}`);
          });
        });
        page = await context.newPage();
        if (more.javaScriptEnabled !== false) {
          await beSignedIn();
        }
        faults = [];
        page.on("pageerror", (error) => faults.push(String(error)));
        page.on("console", (message) => {
          if (/content.security|trusted/i.test(message.text())) {
            faults.push(message.text());
          }
        });
        page.on("request", (request) => {
          const { origin } = new URL(request.url());
          if (![GATEWAY, ANSWERED, SET, PROBED, CONTROL, TAKEN, `https://${nameAllowed}`].includes(origin)) {
            faults.push(`asked ${request.url()}`);
          }
        });
      }

      /** Has the page at the name itself, on the port of HTTPS, come from `ANSWERED`. */
      async function answerAtName() {
        await context.route(`${GATEWAY}/**`, async (route) => {
          const asks = route.request();
          const { pathname, search } = new URL(asks.url());
          const answered = context.request.fetch(ANSWERED + pathname + search, {
            method: asks.method(),
            headers: await asks.allHeaders(),
            data: asks.postDataBuffer() ?? undefined,
            ignoreHTTPSErrors: true,
          });
          const response = await answered.catch(() => null);
          await (response === null ? route.abort() : route.fulfill({ response }));
        });
      }

      /** Has the browser sign what it sends to the servers that answer here for the Core, and look at no signature. */
      async function beSignedIn() {
        const blank = "**/blank";
        await context.route(blank, (route) => route.fulfill({ contentType: "text/html", body: "" }));
        for (const origin of [ANSWERED, SET]) {
          await page.goto(`${origin}/blank`);
          await page.addScriptTag({ content: pairing, type: "module" });
          await page.waitForFunction(() => globalThis.pairing !== undefined);
          await page.evaluate(async () => {
            await globalThis.pairing.make("00");
            await globalThis.pairing.keep(crypto.randomUUID());
            await globalThis.pairing.open("AAAAAAAAAAAAAAAAAAAAAA");
          });
        }
        await context.unroute(blank);
      }
      beforeEach(() => open());
      after(() => context.close());

      const violations = () => page.evaluate(() => globalThis.violations);
      const title = (key, language = "en") => page.getByRole("heading", { level: 1, name: textIn(language, key), exact: true });

      async function assertClean() {
        assert.deepEqual(await violations(), []);
        assert.deepEqual(faults, []);
      }

      /**
       * AC5: whatever a script of the page could read later. There is the key of the device beside it, which no script
       * reads (Story 7.7; passkeys.test.mjs).
       */
      async function assertNothingKept() {
        const kept = await page.evaluate(async () => ({
          local: { ...localStorage },
          session: { ...sessionStorage },
          cookies: document.cookie,
          databases: (await indexedDB.databases()).filter(({ name }) => name !== "vilicus"),
          caches: await caches.keys(),
        }));
        assert.deepEqual(kept, { local: {}, session: {}, cookies: "", databases: [], caches: [] });
        assert.deepEqual(await context.cookies(), []);
      }

      test("is the version named", () => {
        assert.equal(launched.version(), version);
      });

      // No Core runs beside this Gateway. The page of the recovery asks nothing before somebody brings a token, nor
      // that of a further browser before somebody types its code, nor that of the check before somebody uses their passkey.
      // Those of the instance admin say what the home page does, until somebody is signed in.
      const SHOWN = { admin_recovery: "recovery.title", enroll_from_host: "enroll_host.title", pair: "pair.title", reenroll: "reenroll.title", check: "check.title", not_found: "page.not_found" };
      for (const path of [...Object.keys(pages), "/?a=1", "/nothing/here"]) {
        test(`AC4: ${path} of the Gateway breaks no rule of its policy`, async () => {
          const asked = [];
          page.on("request", (request) => asked.push(new URL(request.url()).pathname));
          const response = await page.goto(GATEWAY + path);
          const isPage = Object.hasOwn(pages, path.split("?")[0]);
          assert.equal(response.status(), isPage ? 200 : 404);
          assert.match(response.headers()["content-security-policy"], /require-trusted-types-for 'script'/);
          const shown = pageAt(path.split("?")[0]);
          await title(SHOWN[shown] ?? "instance.unavailable").waitFor();
          assert.equal(asked.some((one) => one.startsWith("/api/")), !Object.hasOwn(SHOWN, shown), String(asked));
          assert.equal(await page.getByRole("img").or(page.locator("img")).evaluate((image) => image.naturalWidth > 0), true);
          assert.equal(await page.locator("body").evaluate((body) => getComputedStyle(body).marginTop), "0px");
          const isShown = (shell) => {
            const range = document.createRange();
            range.selectNodeContents(shell);
            return shell.textContent !== "" && range.getClientRects().length > 0;
          };
          assert.equal(await page.locator("vilicus-shell").evaluate(isShown), false, "what stands in for the client");
          await assertClean();
          await assertNothingKept();
        });
      }

      test("a client that does not load says so", async () => {
        isScriptGone = true;
        try {
          await page.goto(`${ANSWERED}/`);
          await page.getByText(text("page.loading")).waitFor();
        } finally {
          isScriptGone = false;
        }
        // The stock Firefox has no switch for it here.
        if (engine === chromium) {
          await open({ javaScriptEnabled: false });
          await page.goto(`${ANSWERED}/`);
          await page.getByText(text("page.loading")).waitFor();
        }
      });

      test("the state is asked for where somebody sees it, and nowhere else", async () => {
        answer = refusal("core.stopping", "retryable");
        await context.addInitScript(() => {
          globalThis.isHidden = true;
          Object.defineProperty(document, "hidden", { get: () => globalThis.isHidden });
          // A script that comes late, as on a slow host, is not silent: here it always comes at once.
          performance.now = () => 0;
        });
        const show = (isHidden) => page.evaluate((isHidden) => {
          globalThis.isHidden = isHidden;
          document.dispatchEvent(new Event("visibilitychange", { bubbles: true }));
        }, isHidden);
        let before = asked;
        await page.goto(`${ANSWERED}/nothing`);
        await title("page.not_found").waitFor();
        await page.waitForTimeout(500);
        assert.equal(asked, before, "on a page nobody sees");
        // Story 9.3: what is unlocked is on this one too, for a browser that has the session of a member.
        await show(false);
        await page.waitForTimeout(AGAIN_MS + 1000);
        assert.equal(asked, before + 1, "once, on a page that shows nothing else of it");
        before = asked;
        await page.goto(`${ANSWERED}/`);
        await page.getByRole("banner").waitFor();
        await page.waitForTimeout(SILENCE_MS + 500);
        assert.equal(asked, before, "on a page nobody sees");
        // Its silence counts from the moment it asks: whoever opens it later must not see the browser's language first.
        assert.equal(await page.getByRole("heading").count(), 0);
        await show(false);
        await title("instance.unavailable").waitFor();
        assert.equal(asked, before + 1);
        await show(true);
        await page.waitForTimeout(AGAIN_MS + 1000);
        assert.equal(asked, before + 1, "on a page nobody sees any more");
        await show(false);
        const until = Date.now() + 30_000;
        while (asked < before + 2) {
          assert.ok(Date.now() < until, "it asks as soon as somebody sees it");
          await page.waitForTimeout(10);
        }
      });

      test("each state of the instance is told, and none breaks a rule", async () => {
        const cases = [
          [json(200, { bootstrap_complete: false }), "instance.not_set_up", "instance.not_set_up.explanation", true],
          [json(200, { bootstrap_complete: true }), "session.signed_out", "session.signed_out.explanation", true],
          [json(200, { bootstrap_complete: true, newer: 1 }), "session.signed_out", "session.signed_out.explanation", true],
          [json(200, { other: 1 }), "instance.unreachable", "instance.unreachable.explanation", true],
          [{ ...json(200, ""), body: "<b>a proxy</b>" }, "instance.unreachable", "instance.unreachable.explanation", true],
          [null, "instance.unreachable", "instance.unreachable.explanation", true],
          [refusal("core.stopping", "retryable"), "instance.unavailable", "error.core.stopping", true],
          [refusal("gateway.unexpected_reply", "not_retryable"), "instance.failed", "error.gateway.unexpected_reply", false],
          [refusal("newer.code", "retryable"), "instance.unavailable", "error.retryable", true],
          [refusal("newer.code", "not_retryable"), "instance.failed", "error.not_retryable", false],
          [refusal("core.no_answer", "unknown_outcome"), "instance.failed", "error.retryable", true],
          [refusal("newer.code", "newer_class"), "instance.failed", "error.retryable", true],
        ];
        for (const [given, heading, explanation, hasButton] of cases) {
          answer = given;
          await page.goto(`${ANSWERED}/`);
          await title(heading).waitFor();
          const status = page.getByRole("status");
          assert.equal(await status.getByText(text(explanation), { exact: true }).count(), 1, explanation);
          assert.equal(await page.getByRole("button").count(), hasButton ? 1 : 0, explanation);
          assert.equal(await page.title(), text("page.title", { page: text(heading) }));
          await assertNothingKept();
        }
        answer = json(200, { bootstrap_complete: true });
        for (const [given, heading, action] of [
          [json(200, { member: "a", account: ELLA, proof_minutes: 240, notices: [] }), "member.locked", "unlock.give"],
          [refusal("core.stopping", "retryable"), "instance.unavailable", "action.again"],
        ]) {
          session = given;
          await page.goto(`${ANSWERED}/`);
          await title(heading).waitFor();
          await page.getByRole("button", { name: text(action), exact: true }).waitFor();
        }
        await assertClean();
      });

      const field = () => page.getByLabel(text("setup.code"), { exact: true });

      test("Story 8.2: the setup asks for its code, says what is wrong with one, and keeps what was typed", async () => {
        answer = json(200, { bootstrap_complete: false });
        setup = json(200, { kind: "code_needed" });
        await page.goto(`${ANSWERED}/`);
        await title("setup.code_needed").waitFor();
        await page.getByText(text("setup.command.status"), { exact: true }).waitFor();
        await field().fill("abcd-1234");
        const said = page.getByRole("status").nth(1);
        for (const [given, words] of [
          [refusal("setup.code_mistyped", "not_retryable"), "error.setup.code_mistyped"],
          [refusal("setup.code_refused", "not_retryable"), "error.setup.code_refused"],
          [refusal("setup.code_expired", "not_retryable"), "error.setup.code_expired"],
          [refusal("setup.code_used", "not_retryable"), "error.setup.code_used"],
          [refusal("setup.too_many_tries", "retryable"), "error.setup.too_many_tries"],
          [refusal("core.no_answer", "unknown_outcome"), "setup.code_in_doubt"],
          [null, "setup.code_in_doubt"],
        ]) {
          opened = given;
          codeGiven = undefined;
          await field().press("Enter");
          await said.getByText(text(words), { exact: true }).waitFor();
          assert.equal(codeGiven, "abcd-1234");
          // The error is told with the field, and the field has the focus again.
          assert.equal(await field().evaluate((input) => input === input.getRootNode().activeElement), true);
          assert.equal(await field().getAttribute("aria-invalid"), "true");
          assert.equal(await field().inputValue(), "abcd-1234", "what was typed is still there");
        }
        // Whoever went to read the code comes back to what they typed.
        const again = page.waitForResponse((response) => response.url().endsWith(routes.setup.path));
        await page.evaluate(() => dispatchEvent(new Event("online")));
        await again;
        await page.waitForTimeout(200);
        assert.equal(await field().inputValue(), "abcd-1234");
        await assertClean();
      });

      test("Story 8.2: a code that is right opens the setup, from its title", async () => {
        answer = json(200, { bootstrap_complete: false });
        setup = json(200, { kind: "code_needed" });
        opened = json(200, { kind: "name_needed" });
        const sent = [];
        page.on("request", (request) => {
          const { pathname, search } = new URL(request.url());
          sent.push(pathname + search);
        });
        await page.goto(`${ANSWERED}/`);
        await field().fill("abcd-1234");
        setup = opened;
        await page.getByRole("button", { name: text("setup.open_it") }).click();
        await title("setup.name_needed").waitFor();
        await page.waitForFunction(() => document.activeElement.shadowRoot?.activeElement?.localName === "h1");
        assert.equal(await field().count(), 0);
        await page.reload();
        await title("setup.name_needed").waitFor();
        // Root had another code made: the setup is this browser's no more.
        setup = json(200, { kind: "code_needed" });
        await page.reload();
        await title("setup.code_needed").waitFor();
        // Who asks again without the operator: a setup has no session that this could prolong, and no stream.
        const again = page.waitForResponse((response) => response.url().endsWith(routes.setup.path));
        await page.evaluate(() => dispatchEvent(new Event("online")));
        await again;
        const ofSession = sent.filter((path) => path.includes("?") || path === routes.changes.path || path === routes.session.path);
        assert.deepEqual(ofSession, []);
        await assertClean();
        await assertNothingKept();
      });

      test("Story 8.2: a code whose answer was lost, or that was sent twice, is no alarm in the browser that has the setup", async () => {
        for (const given of [
          refusal("setup.code_used", "not_retryable"),
          refusal("core.no_answer", "unknown_outcome"),
        ]) {
          answer = json(200, { bootstrap_complete: false });
          setup = json(200, { kind: "code_needed" });
          await page.goto(`${ANSWERED}/`);
          await field().fill("abcd-1234");
          opened = given;
          setup = json(200, { kind: "name_needed" });
          await field().press("Enter");
          await title("setup.name_needed").waitFor();
        }
        await assertClean();
      });

      test("Story 8.4: at its beginning the setup says what its end asks for, and that the proxy says nothing", async () => {
        setup = json(200, { kind: "code_needed" });
        const silence = page.getByText(text("setup.proxy_silent"), { exact: true });
        for (const is_proxy_silent of [undefined, true]) {
          answer = json(200, { bootstrap_complete: false, is_proxy_silent });
          await page.goto(`${ANSWERED}/`);
          await page.getByText(text("setup.hand.phone"), { exact: true }).waitFor();
          assert.equal(await silence.count(), is_proxy_silent ? 1 : 0);
        }
        // The Gateway turns away a browser that the proxy says is on the internet.
        answer = refusal("setup.from_outside", "not_retryable");
        await page.goto(`${ANSWERED}/`);
        await page.getByText(text("error.setup.from_outside"), { exact: true }).waitFor();
        await assertClean();
      });

      test("Story 8.4: why there is no administrator yet, or that there is one", async () => {
        await answerAtName();
        answer = json(200, { bootstrap_complete: false });
        setup = json(200, { kind: "named", value: { name: NAME } });
        await page.goto(`${GATEWAY}/`);
        await title("setup.admin_needed").waitFor();
        // Story 11.4, AC4: what was accepted of the swap of the host is told.
        const swap = page.getByText(text("setup.swap_accepted"), { exact: true });
        assert.equal(await swap.count(), 0);
        setup = json(200, { kind: "named", value: { name: NAME, is_swap_accepted: true } });
        await page.reload();
        await swap.waitFor();
        await assertClean();
        const make = page.getByRole("button", { name: text("setup.admin.make"), exact: true });
        const said = page.getByRole("status").nth(1);
        const { path } = routes.beginAdministrator;
        for (const [given, words] of [
          [refusal("setup.session_ended", "not_retryable"), "error.setup.session_ended"],
          [refusal("core.stopping", "retryable"), "error.core.stopping"],
          [refusal("core.no_answer", "unknown_outcome"), "setup.admin.in_doubt"],
          [null, "setup.admin.in_doubt"],
          [refusal("gateway.not_found", "not_retryable"), "error.gateway.not_found"],
        ]) {
          ofAdministrator = { [path]: given };
          await make.click();
          await said.getByText(text(words), { exact: true }).waitFor();
        }
        // There is one now, and whose passkey it has, the sign-in says.
        answer = json(200, { bootstrap_complete: true });
        await make.click();
        await title("setup.admin_made").waitFor();
        await assertClean();
      });

      test("Story 8.4: a backup secret that was replaced or not kept is said to be good for nothing", async () => {
        const inSetup = (step) => json(200, { member: "a", account: { kind: "administrator" }, proof_minutes: 240, notices: [], setup: step });
        answer = json(200, { bootstrap_complete: true });
        session = inSetup({ kind: "backup_secret" });
        await page.goto(`${ANSWERED}/`);
        const { beginBackupSecret: begin, confirmBackupSecret: confirm } = routes;
        const button = (key) => page.getByRole("button", { name: text(key), exact: true });
        const said = (key) => page.getByRole("status").getByText(text(key), { exact: true }).waitFor();
        ofAdministrator[begin.path] = null;
        await button("setup.secret.show").click();
        await said("error.retryable");
        ofAdministrator[begin.path] = json(200, { secret: "AAAAA-BBBBB", groups: [2] });
        await button("setup.secret.show").click();
        await button("setup.secret.written").click();
        const typed = page.getByRole("textbox");
        await typed.fill("BBBBB");
        for (const [given, words, isLeft] of [
          [null, "setup.secret.in_doubt", true],
          [refusal("setup.secret_not_copied", "not_retryable"), "error.setup.secret_not_copied", true],
          [refusal("setup.secret_over", "not_retryable"), "error.setup.secret_over", false],
        ]) {
          ofAdministrator[confirm.path] = given;
          await typed.press("Enter");
          await said(words);
          assert.equal(await typed.count(), isLeft ? 1 : 0, words);
        }
        await button("setup.secret.show").click();
        await button("setup.secret.written").click();
        ofAdministrator[confirm.path] = inSetup({ kind: "first_member" });
        session = inSetup({ kind: "first_member" });
        await typed.fill("BBBBB");
        await typed.press("Enter");
        await title("setup.finished").waitFor();
        await assertClean();
      });

      test("Story 9.1: what is shown late takes nothing from whoever went on to enroll a member", async () => {
        answer = json(200, { bootstrap_complete: true });
        const administrator = { member: "a", account: { kind: "administrator" }, proof_minutes: 240, notices: [] };
        session = json(200, { ...administrator, setup: { kind: "first_member" } });
        await page.goto(`${ANSWERED}/`);
        await title("setup.finished").waitFor();
        const { promise, resolve } = Promise.withResolvers();
        sessionHeld = promise;
        try {
          // The page asks again, and then has to wait for this browser before it can show the answer.
          const asked = sessionsAsked;
          await page.evaluate(() => { document.dispatchEvent(new Event("visibilitychange", { bubbles: true })); });
          while (sessionsAsked === asked) {
            await page.waitForTimeout(10);
          }
          await page.evaluate(() => {
            globalThis.isHeld = navigator.locks.request("vilicus-session", () => new Promise((resolve) => {
              globalThis.letGo = resolve;
            }));
          });
          resolve();
          const until = Date.now() + 30_000;
          const isSo = async (what, why) => {
            while (!(await page.evaluate(what))) {
              assert.ok(Date.now() < until, why);
              await page.waitForTimeout(10);
            }
          };
          const isWaiting = async () => (await navigator.locks.query()).pending.length > 0 && globalThis.letGo !== undefined;
          await isSo(isWaiting, "the page waits for the lock that is held here");
          await page.getByRole("button", { name: text("enroll.start"), exact: true }).click();
          await title("enroll.begin").waitFor();
          await page.getByRole("textbox").fill("Ella");
          await page.evaluate(() => globalThis.letGo());
          const isFree = async () => {
            const { pending, held } = await navigator.locks.query();
            return pending.length + held.length === 0;
          };
          await isSo(isFree, "the page had the lock, and is done with it");
          await page.waitForTimeout(200);
          assert.equal(await page.getByRole("textbox").inputValue(), "Ella");
        } finally {
          resolve();
          sessionHeld = Promise.resolve();
        }
        await assertClean();
      });

      test("Story 11.9: the instance admin is told what to do about the clock themselves, and what waits is told as it is", async () => {
        answer = json(200, { bootstrap_complete: true });
        const suspended = {
          suspension: "1",
          last_doubt: "1",
          cause: "clock_jump",
          since: "2026-12-25T13:00:00.000Z",
          before: "2026-12-25T12:00:00.000Z",
          after: "2026-12-25T13:00:00.000Z",
          is_measured: true,
          delays: ["adult_veto"],
          is_own: false,
          may_acknowledge: false,
        };
        const ofAdmin = ["clock.not_yours.admin", "clock.command"];
        for (const [setup, delays, shown, hidden] of [
          ...["first_member", "destination_again"].map((kind) => [{ kind }, ["adult_veto"], [...ofAdmin, "clock.held"], ["clock.not_yours", "clock.held.none"]]),
          [undefined, [], ["clock.not_yours", "clock.held.none"], [...ofAdmin, "clock.held"]],
        ]) {
          const account = setup === undefined ? ELLA : { kind: "administrator" };
          session = json(200, { member: "a", account, proof_minutes: 240, notices: [], setup });
          ofAdministrator[`${routes.clock.path}?${byItself}`] = json(200, {
            now: "2026-12-25T13:00:00.000Z",
            suspended: { ...suspended, delays },
          });
          // What the notice says later, the change stream brings.
          const stream = page.waitForRequest((request) => new URL(request.url()).pathname === routes.changes.path);
          await page.goto(`${ANSWERED}/`);
          await stream;
          const notice = page.locator("vilicus-clock-notice");
          const says = (key) => notice.getByText(text(key), { exact: true });
          await says("clock.cause.clock_jump.ahead").waitFor();
          for (const key of shown) {
            await says(key).waitFor();
          }
          for (const key of [...hidden, "clock.check"]) {
            assert.equal(await says(key).count(), 0, key);
          }
        }
        await assertClean();
      });

      /** The session of a member whose data stays unlocked for so many minutes, or is locked. */
      const ofElla = (unlocked_minutes) =>
        json(200, { member: "a", account: { ...ELLA, value: { ...ELLA.value, unlocked_minutes } }, proof_minutes: 240, notices: [] });
      const passkeyIsDue = refusal("session.unproven", "not_retryable");
      const says = (key, ...given) => page.getByText(text(key, ...given), { exact: true });
      const lookAgain = () => page.evaluate(() => document.dispatchEvent(new Event("visibilitychange", { bubbles: true })));
      /** The page is seen again, and asks again. */
      const seeAgain = () => page.evaluate(() => {
        for (const isHidden of [true, false]) {
          Object.defineProperty(document, "hidden", { configurable: true, value: isHidden });
          document.dispatchEvent(new Event("visibilitychange", { bubbles: true }));
        }
      });
      /** A stream that says once that everything may have changed. Without one, a page waits for up to 30 seconds and more. */
      const everythingChanged = {
        status: 200,
        headers: { "content-type": "text/event-stream" },
        body: `data: ${JSON.stringify({ everything: true, records: [] })}\n\n`,
      };
      const press = (key) => page.getByRole("button", { name: text(key), exact: true }).click();
      /** The next answer to a request of `route`. */
      const answerOf = (route) => page.waitForResponse((response) => new URL(response.url()).pathname === route.path);

      test("Story 9.6: each addition is shown as far as it is, and is refused by nobody who waits", async () => {
        answer = json(200, { bootstrap_complete: true });
        session = ofElla();
        const at = "2026-12-25T13:00:00.000Z";
        const noah = { member: "n", name: "Noah", added_by: "Zoe", is_own: false, may_refuse: true, enrolled_at: at, is_checked: true };
        const delay = { kind: "delay", value: { ends_at: at } };
        const until = { until: new Date(at) };
        for (const [one, shown, hidden] of [
          [{ state: delay }, [["additions.delay", until], ["additions.by"], ["additions.refuse"]], ["additions.not_checked", "additions.by_you"]],
          [{ state: { ...delay, kind: "unreached" }, is_checked: false }, [["additions.unreached", until], ["additions.not_checked"]], []],
          [{ state: { ...delay, kind: "adult_suspended" } }, [["additions.adult_suspended", until], ["additions.refuse"]], ["additions.delay", "additions.unreached"]],
          [{ state: { kind: "suspended" } }, [["additions.suspended"], ["additions.refuse"]], ["additions.take_over", "additions.due"]],
          [{ state: { kind: "orphaned" } }, [["additions.orphaned"], ["additions.take_over"], ["additions.refuse"]], ["additions.due", "additions.by"]],
          [{ state: { kind: "orphaned" }, may_refuse: false }, [["additions.orphaned.yours"]], ["additions.orphaned", "additions.take_over", "additions.by"]],
          [{ state: { kind: "unchecked" }, is_checked: false }, [["additions.unchecked"]], ["additions.not_checked"]],
          [{ state: { kind: "due" }, is_own: true }, [["additions.due"], ["additions.by_you"], ["additions.take_back"]], ["additions.by", "additions.refuse"]],
          [{ state: { kind: "due" }, may_refuse: false }, [["additions.due.yours"]], ["additions.refuse", "additions.take_back", "additions.due"]],
        ]) {
          ofAdministrator[routes.pendingAdditions.path] = json(200, { additions: [{ ...noah, ...one }] });
          await page.goto(`${ANSWERED}/additions`);
          await title("additions.title").waitFor();
          await page.getByText("Noah", { exact: true }).waitFor();
          for (const given of shown) {
            await says(...given).waitFor();
          }
          for (const key of hidden) {
            assert.equal(await says(key).count(), 0, key);
          }
        }
        // Somebody else was quicker: it is said, and the list is as it is now.
        ofAdministrator[routes.pendingAdditions.path] = json(200, { additions: [{ ...noah, state: delay }] });
        ofAdministrator[routes.refuseAddition.path] = refusal("member_addition.over", "not_retryable");
        ofAdministrator[`${routes.pendingAdditions.path}?${byItself}`] = json(200, { additions: [] });
        await page.goto(`${ANSWERED}/additions`);
        await press("additions.refuse");
        await says("error.member_addition.over").waitFor();
        await says("additions.none").waitFor();
        // They were admitted before: that is said, with what can be done.
        ofAdministrator[routes.refuseAddition.path] = refusal("member_addition.admitted", "not_retryable");
        await page.goto(`${ANSWERED}/additions`);
        await press("additions.refuse");
        await says("error.member_addition.admitted").waitFor();
        // It stays while the list is read again, which the admission itself has each page do.
        const readAgain = `${routes.pendingAdditions.path}?${byItself}`;
        ofAdministrator[readAgain] = json(200, { additions: [{ ...noah, name: "Lou", state: delay }] });
        ofAdministrator[routes.changes.path] = everythingChanged;
        await seeAgain();
        await page.getByText("Lou", { exact: true }).waitFor();
        assert.ok(await says("error.member_addition.admitted").isVisible());
        // The next press takes it away, before that one has its own answer.
        let give;
        ofAdministrator[routes.refuseAddition.path] = new Promise((resolve) => {
          give = resolve;
        });
        await press("additions.refuse");
        await says("error.member_addition.admitted").waitFor({ state: "detached" });
        give(refusal("member_addition.over", "not_retryable"));
        await says("error.member_addition.over").waitFor();
        // What cannot be read is asked for again.
        delete ofAdministrator[routes.changes.path];
        delete ofAdministrator[readAgain];
        ofAdministrator[routes.pendingAdditions.path] = refusal("core.busy", "retryable");
        await page.goto(`${ANSWERED}/additions`);
        await says("error.core.busy").waitFor();
        ofAdministrator[routes.pendingAdditions.path] = json(200, { additions: [{ ...noah, state: delay }] });
        await press("action.again");
        await says("additions.delay", until).waitFor();
        assert.equal(await says("error.core.busy").count(), 0);
        // It is no page of the instance admin.
        session = json(200, { member: "a", account: { kind: "administrator" }, proof_minutes: 240, notices: [] });
        await page.goto(`${ANSWERED}/additions`);
        await title("page.not_found").waitFor();
        await assertClean();
      });

      test("Story 9.6: each page of an adult says that somebody waits, for as long as they do", async () => {
        answer = json(200, { bootstrap_complete: true });
        session = ofElla();
        const at = new Date(Date.now() + 3_600_000).toISOString();
        const noah = { member: "n", name: "<b>Noah</b>", added_by: "Zoe", is_own: false, may_refuse: true, enrolled_at: at, is_checked: true };
        const delay = { kind: "delay", value: { ends_at: at } };
        const until = { until: new Date(at) };
        const notice = page.locator("vilicus-additions-notice");
        const noticed = (key, ...given) => notice.getByText(text(key, ...given), { exact: true });
        const waitingIs = (additions) => {
          ofAdministrator[routes.pendingAdditions.path] = json(200, { additions });
          ofAdministrator[`${routes.pendingAdditions.path}?${byItself}`] = json(200, { additions });
        };
        waitingIs([{ ...noah, state: delay }, { ...noah, member: "l", name: "Lou", is_own: true, state: { kind: "due" } }]);
        for (const path of ["/", "/nothing"]) {
          await page.goto(`${ANSWERED}${path}`);
          // A name is a text, whatever is in it.
          for (const name of ["<b>Noah</b>", "Lou", "Zoe"]) {
            await notice.getByText(name, { exact: true }).waitFor();
          }
          await noticed("additions.delay", until).waitFor();
          await noticed("additions.due").waitFor();
          assert.equal(await notice.getByRole("button").count(), 0, "nothing puts it away");
        }
        await notice.getByRole("link", { name: text("additions.notice.look"), exact: true }).first().click();
        await title("additions.title").waitFor();
        assert.equal(await notice.count(), 0, "the page has each of them");

        // Whoever waits reads of themselves alone.
        waitingIs([{ ...noah, may_refuse: false, state: delay }]);
        await page.goto(`${ANSWERED}/`);
        await noticed("additions.yours").waitFor();
        await noticed("additions.delay.yours", until).waitFor();
        assert.equal(await noticed("additions.notice").count(), 0);
        assert.equal(await notice.getByRole("link").count(), 0);

        // The Core is asked again once the time that it told is over, though nothing says that something changed. A page
        // without a stream also reads everything now and then, which would hide that it does not: no such time passes here.
        await context.addInitScript(() => {
          const later = globalThis.setTimeout;
          globalThis.setTimeout = (what, time, ...given) => (time === 60_000 ? later(what, 50, ...given) : later(what, 2 ** 31 - 1, ...given));
        });
        const over = { ends_at: new Date(Date.now() - 1000).toISOString() };
        waitingIs([{ ...noah, state: { ...delay, value: over } }]);
        await page.goto(`${ANSWERED}/`);
        await noticed("additions.notice").waitFor();
        waitingIs([{ ...noah, state: { kind: "due" } }]);
        await noticed("additions.due").waitFor();

        // It goes with the addition, and is on no page of the instance admin.
        waitingIs([]);
        await page.goto(`${ANSWERED}/`);
        await title("member.locked").waitFor();
        assert.equal(await notice.getByRole("heading").count(), 0);
        session = json(200, { member: "a", account: { kind: "administrator" }, proof_minutes: 240, notices: [] });
        waitingIs([{ ...noah, state: delay }]);
        await page.goto(`${ANSWERED}/`);
        await title("session.signed_in").waitFor();
        assert.equal(await notice.count(), 0);
        await assertClean();
      });

      test("Story 9.3: a page whose session waits for a passkey says no more of the data than it knows", async () => {
        answer = json(200, { bootstrap_complete: true });
        await context.addInitScript(() => {
          const now = Date.now.bind(Date);
          globalThis.passed = 0;
          Date.now = () => now() + globalThis.passed;
        });
        const hour = ["window.left.hours", { hours: 1, minutes: 0 }];
        session = ofElla(60);
        await page.goto(`${ANSWERED}/`);
        await says(...hour).waitFor();
        session = passkeyIsDue;
        await lookAgain();
        await title("session.unproven").waitFor();
        await says(...hour).waitFor();
        // Another browser may have set a later end by the time this one comes.
        await page.evaluate(() => {
          globalThis.passed = 61 * 60_000;
        });
        await lookAgain();
        await says("window.unknown").waitFor();
        assert.equal(await says("window.over").count(), 0);

        // Nor does it know that what was locked still is.
        session = ofElla();
        await page.goto(`${ANSWERED}/`);
        await title("member.locked").waitFor();
        assert.equal(await page.getByRole("button", { name: text("window.lock"), exact: true }).count(), 0);
        session = passkeyIsDue;
        await lookAgain();
        await title("session.unproven").waitFor();
        await says("window.unknown").waitFor();
        // Whoever locks there hears that it was done.
        ofAdministrator[routes.lock.path] = json(200, { kind: "own_data" });
        await press("window.lock");
        await says("window.locked_here").waitFor();
        const read = answerOf(routes.session);
        await lookAgain();
        await read;
        await page.waitForTimeout(500);
        assert.equal(await says("window.locked_here").count(), 1);
        assert.equal(await says("window.unknown").count(), 0);
        session = ofElla(60);
        await page.goto(`${ANSWERED}/`);
        await says(...hour).waitFor();
        await assertClean();
      });

      test("Story 9.3: a page whose time is over asks the Core until it is locked, though no stream tells it", async () => {
        answer = json(200, { bootstrap_complete: true });
        session = ofElla(0);
        await page.goto(`${ANSWERED}/`);
        await says("window.over").waitFor();
        // The Core ends the window a moment later than the page thinks.
        await page.waitForTimeout(500);
        session = ofElla();
        await title("member.locked").waitFor();
        await assertClean();
      });

      test("Story 9.3: the form says why it asks for the passkey, and goes by the answer alone", async () => {
        answer = json(200, { bootstrap_complete: true });
        const field = page.getByLabel(text("enroll.passphrase.field"), { exact: true });
        for (const [given, said, unsaid] of [
          [passkeyIsDue, "session.unproven.explanation", "error.unlock.tries_used"],
          [refusal("unlock.tries_used", "not_retryable"), "error.unlock.tries_used", "session.unproven.explanation"],
        ]) {
          session = ofElla();
          ofAdministrator[routes.unlock.path] = given;
          await page.goto(`${ANSWERED}/`);
          await field.fill("a passphrase of hers");
          await press("unlock.give");
          await title("session.unproven").waitFor();
          await says(said).waitFor();
          assert.equal(await says(unsaid).count(), 0);
          // The Core says only that a passkey is due, and the page keeps why.
          session = passkeyIsDue;
          const read = answerOf(routes.session);
          await lookAgain();
          await read;
          await page.waitForTimeout(500);
          assert.equal(await says(said).count(), 1);
        }

        // A wrong one stays to be corrected, and is hidden again. The browser is not asked to fill it in or to keep it.
        session = ofElla();
        ofAdministrator[routes.unlock.path] = refusal("unlock.passphrase", "not_retryable");
        await page.goto(`${ANSWERED}/`);
        assert.equal(await field.getAttribute("autocomplete"), "off");
        await field.fill("a passphrase of hrs");
        await press("enroll.passphrase.see");
        assert.equal(await field.getAttribute("type"), "text");
        await press("unlock.give");
        await says("error.unlock.passphrase").waitFor();
        assert.equal(await field.getAttribute("type"), "password");
        assert.equal(await field.inputValue(), "a passphrase of hrs");

        // The answer is enough, whatever becomes of the Core after it.
        ofAdministrator[routes.unlock.path] = ofElla(60);
        session = refusal("core.stopping", "retryable");
        await press("unlock.give");
        await title("session.signed_in").waitFor();
        await says("window.left.hours", { hours: 1, minutes: 0 }).waitFor();
        await assertClean();
      });

      test("Story 9.3: a lock from another browser wins over what is asked for here, and the page says so", async () => {
        answer = json(200, { bootstrap_complete: true });
        const field = page.getByLabel(text("enroll.passphrase.field"), { exact: true });
        const give = async (key) => {
          await field.fill("a passphrase of hers");
          await press(key);
        };
        session = ofElla();
        ofAdministrator[routes.unlock.path] = refusal("unlock.locked_meanwhile", "not_retryable");
        await page.goto(`${ANSWERED}/`);
        await give("unlock.give");
        await says("error.unlock.locked_meanwhile").waitFor();

        // As another end was asked for, the line above goes as well, though no stream told the page.
        session = ofElla(300);
        await page.goto(`${ANSWERED}/`);
        await press("unlock.another");
        session = ofElla();
        await give("unlock.change");
        await title("member.locked").waitFor();
        await says("error.unlock.locked_meanwhile").waitFor();
        assert.equal(await page.getByRole("button", { name: text("window.lock"), exact: true }).count(), 0);

        // An answer from before the lock is not what stays.
        ofAdministrator[routes.unlock.path] = ofElla(60);
        // The page shows that answer first, and then asks what is so now.
        const askedAgain = answerOf(routes.session);
        await give("unlock.give");
        await askedAgain;
        await title("member.locked").waitFor();
        assert.equal(await page.getByRole("button", { name: text("window.lock"), exact: true }).count(), 0);
        await assertClean();
      });

      test("Story 10.9: who may not resume is told who can, and nobody takes what was not stored for lasting", async () => {
        answer = json(200, { bootstrap_complete: true });
        const held = `${routes.killSwitch.path}?${byItself}`;
        const inForce = { switch: "a", since: "2026-12-25T13:00:00.000Z", is_kept: true, may_lift: false };
        const notice = page.locator("vilicus-kill-switch-notice");
        const count = (key) => notice.getByText(text(key), { exact: true }).count();
        for (const [account, setup, more, shown, hidden] of [
          [ELLA, undefined, {}, ["stopped.not_yours"], ["stopped.not_yours.admin", "stopped.resume", "stopped.again"]],
          [{ kind: "administrator" }, { kind: "first_member" }, {}, ["stopped.not_yours.admin"], ["stopped.not_yours", "stopped.resume"]],
          [ELLA, undefined, { since: undefined, is_kept: false, may_lift: true }, ["stopped.not_kept", "stopped.again", "stopped.resume"], ["stopped.not_yours"]],
          // As long as `core.db` says nothing, the server cannot tell who may lift it.
          [ELLA, undefined, { since: undefined, is_kept: false, may_lift: false }, ["stopped.not_kept", "stopped.again"], ["stopped.not_yours", "stopped.resume"]],
        ]) {
          session = json(200, { member: "a", account, proof_minutes: 240, notices: [], setup });
          ofAdministrator[held] = json(200, { in_force: { ...inForce, ...more } });
          await page.goto(`${ANSWERED}/`);
          for (const key of ["stop.title", "stopped.people", ...shown]) {
            await notice.getByText(text(key), { exact: true }).waitFor();
          }
          for (const key of hidden) {
            assert.equal(await count(key), 0, key);
          }
          assert.equal(await page.getByRole("button", { name: text("stop.open"), exact: true }).count(), 0);
        }
        await assertClean();
      });

      test("Story 10.9: whoever is signed in stops everything, also while a passkey is due, and hears when no answer comes", async () => {
        answer = json(200, { bootstrap_complete: true });
        const trigger = routes.triggerKillSwitch.path;
        const press = (key) => page.getByRole("button", { name: text(key), exact: true }).click();
        const says = (key) => page.getByText(text(key), { exact: true }).waitFor();
        for (const given of [
          json(200, { member: "a", account: ELLA, proof_minutes: 240, notices: [] }),
          json(200, { member: "a", account: { kind: "administrator" }, proof_minutes: 240, notices: [], setup: { kind: "first_member" } }),
          refusal("session.unproven", "not_retryable"),
        ]) {
          session = given;
          await page.goto(`${ANSWERED}/`);
          await press("stop.open");
          await page.waitForFunction(() => {
            const inside = (root) => (root?.activeElement?.shadowRoot ? inside(root.activeElement.shadowRoot) : root?.activeElement);
            return inside(document)?.localName === "h2";
          });
          const count = (key) => page.getByText(text(key), { exact: true }).count();
          // The command helps where it may still run, and not where it is stopped and was not stored.
          for (const [refused, words, commands] of [
            [null, "stop.in_doubt", 1],
            [refusal("core.no_answer", "unknown_outcome"), "stop.in_doubt", 1],
            [refusal("kill_switch.not_kept", "retryable"), "error.kill_switch.not_kept", 0],
          ]) {
            ofAdministrator[trigger] = refused;
            await press("stop.now");
            await says(words);
            assert.equal(await count("stop.command"), commands, words);
          }

          // While no answer comes the page says what it does, and then what else there is to do.
          let answerIt;
          ofAdministrator[trigger] = new Promise((resolve) => (answerIt = resolve));
          await press("stop.now");
          await says("stop.asking");
          assert.equal(await count("stop.done"), 0);
          await says("stop.command");
          answerIt(json(200, { kind: "everything" }));
          await says("stop.done");
          assert.equal(await count("stop.asking"), 0);
          assert.equal(await page.getByText(text("stop.command"), { exact: true }).count(), 0);
        }
        await assertClean();
      });

      test("Story 10.9: stopping waits for no other request of the browser, and is at the top of the page", async () => {
        answer = json(200, { bootstrap_complete: true });
        const trigger = routes.triggerKillSwitch.path;
        session = json(200, { member: "a", account: ELLA, proof_minutes: 240, notices: [] });
        ofAdministrator[trigger] = json(200, { kind: "everything" });
        const open = page.getByRole("button", { name: text("stop.open"), exact: true });
        for (const overtaken of [false, true]) {
          await page.goto(`${ANSWERED}/`);
          await open.waitFor();
          const { y, height } = await open.boundingBox();
          assert.ok(y >= 0 && y + height <= page.viewportSize().height, `at ${y}`);
          assert.equal(await open.evaluate((button) => {
            const shell = button.getRootNode().host.getRootNode();
            const others = [...shell.querySelectorAll("main vilicus-unlock, main button, main a")];
            return others.length > 0 && others.every((other) => button.getRootNode().host.compareDocumentPosition(other) & Node.DOCUMENT_POSITION_FOLLOWING);
          }), true);
          // Another request has the turn of this browser, and does not end.
          await page.evaluate(
            () =>
              new Promise((granted) => {
                void navigator.locks.request("vilicus-session", () => {
                  granted();
                  return new Promise(() => {});
                });
              }),
          );
          if (overtaken) {
            // The Core had a later request first: it is sent once more.
            const again = json(200, { kind: "everything" });
            let times = 0;
            Object.defineProperty(ofAdministrator, trigger, {
              configurable: true,
              enumerable: true,
              get: () => ((times += 1) === 1 ? refusal("request.replayed", "not_retryable") : again),
            });
          }
          await open.click();
          await page.getByRole("button", { name: text("stop.now"), exact: true }).click();
          await page.getByText(text("stop.done"), { exact: true }).waitFor({ timeout: 10_000 });
        }
        await assertClean();
      });

      test("Story 10.9: a resume is confirmed for the time that was shown, and each end says what holds", async () => {
        answer = json(200, { bootstrap_complete: true });
        session = json(200, { member: "a", account: ELLA, proof_minutes: 240, notices: [] });
        const [shown, later] = ["017f22e2-79b0-7cc3-98c4-dc0c0c07398f", "017f22e2-79b0-7cc3-98c4-dc0c0c073990"];
        const bytesOfId = (id) => Buffer.from(id.replaceAll("-", ""), "hex");
        const ofLength = (major, length) => Buffer.from(length < 24 ? [(major << 5) | length] : [(major << 5) | 24, length]);
        const ofBytes = (bytes) => Buffer.concat([ofLength(2, bytes.length), bytes]);
        const ofText = (given) => Buffer.concat([ofLength(3, given.length), Buffer.from(given)]);
        const ofMap = (fields) =>
          Buffer.concat([ofLength(5, fields.length), ...fields.flatMap(([key, value]) => [ofText(key), value])]);
        const promptFor = (id) => ({
          request_id: "AAAA",
          request: ofMap([
            ["id", ofBytes(bytesOfId(shown))],
            ["action", ofText("kill_switch.resume")],
            ["member", ofBytes(bytesOfId(shown))],
            ["parameters", ofBytes(ofMap([["switch", ofBytes(bytesOfId(id))]]))],
          ]).toString("base64url"),
          challenge: Buffer.alloc(32).toString("base64url"),
          rp_id: NAME,
          timeout_seconds: 60,
        });
        ofAdministrator[`${routes.killSwitch.path}?${byItself}`] = json(200, {
          in_force: { switch: shown, since: "2026-12-25T13:00:00.000Z", is_kept: true, may_lift: true },
        });
        for (const [lifts, heading, words] of [
          [shown, "confirm.waiting", 1],
          [later, "confirm.unreadable", 0],
        ]) {
          ofAdministrator[routes.resume.path] = json(200, promptFor(lifts));
          await page.goto(`${ANSWERED}/`);
          await page.getByRole("button", { name: text("stopped.resume"), exact: true }).click();
          await title(heading).waitFor();
          assert.equal(await page.getByText(text("stopped.confirm"), { exact: true }).count(), words);
          // That it holds stays on the screen until it does not.
          await page.getByRole("heading", { level: 2, name: text("stop.title"), exact: true }).waitFor();
        }
        await assertClean();
      });

      test("Story 9.1: the pages of an enrollment say nothing of the clock, and the first page of the new member does", async () => {
        answer = json(200, { bootstrap_complete: true });
        const clock = `${routes.clock.path}?${byItself}`;
        ofAdministrator[clock] = json(200, {
          now: "2026-12-25T13:00:00.000Z",
          suspended: {
            suspension: "1",
            last_doubt: "1",
            cause: "clock_jump",
            since: "2026-12-25T13:00:00.000Z",
            before: "2026-12-25T12:00:00.000Z",
            after: "2026-12-25T13:00:00.000Z",
            is_measured: true,
            delays: ["adult_veto"],
            is_own: false,
            may_acknowledge: true,
          },
        });
        const notice = page.locator("vilicus-clock-notice");
        const server = { host: "push.example.org", port: 443 };
        for (const [enrollment, key] of [
          [{ kind: "passphrase" }, "enroll.passphrase"],
          [{ kind: "recovery_secret" }, "enroll.secret"],
          [{ kind: "destination", value: { server } }, "enroll.destination"],
        ]) {
          session = json(200, { member: "a", account: ELLA, proof_minutes: 240, notices: [], enrollment });
          await page.goto(`${ANSWERED}/`);
          await title(key).waitFor();
          assert.equal(await notice.count(), 0, key);
        }
        session = json(200, { member: "a", account: ELLA, proof_minutes: 240, notices: [] });
        await page.goto(`${ANSWERED}/`);
        await notice.getByText(text("clock.check"), { exact: true }).waitFor();
        await assertClean();
      });

      const CHOSEN = "home.example.org";
      const nameChosen = (more = {}) =>
        json(200, {
          kind: "name_chosen",
          value: { name: CHOSEN, certificate_source: "files", certificate: { kind: "missing" }, can_be_checked: false, ...more },
        });
      const ready = (has_own_authority = false) => ({
        certificate: { kind: "ready", value: { valid_until: "2026-12-25T12:00:00.000Z", has_own_authority } },
        can_be_checked: true,
      });
      const nameField = () => page.getByLabel(text("setup.name"), { exact: true });

      /**
       * Firefox says of a request to another origin whose connection was cut that it is an error of the page, which did
       * catch it. The tests below cut one, and take the one message of that for no fault: another is still one.
       */
      const forgetCut = () => {
        const cut = `the remote resource at https://${CHOSEN}${routes.setupMark.path}. (Reason: CORS request did not succeed)`;
        const told = faults.findIndex((fault) => fault.includes(cut));
        faults = faults.filter((_, index) => index !== told);
      };

      test("Story 8.3: the help to find the fingerprint opens in place, and all of it is there", async () => {
        answer = json(200, { bootstrap_complete: false });
        setup = json(200, { kind: "code_needed" });
        await page.goto(`${ANSWERED}/`);
        await says("setup.step.fingerprint").waitFor();
        const help = ["where", "compare", "chrome", "firefox"].map((part) => says(`setup.fingerprint.${part}`));
        for (const each of help) {
          assert.equal(await each.isVisible(), false);
        }
        await says("setup.fingerprint.how").click();
        for (const each of help) {
          await each.waitFor();
        }
        await assertClean();
      });

      test("Story 8.3, AC1, AC7 and AC10: a name is shown as it is understood, beside what it holds the household to", async () => {
        answer = json(200, { bootstrap_complete: false });
        setup = json(200, { kind: "name_needed" });
        await page.goto(`${ANSWERED}/`);
        await title("setup.name_needed").waitFor();
        for (const warning of ["keep", "https", "others", "expiry"]) {
          assert.ok(await says(`setup.name.${warning}`).isVisible());
        }
        nameGiven = undefined;
        for (const [typed, why] of [["10.0.0.10", "error.setup.name_is_address"], ["home", "error.setup.name_refused"]]) {
          await nameField().fill(typed);
          await press("setup.name.use");
          await says(why).waitFor();
          assert.equal(await nameField().inputValue(), typed);
        }
        assert.equal(nameGiven, undefined, "what is no name was sent");
        await nameField().fill("M\u00fcller.Example.");
        await says("setup.name.understood", { host: "xn--mller-kva.example" }).waitFor();
        nameAnswered = refusal("setup.session_ended", "not_retryable");
        await press("setup.name.use");
        await says("error.setup.session_ended").waitFor();
        assert.deepEqual(nameGiven, { name: "xn--mller-kva.example", certificate_source: "files" });
        // Whoever went to look at their DNS comes back to what they typed.
        const again = page.waitForResponse((response) => response.url().endsWith(routes.setup.path));
        await page.evaluate(() => dispatchEvent(new Event("online")));
        await again;
        await page.waitForTimeout(200);
        await nameField().fill(CHOSEN);
        await page.getByLabel(text("setup.source.proxy"), { exact: true }).check();
        await says("setup.source.proxy.explanation").waitFor();
        nameAnswered = nameChosen({ certificate_source: "proxy" });
        setup = nameAnswered;
        nameAllowed = CHOSEN;
        // The page comes again, with the policy that lets it ask the name.
        const reloaded = page.waitForEvent("load");
        await press("setup.name.use");
        await reloaded;
        await title("setup.name_chosen").waitFor();
        assert.deepEqual(nameGiven, { name: CHOSEN, certificate_source: "proxy" });
        await says("setup.check.proxy").waitFor();
        await assertClean();
        await assertNothingKept();
      });

      test("Story 8.3, AC2 and AC3: the name is taken once this browser reached it, and not before", async () => {
        answer = json(200, { bootstrap_complete: false });
        nameAllowed = CHOSEN;
        setup = nameChosen();
        markGiven = undefined;
        /** What the browser gets at the name, or nothing where it does not take the certificate. */
        let atName;
        let marks = 0;
        await context.route(`https://${CHOSEN}/**`, (route) => {
          marks += 1;
          const headers = { "access-control-allow-origin": ANSWERED, "content-type": "application/json" };
          return atName === undefined ? route.abort("connectionfailed") : route.fulfill({ ...atName, headers });
        });
        await page.goto(`${ANSWERED}/`);
        await says("setup.finding.missing").waitFor();
        await press("setup.check.run");
        await says("setup.check.not_yet").waitFor();
        assert.equal(marks, 0);
        setup = nameChosen(ready(true));
        await press("setup.check.run");
        await says("setup.not_reached").waitFor();
        forgetCut();
        await says("setup.finding.own_authority").waitFor();
        assert.equal(marks, 1);
        assert.equal(markGiven, undefined, "a name was confirmed that this browser does not reach");
        atName = json(200, { mark: "AAAA" });
        confirmAnswered = refusal("setup.name_not_reached", "not_retryable");
        await press("setup.check.run");
        await says("error.setup.name_not_reached").waitFor();
        assert.deepEqual(markGiven, { name: CHOSEN, mark: "AAAA" });
        confirmAnswered = json(200, { kind: "named", value: { name: CHOSEN } });
        await press("setup.check.run");
        await title("setup.named").waitFor();
        await page.waitForFunction(() => document.activeElement.shadowRoot?.activeElement?.localName === "h1");
        await says("setup.command.token").waitFor();
        const link = page.getByRole("link", { name: text("setup.address", { host: CHOSEN }), exact: true });
        assert.equal(await link.getAttribute("href"), `https://${CHOSEN}/`);
        assert.equal(page.url(), `${ANSWERED}/`, "the page says what is needed before it goes anywhere");
        await assertClean();
      });

      test("Story 8.3: a page older than the name comes again before it asks it, and another name can be chosen", async () => {
        answer = json(200, { bootstrap_complete: false });
        setup = nameChosen(ready());
        await page.goto(`${ANSWERED}/`);
        await title("setup.name_chosen").waitFor();
        let marks = 0;
        await context.route(`https://${CHOSEN}/**`, (route) => {
          marks += 1;
          return route.abort("connectionfailed");
        });
        nameAllowed = CHOSEN;
        const reloaded = page.waitForEvent("load");
        await press("setup.check.run");
        await reloaded;
        await title("setup.name_chosen").waitFor();
        assert.equal(marks, 0, "the policy let the older page ask");
        // The browser says in its console that it stopped the older page.
        faults = [];
        await press("setup.check.run");
        await says("setup.not_reached").waitFor();
        forgetCut();
        assert.equal(marks, 1);
        await press("setup.name.another");
        await title("setup.name_needed").waitFor();
        await nameField().fill("other.example.org");
        await page.evaluate(() => dispatchEvent(new Event("online")));
        await page.waitForTimeout(300);
        assert.equal(await nameField().inputValue(), "other.example.org");
        await assertClean();
      });

      test("the shell is used with the keyboard alone", async () => {
        answer = refusal("core.busy", "retryable");
        await page.goto(`${ANSWERED}/`);
        await title("instance.unavailable").waitFor();
        const focused = () => page.evaluate(() => {
          const element = document.activeElement.shadowRoot?.activeElement;
          const { outlineStyle, outlineWidth } = getComputedStyle(element ?? document.body);
          return [element?.localName, outlineStyle, outlineWidth];
        });
        await page.keyboard.press("Tab");
        assert.deepEqual(await focused(), ["a", "solid", "3px"]);
        await page.keyboard.press("Tab");
        assert.deepEqual(await focused(), ["button", "solid", "3px"]);
        const before = asked;
        answer = refusal("core.stopping", "retryable");
        await page.keyboard.press("Enter");
        await page.getByText(text("error.core.stopping")).waitFor();
        await page.getByText(text("instance.asks_again", WAITS)).waitFor();
        assert.equal((await focused())[0], "button");
        answer = json(200, { bootstrap_complete: true });
        await page.keyboard.press("Enter");
        await title("session.signed_out").waitFor();
        assert.equal(asked, before + 2);
        // The button is gone: a reader goes on from the title, and not from the top of the page.
        await page.waitForFunction(() => document.activeElement.shadowRoot?.activeElement?.localName === "h1");
        await assertClean();
      });

      test("a page follows another without a load, forth and back", async () => {
        answer = json(200, { bootstrap_complete: true });
        await page.goto(`${ANSWERED}/nothing`);
        await title("page.not_found").waitFor();
        await page.evaluate(() => {
          globalThis.isSame = true;
        });
        await page.getByRole("link", { name: text("not_found.home") }).click();
        await title("session.signed_out").waitFor();
        assert.equal(new URL(page.url()).pathname, "/");
        assert.equal(await page.evaluate(() => document.activeElement.shadowRoot.activeElement.localName), "h1");
        await page.getByRole("link", { name: text("name") }).focus();
        await page.goBack();
        await title("page.not_found").waitFor();
        await page.waitForFunction(() => document.activeElement.shadowRoot?.activeElement?.localName === "h1");
        assert.equal(await page.evaluate(() => globalThis.isSame), true);
        await assertClean();
      });

      test("it asks again by itself until it need not", async () => {
        answer = refusal("core.stopping", "retryable");
        await page.goto(`${ANSWERED}/`);
        await title("instance.unavailable").waitFor();
        answer = json(200, { bootstrap_complete: true });
        await title("session.signed_out").waitFor({ timeout: AGAIN_MS + 5000 });
      });

      test("it fits a small screen, in both schemes, and nothing moves", async () => {
        answer = refusal("core.unsendable", "newer_class");
        for (const colorScheme of ["light", "dark"]) {
          await open({ viewport: { width: 320, height: 568 }, colorScheme });
          await page.goto(`${ANSWERED}/`);
          await title("instance.failed").waitFor();
          const seen = await page.evaluate(() => {
            const button = document.querySelector("vilicus-shell").shadowRoot.querySelector("button");
            const image = document.querySelector("vilicus-shell").shadowRoot.querySelector("img");
            return {
              overflows: document.documentElement.scrollWidth > innerWidth,
              buttonHeight: button.getBoundingClientRect().height,
              paper: getComputedStyle(document.body).backgroundColor,
              hasDarkLogo: image.currentSrc.includes("dark"),
              animations: document.getAnimations().length,
            };
          });
          assert.equal(seen.overflows, false);
          assert.ok(seen.buttonHeight >= 44, String(seen.buttonHeight));
          assert.equal(seen.paper, colorScheme === "dark" ? "rgb(21, 24, 31)" : "rgb(250, 248, 246)");
          assert.equal(seen.hasDarkLogo, colorScheme === "dark");
          assert.equal(seen.animations, 0);
          await assertClean();
        }
      });

      /** What the probes of `origin` report, and what reached the other origins meanwhile. */
      async function probe(origin) {
        elsewhere.seen.length = 0;
        content.seen.length = 0;
        const response = await page.goto(`${origin}/`);
        await page.waitForFunction(() => globalThis.probed !== undefined);
        // What the last probes sent is on its way; the control shows that this is long enough.
        await page.waitForTimeout(1500);
        const isPath = (path) => path !== "/favicon.ico";
        return {
          policy: response.headers()["content-security-policy"],
          results: await page.evaluate(() => globalThis.probed),
          elsewhere: new Set(elsewhere.seen.filter(isPath)),
          content: new Set(content.seen.filter(isPath)),
        };
      }

      const documentLanguage = () => page.evaluate(() => document.documentElement.lang);

      for (const { locale, expected } of PREFERRED) {
        test(`Story 7.4, AC2: a browser in ${locale} gets the client in ${expected}`, async () => {
          await open({ locale });
          const response = await page.goto(`${GATEWAY}/`);
          assert.ok((await response.text()).includes(`<html lang="${expected}">`));
          await title("instance.unavailable", expected).waitFor();
          assert.equal(await documentLanguage(), expected);
          assert.equal(await page.title(), textIn(expected, "page.title", { page: textIn(expected, "instance.unavailable") }));
          await page.getByText(textIn(expected, "instance.asks_again", WAITS)).waitFor();
          await assertClean();
          await assertNothingKept();
          // What stands there before the client runs, or in its place.
          isScriptGone = true;
          try {
            await page.goto(`${ANSWERED}/`);
            await page.getByText(textIn(expected, "page.loading")).waitFor();
            assert.equal(await documentLanguage(), expected);
          } finally {
            isScriptGone = false;
          }
        });
      }

      test("Story 7.4, AC2: the setting of a member wins over the browser's language, until the member signs out", async () => {
        answer = json(200, { bootstrap_complete: true });
        await open({ locale: "fr-FR" });
        await page.goto(`${SET}/`);
        await title("session.signed_out", "fr").waitFor();
        for (const [chosen, shown] of [["en", "en"], ["fr", "fr"], ["en", "en"], [undefined, "fr"]]) {
          await page.evaluate((language) => globalThis.setLanguage(language), chosen);
          await title("session.signed_out", shown).waitFor();
          assert.equal(await documentLanguage(), shown);
          assert.equal(await page.title(), textIn(shown, "page.title", { page: textIn(shown, "session.signed_out") }));
        }
        await assertClean();
        await assertNothingKept();
      });

      /** Opens `address` with a clock that stands still, `startedAt` after the page began to load. The answer of the Core comes once the function given is called. */
      async function openHeld(address, more, startedAt = 1) {
        const { promise, resolve } = Promise.withResolvers();
        held = promise;
        await open(more);
        await page.clock.install({ time: 0 });
        await page.clock.pauseAt(1);
        await page.addInitScript((now) => {
          performance.now = () => now;
        }, startedAt);
        await page.goto(address);
        await page.getByRole("banner").waitFor();
        return resolve;
      }

      test("Story 7.4: a page says nothing until its first answer, and what it waits for once that takes long", async () => {
        answer = json(200, { bootstrap_complete: true });
        const release = await openHeld(`${ANSWERED}/`);
        try {
          const main = page.getByRole("main");
          const isSilent = async () => {
            assert.equal((await main.innerText()).trim(), "");
            assert.equal(await page.title(), text("name"));
            // It is there before the words that come into it, or no screen reader says them.
            assert.equal(await main.getByRole("status").count(), 1);
          };
          await isSilent();
          await page.clock.runFor(SILENCE_MS - 1);
          await isSilent();
          await page.clock.runFor(1);
          await title("instance.asking").waitFor();
          assert.equal(await main.getByRole("status").getByText(text("instance.asking.explanation")).count(), 1);
          release();
          await title("session.signed_out").waitFor();
          await assertClean();
        } finally {
          release();
        }
      });

      test("a page with a setup that ended says nothing until it knows who is signed in", async () => {
        answer = json(200, { bootstrap_complete: true });
        const { promise, resolve } = Promise.withResolvers();
        sessionHeld = promise;
        const before = sessionsAsked;
        const release = await openHeld(`${ANSWERED}/`);
        try {
          release();
          while (sessionsAsked === before) {
            await pause(10);
          }
          assert.equal((await page.getByRole("main").innerText()).trim(), "");
          resolve();
          await title("session.signed_out").waitFor();
        } finally {
          resolve();
          release();
        }
      });

      test("Story 7.4: a script that comes late goes on from the sentence of the document, with no blank", async () => {
        answer = json(200, { bootstrap_complete: true });
        const release = await openHeld(`${ANSWERED}/`, {}, SILENCE_MS + 1);
        try {
          // The clock stands still, so no silence could end.
          await title("instance.asking").waitFor();
        } finally {
          release();
        }
      });

      test("Story 7.4: a component that was in no page while the language changed has the new one", async () => {
        answer = json(200, { bootstrap_complete: true });
        await open({ locale: "en-GB" });
        await page.goto(`${SET}/`);
        await title("session.signed_out").waitFor();
        await page.evaluate(() => {
          const shell = document.querySelector("vilicus-shell");
          shell.remove();
          globalThis.setLanguage("fr");
          document.body.append(shell);
        });
        await title("session.signed_out", "fr").waitFor();
      });

      test("Story 7.4: a member whose setting is another language never sees that of the browser", async () => {
        answer = json(200, { bootstrap_complete: true });
        const release = await openHeld(`${ANSWERED}/`, { locale: "en-GB" });
        const value = { name: "Ella", language: "fr", unlocked_minutes: 720, window_minutes: 720, has_household: true };
        const account = { kind: "member", value };
        session = json(200, { member: "a", account, proof_minutes: 240, notices: [] });
        try {
          await page.evaluate(() => {
            const { shadowRoot } = document.querySelector("vilicus-shell");
            const read = () => shadowRoot.querySelector("main").innerText.trim();
            globalThis.said = [read()];
            new MutationObserver(() => globalThis.said.push(read())).observe(shadowRoot, {
              childList: true,
              characterData: true,
              subtree: true,
            });
          });
          release();
          await title("session.signed_in", "fr").waitFor();
          const said = (await page.evaluate(() => globalThis.said)).filter((words) => words !== "");
          assert.ok(said.length > 0);
          for (const words of said) {
            assert.ok(words.startsWith(textIn("fr", "session.signed_in")), words);
          }
          await assertClean();
        } finally {
          release();
        }
      });

      test("Story 7.4: the document says that the client loads once that takes long, and not before", async () => {
        isScriptGone = true;
        try {
          await page.goto(`${ANSWERED}/`);
          const visibility = await page.evaluate((silence) => {
            const shell = document.querySelector("vilicus-shell");
            shell.style.animation = "none";
            getComputedStyle(shell).visibility;
            shell.style.animation = "";
            const [animation] = shell.getAnimations();
            animation.pause();
            return [0, silence - 1, silence].map((time) => {
              animation.currentTime = time;
              return getComputedStyle(shell).visibility;
            });
          }, SILENCE_MS);
          assert.deepEqual(visibility, ["hidden", "hidden", "visible"]);
        } finally {
          isScriptGone = false;
        }
      });

      const AT_NAME = "setup-admin";

      /**
       * What does not fit in the page with the browser's own larger letters: every length of the client is in `rem`. Runs
       * in the page.
       */
      const withLargeLetters = () => {
        const { shadowRoot } = document.querySelector("vilicus-shell");
        const within = (root) => [...root.querySelectorAll("*")].flatMap(({ shadowRoot }) => (shadowRoot === null ? [] : [shadowRoot, ...within(shadowRoot)]));
        const inside = within(shadowRoot);
        const text = [shadowRoot, ...inside].map((root) => root.querySelector("p")).find((one) => one !== null);
        const sizeOfText = () => Number.parseFloat(getComputedStyle(text).fontSize);
        const usual = sizeOfText();
        document.documentElement.style.fontSize = "200%";
        if (sizeOfText() !== 2 * usual) {
          return ["the letters are not twice as large"];
        }
        const range = document.createRange();
        const isOutside = (box) => box.left < 0 || box.right > innerWidth + 0.5;
        for (const help of inside.flatMap((root) => [...root.querySelectorAll("details")])) {
          help.open = true;
        }
        const all = (names) => [shadowRoot, ...inside].flatMap((root) => [...root.querySelectorAll(names)]);
        const parts = all("h1, h2, p, a, button, li, code, label, legend, summary, input, strong").filter((element) => {
          range.selectNodeContents(element);
          const isCut = element.scrollWidth > element.clientWidth + 1 && element.clientWidth > 0;
          return isCut || [element.getBoundingClientRect(), ...range.getClientRects()].some(isOutside);
        });
        const isSplit = (element) => {
          const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
          while (walker.nextNode()) {
            for (const word of walker.currentNode.data.matchAll(/\S+/g)) {
              range.setStart(walker.currentNode, word.index);
              range.setEnd(walker.currentNode, word.index + word[0].length);
              if (new Set([...range.getClientRects()].map((box) => Math.round(box.top))).size > 1) {
                return true;
              }
            }
          }
          return false;
        };
        parts.push(...all("h1, button, label, summary").filter(isSplit));
        const isWider = document.documentElement.scrollWidth > innerWidth;
        return [...(isWider ? ["the page"] : []), ...parts.map((element) => element.textContent.trim())];
      };

      test("Story 9.6: of all there is to say above a page what is stopped comes first and one's own account last, and a small phone has room for it", async () => {
        answer = json(200, { bootstrap_complete: true });
        const at = "2026-12-25T13:00:00.000Z";
        const notices = ["kill-switch", "clock", "additions", "account"].map((which) => `vilicus-${which}-notice`);
        for (const language of languages) {
          await open({ locale: language, viewport: { width: 320, height: 568 } });
          session = json(200, {
            member: "b", account: { kind: "member", value: { name: "Ella", language, window_minutes: 240, has_household: true } }, proof_minutes: 240, notices: [{ kind: "one_passkey" }],
          });
          const standing = [
            [routes.killSwitch, { in_force: { switch: "s", since: at, is_kept: true, may_lift: true } }],
            [routes.clock, { now: at, suspended: { suspension: "1", last_doubt: "1", cause: "clock_jump", since: at, after: at, is_measured: false, delays: [], is_own: false, may_acknowledge: true } }],
            [routes.pendingAdditions, {
              additions: [{
                member: "n", name: "Noah", added_by: "Zoe", is_own: false, may_refuse: true, enrolled_at: at, is_checked: false,
                state: { kind: "adult_suspended", value: { ends_at: at } },
              }],
            }],
          ];
          for (const [route, body] of standing) {
            ofAdministrator[`${route.path}?${byItself}`] = json(200, body);
            ofAdministrator[route.path] = json(200, body);
          }
          await page.goto(`${ANSWERED}/`);
          for (const notice of notices) {
            await page.locator(notice).getByRole("heading").first().waitFor();
          }
          const order = await page.locator(notices.join()).evaluateAll((all) => all.map(({ localName }) => localName));
          assert.deepEqual(order, notices);
          await page.screenshot({ path: `${SHOTS}/${name}-${device}-${language}-notices.png`, fullPage: true });
          assert.deepEqual(await page.evaluate(withLargeLetters), [], language);
        }
      });

      test("Story 9.16: every kind of alert, and one that the page is too old for, fits a small phone in each language", async () => {
        const TYPED = "<img src=x onerror=alert(1)>\u202E every word of it typed by somebody";
        const who = { kind: "member", value: { name: TYPED, is_you: false } };
        const when = "2026-12-25T13:00:00.000Z";
        // More than any one alert has: each kind shows the fields that are its own.
        const everything = {
          member: who.value, by: who, answered_by: who.value, whose: who, change: { kind: "passphrase_and_keys" }, recipient: { kind: "administrator" }, host: `${"long-name".repeat(6)}.example.org`, port: 443,
          range: "192.0.2.0/24", replaced: "2001:db8:ffff:ffff:ffff:ffff:ffff:0/112", has_sink: true, cause: "clock_jump", is_own: true,
          from_host: true, passkeys: "1", devices: "0", module: "familydocs", partition: who, consumer: "familydocs.on_note_added",
          dead_letter: "01a15e55-2200-7000-8000-000000000001", socket: "gateway", available: "1000000", required: "20000000", logs: "2",
          in_name_of: who.value, kept_passkeys: "1", unpaired_devices: "2", passkeys_then: "1", devices_then: "2", is_as_asked: false, is_public: true, has_overlay: true,
          entries_before: "1000000", entries_now: "1", at: when, ends_at: when,
        };
        const kinds = alertsOfApi().filter((key) => !key.endsWith(".do")).map((key) => key.split("."));
        const alert = (kind, audience, index) => ({
          id: `${index + 1}`, subject: { kind: audience, value: { kind, value: everything } }, is_security: index % 2 === 0, raised_at: when,
          last_raised_at: when, times: "3", over_at: when, is_seen: index % 3 === 0,
        });
        const alerts = [["alert", "adults", "of_a_newer_server"], ...kinds].map(([, audience, kind], index) => alert(kind, audience, index));
        const unseen = { all: "1234", security: "1" };
        const list = json(200, { alerts, left_out: unseen, left_out_seen: "7", is_waiting: false, passkeys: "1", devices: "2" });
        answer = json(200, { bootstrap_complete: true });
        for (const language of languages) {
          const said = (key, ...given) => page.getByText(textIn(language, key, ...given), { exact: true });
          await open({ locale: language, viewport: { width: 320, height: 568 } });
          session = json(200, { member: "a", account: { kind: "administrator" }, proof_minutes: 240, notices: [] });
          ofAdministrator[`${routes.unseenAlerts.path}?${byItself}`] = json(200, unseen);
          ofAdministrator[routes.alerts.path] = list;
          await page.goto(`${ANSWERED}/alerts`);
          for (const key of alertsOfApi()) {
            await said(key).first().waitFor();
          }
          await page.getByRole("link", { name: textIn(language, "alerts.unseen.security", { all: 1234 }), exact: true }).waitFor();
          await said("alerts.left_out.security", { security: 1 }).waitFor();
          // The alert is there, and what it is about is not told in words that are not for it.
          const unknown = page.getByRole("listitem").filter({ has: said("alerts.unknown") });
          await unknown.getByText(textIn(language, "alerts.unknown.do"), { exact: true }).waitFor();
          assert.equal(await unknown.locator("vilicus-foreign-text").count(), 0);
          // What was typed is text, each time in a block of its own, and its hidden character is seen.
          assert.equal(await page.locator("vilicus-alerts img").count(), 0);
          const blocks = page.locator("vilicus-foreign-text").filter({ hasText: "<img src=x onerror=alert(1)>" });
          const ofKind = (kind) => page.getByRole("listitem").filter({ has: said(`alert.adults.${kind}`) });
          // Whose name it was done in is not who did it, and what a suspension leaves is not what one joined with.
          for (const kind of ["adult_added", "addition_ended", "member_suspended"]) {
            assert.equal(await ofKind(kind).locator("vilicus-foreign-text").count(), 2, kind);
            await ofKind(kind).getByText(textIn(language, "alert.field.in_name_of"), { exact: true }).waitFor();
            assert.equal(await ofKind(kind).getByText(textIn(language, "alert.field.by"), { exact: true }).count(), 0, kind);
          }
          // Story 9.9: a change of an account says whose it is and what changed, and that of one's own says it without a name.
          assert.equal(await ofKind("account_changed").locator("vilicus-foreign-text").count(), 1);
          await ofKind("account_changed").getByText(textIn(language, "alert.field.account"), { exact: true }).waitFor();
          assert.equal(await said("alert.change.passphrase_and_keys").count(), 2);
          const joinedWith = textIn(language, "alert.field.passkeys", { count: 1 });
          assert.equal(await ofKind("adult_added").getByText(joinedWith, { exact: true }).count(), 1);
          assert.equal(await ofKind("member_suspended").getByText(joinedWith, { exact: true }).count(), 0);
          assert.ok(!(await blocks.first().locator("bdi").innerText()).includes("\u202E"));
          // Every link leads inside the client.
          const links = await page.locator("a").evaluateAll((all) => all.map(({ origin }) => origin));
          assert.deepEqual([...new Set(links)], [new URL(ANSWERED).origin]);
          // Of its beginning: the whole of it is higher than Firefox takes a picture of.
          await page.screenshot({ path: `${SHOTS}/${name}-${device}-${language}-alerts.png` });
          assert.deepEqual(await page.evaluate(withLargeLetters), [], language);
        }
      });

      /** An alert as the Core gives it. */
      const alertOf = (id, times = 1, isSeen = false) => ({
        id: `${id}`, subject: { kind: "adults", value: { kind: "wrappers_missing" } }, is_security: true, raised_at: "2026-12-25T13:00:00.000Z",
        last_raised_at: "2026-12-25T13:00:00.000Z", times: `${times}`, is_seen: isSeen,
      });
      const listOf = (...alerts) =>
        json(200, { alerts, left_out: { all: "0", security: "0" }, left_out_seen: "0", is_waiting: false, passkeys: "1", devices: "1" });
      const asAdministrator = json(200, { member: "a", account: { kind: "administrator" }, proof_minutes: 240, notices: [] });
      const asMember = json(200, {
        member: "b", account: { kind: "member", value: { name: "Ella", language: "en", window_minutes: 240, has_household: true } }, proof_minutes: 240, notices: [],
      });
      /** What a page that asks by itself and one that is asked are both answered. */
      const answerAlerts = (list, all) => {
        for (const path of [routes.alerts.path, `${routes.alerts.path}?${byItself}`]) {
          ofAdministrator[path] = list;
        }
        ofAdministrator[`${routes.unseenAlerts.path}?${byItself}`] = json(200, { all: `${all}`, security: `${all}` });
        ofAdministrator[routes.changes.path] = everythingChanged;
      };

      test("Story 9.16: an alert that comes while others can be marked waits for a button, and is not marked with them", async () => {
        answer = json(200, { bootstrap_complete: true });
        await open({ locale: "en-GB" });
        session = asAdministrator;
        answerAlerts(listOf(alertOf(2), alertOf(1)), 2);
        await page.goto(`${ANSWERED}/alerts`);
        const items = page.getByRole("listitem");
        const button = (key, ...given) => page.getByRole("button", { name: textIn("en", key, ...given), exact: true });
        await button("alerts.mark_all").waitFor();
        assert.equal(await items.count(), 2);

        // One is new, and one that is on the screen came again.
        answerAlerts(listOf(alertOf(3), alertOf(2, 2), alertOf(1)), 3);
        await seeAgain();
        await button("alerts.show_new", { all: 2 }).waitFor();
        assert.equal(await items.count(), 2);
        ofAdministrator[routes.markAlertsSeen.path] = listOf(alertOf(3), alertOf(2, 2), alertOf(1, 1, true));
        await button("alerts.mark_all").click();
        await button("alerts.mark_all").waitFor({ state: "detached" });
        assert.deepEqual(marksGiven.splice(0), [{ alerts: [{ id: "2", times: "1" }, { id: "1", times: "1" }] }]);
        assert.equal(await items.count(), 2);

        await button("alerts.show_new", { all: 2 }).click();
        await items.nth(2).waitFor();
        assert.equal(await page.getByText(textIn("en", "alerts.new"), { exact: true }).count(), 2);
        assert.equal(await button("alerts.show_new", { all: 2 }).count(), 0);
      });

      test("Story 9.16: who acted at the server is told as the audit log tells it", async () => {
        answer = json(200, { bootstrap_complete: true });
        await open({ locale: "en-GB" });
        session = asMember;
        const added = (id, name, isYou) => ({
          ...alertOf(id),
          subject: { kind: "adults", value: { kind: "adult_added", value: {
            member: { name: "Noe", is_you: false }, in_name_of: { name, is_you: isYou }, passkeys: 1, devices: 1,
          } } },
        });
        answerAlerts(listOf(added(2, "Ella", true), added(1, "Ada", false)), 2);
        await page.goto(`${ANSWERED}/alerts`);
        const items = page.getByRole("listitem");
        const atHost = textIn("en", "audit.by", { who: textIn("en", "audit.by.at_host") });
        await items.first().getByText(atHost, { exact: true }).waitFor();
        assert.equal(await items.first().locator("vilicus-foreign-text").count(), 1);
        await items.nth(1).getByText(textIn("en", "alert.field.in_name_of"), { exact: true }).waitFor();
        assert.equal(await items.nth(1).getByText(atHost, { exact: true }).count(), 0);
        assert.equal(await items.nth(1).locator("vilicus-foreign-text").count(), 2);
      });

      test("Story 9.16: the alerts of one account are gone before the next one is shown anything, and a count that was not read is no zero", async () => {
        answer = json(200, { bootstrap_complete: true });
        await open({ locale: "en-GB" });
        session = asAdministrator;
        answerAlerts(listOf(alertOf(1)), 1);
        await page.goto(`${ANSWERED}/alerts`);
        await page.getByRole("listitem").waitFor();
        const counts = (words) => page.locator("vilicus-alert-count").getByRole("link", { name: words, exact: true }).waitFor();
        await counts(textIn("en", "alerts.unseen.security", { all: 1 }));

        // The same tab is the one of a member now, whose alerts cannot be read.
        session = asMember;
        answerAlerts(refusal("core.storage_unavailable", "retryable"), 0);
        ofAdministrator[`${routes.unseenAlerts.path}?${byItself}`] = refusal("core.storage_unavailable", "retryable");
        await seeAgain();
        await page.getByText(textIn("en", "alerts.list.failed"), { exact: true }).waitFor();
        assert.equal(await page.getByRole("listitem").count(), 0);
        await counts(textIn("en", "alerts.unread"));
      });

      test("Story 7.4: every state fits a small phone with letters twice as large, in each language", async () => {
        const notSetUp = json(200, { bootstrap_complete: false });
        /** The steps of the setup, by the pictures of them. */
        const steps = new Map([
          ["setup", json(200, { kind: "code_needed" })],
          ["setup-name", json(200, { kind: "name_needed" })],
          ...FAULTS_OF_CERTIFICATE.map((kind) => [`setup-check-${kind}`, nameChosen({ certificate: { kind } })]),
          ["setup-check-ready", nameChosen(ready(true))],
          ["setup-check-proxy", nameChosen({ certificate_source: "proxy", certificate: { kind: "behind_proxy" } })],
          ["setup-named", json(200, { kind: "named", value: { name: CHOSEN } })],
          [AT_NAME, json(200, { kind: "named", value: { name: NAME } })],
        ]);
        /** What the setup waits for once somebody is signed in. */
        const ofSession = new Map(
          [
            { kind: "server", value: {} },
            { kind: "server", value: { number: "012345" } },
            { kind: "signed_in" },
            { kind: "destination" },
            { kind: "backup_secret" },
            { kind: "destination_again" },
            { kind: "first_member" },
            { kind: "other_household" },
          ].map((step) => [json(200, { bootstrap_complete: true }), step]),
        );
        /** What an enrollment waits for, and what a member finds after it. */
        const server = { host: "push.example.org", port: 443 };
        const ofMember = new Map(
          [
            { enrollment: { kind: "passphrase" }, enrollment_seconds_left: 840 },
            { enrollment: { kind: "recovery_secret" }, enrollment_seconds_left: 0 },
            { enrollment: { kind: "destination", value: { server } } },
            { unlocked_minutes: 720 },
            { unlocked_minutes: 720, has_household: false },
            {},
          ].map((step) => [json(200, { bootstrap_complete: true }), step]),
        );
        const inSetup = new Map([...steps.keys()].map((step) => [json(200, { bootstrap_complete: false }), step]));
        const isSignedIn = json(200, { bootstrap_complete: true });
        const nobody = session;
        const states = [
          ...errorsOfApi().map((key) => refusal(key.replace("error.", ""), "retryable")),
          ...["retryable", "not_retryable", "newer_class"].map((retry_class) => refusal("newer.code", retry_class)),
          notSetUp,
          ...inSetup.keys(),
          json(200, { bootstrap_complete: true }),
          isSignedIn,
          ...ofSession.keys(),
          ...ofMember.keys(),
          null,
        ];
        for (const language of languages) {
          await open({ locale: language, viewport: { width: 320, height: 568 } });
          await answerAtName();
          for (const path of ["/", "/nothing"]) {
            for (const state of path === "/" ? states : [states[0]]) {
              answer = state;
              setup = steps.get(inSetup.get(state)) ?? refusal("gateway.not_found", "not_retryable");
              const signedIn = { member: "a", account: { kind: "administrator" }, proof_minutes: 240, notices: [], setup: ofSession.get(state) };
              session = state === isSignedIn || ofSession.has(state) ? json(200, signedIn) : nobody;
              if (ofMember.has(state)) {
                const { enrollment, enrollment_seconds_left, ...more } = ofMember.get(state);
                const value = { name: "Ella", language, window_minutes: 720, has_household: true, ...more };
                const account = { kind: "member", value };
                session = json(200, { member: "a", account, proof_minutes: 240, notices: [], enrollment, enrollment_seconds_left });
              }
              await page.goto(`${inSetup.get(state) === AT_NAME ? GATEWAY : ANSWERED}${path}`);
              const asking = textIn(language, "instance.asking");
              await page.getByRole("heading", { level: 1 }).filter({ hasNotText: asking }).waitFor();
              if (ofSession.get(state)?.kind === "destination" || ofMember.get(state)?.enrollment?.kind === "destination") {
                // With a server at home there is the most to say.
                await page.getByRole("radio", { name: textIn(language, "alerts.server.home"), exact: true }).check();
              }
              const outside = await page.evaluate(withLargeLetters);
              assert.deepEqual(outside, [], `${language} ${path} ${JSON.stringify(state)}`);
              if (state === notSetUp || inSetup.has(state)) {
                const shot = inSetup.has(state) ? `${inSetup.get(state)}-large-letters` : "large-letters";
                await page.screenshot({ path: `${SHOTS}/${name}-${device}-${language}-${shot}.png`, fullPage: true });
              }
            }
          }
        }
      });

      test("AC6 and AC7: the policy stops what it is there to stop", async () => {
        const { policy, results, ...reached } = await probe(PROBED);
        const own = await context.request.get(`${GATEWAY}/`, { ignoreHTTPSErrors: true });
        assert.equal(policy, own.headers()["content-security-policy"]);
        // A browser need not tell the page that these were stopped; where they lead does.
        const silent = ["frame", "content_frame", "frame_that_leaves", "form", "beacon", "socket"];
        const allowed = Object.keys(results).filter((name) => results[name] === "allowed" && !silent.includes(name));
        assert.deepEqual(allowed, []);
        assert.deepEqual([...reached.elsewhere], []);
        assert.deepEqual([...reached.content].sort(), ["/frame", "/leaves"]);
        // The watcher of the other tests sees what this page does.
        const directives = (await violations()).map((violation) => violation.split(" ")[0]);
        for (const directive of ["script-src", "require-trusted-types-for", "trusted-types", "connect-src", "img-src"]) {
          assert.ok(directives.includes(directive), `${directive} is not among ${directives}`);
        }
      });

      test("AC6: without the policy, the same probes do all of it", async () => {
        const { policy, results, ...reached } = await probe(CONTROL);
        assert.equal(policy, undefined);
        const refused = Object.entries(results).filter(([, result]) => result !== "allowed");
        // It reaches the other origin, whose empty answer is no font.
        assert.deepEqual(refused.map(([name]) => name), ["font"]);
        assert.deepEqual([...reached.content].sort(), ["/form?", "/frame", "/leaves"]);
        const paths = ["/beacon", "/fetch", "/font", "/frame", "/image", "/left", "/loaded-before", "/module", "/socket", "/style-sheet"];
        assert.deepEqual([...reached.elsewhere].sort(), paths);
      });

      test("Story 8.4: a worker that somebody left ends as an honest page is asked for, and a script they left does not run", async () => {
        // A context of its own: Playwright turns the cache off where it has a route.
        const own = await launched.newContext(options);
        try {
          const module = (await (await own.request.get(`${GATEWAY}/`, { ignoreHTTPSErrors: true })).text())
            .match(/<script type="module" src="([^"]+)"/)[1];
          isTaken = true;
          const theirs = await own.newPage();
          await theirs.goto(`${TAKEN}/`);
          await theirs.getByText("kept").waitFor();
          // The browser keeps their script under the address of the client's.
          await theirs.evaluate(async (path) => { await (await fetch(path)).text(); }, module);
          isTaken = false;
          // The operator closes the tab, and opens another. Their worker still answers for it, until the browser asked
          // the Gateway for its script.
          await theirs.close();
          const opened = await own.newPage();
          await opened.goto(`${TAKEN}/`);
          await opened.locator("vilicus-shell").waitFor({ state: "attached" });
          const left = () => opened.evaluate(async () => (await navigator.serviceWorker.getRegistrations()).length);
          assert.equal(await left(), 0);
          await opened.waitForLoadState();
          assert.notEqual(await opened.title(), "theirs");
          assert.equal(await opened.evaluate(async (path) => (await fetch(path)).text(), module), 'document.title = "theirs";');
        } finally {
          isTaken = false;
          await own.close();
        }
      });

      test("Story 8.5: the client ends a worker whose script the browser keeps, and of which it asks nobody", async () => {
        const own = await launched.newContext(options);
        try {
          isTaken = true;
          const theirs = await own.newPage();
          await theirs.goto(`${TAKEN}/`);
          await theirs.getByText("kept").waitFor();
          const count = (where) => where.evaluate(async () => (await navigator.serviceWorker.getRegistrations()).length);
          await theirs.evaluate(async () => {
            const [before] = await navigator.serviceWorker.getRegistrations();
            await before.unregister();
            const { installing } = await navigator.serviceWorker.register("/kept.js", { updateViaCache: "all" });
            await new Promise((resolve) => {
              installing.addEventListener("statechange", () => installing.state === "activated" && resolve());
            });
          });
          assert.equal(await count(theirs), 1);
          isTaken = false;
          keptAsked = 0;
          await theirs.close();
          const opened = await own.newPage();
          await opened.goto(`${TAKEN}/`);
          await opened.locator("vilicus-shell").waitFor({ state: "attached" });
          for (let tries = 0; (await count(opened)) > 0; tries += 1) {
            assert.ok(tries < 100, "it is still there");
            await opened.waitForTimeout(100);
          }
          assert.equal(keptAsked, 0, "the Gateway ended it");
        } finally {
          isTaken = false;
          await own.close();
        }
      });

      test("AC2: no page of another origin holds the client in a frame", async () => {
        const ranIn = async () => {
          const origins = await Promise.all(
            page.frames().map(async (frame) => {
              const has = await frame.evaluate(() => globalThis.probed !== undefined).catch(() => false);
              return has ? new URL(frame.url()).origin : undefined;
            }),
          );
          return origins.filter((origin) => origin !== undefined);
        };
        await page.goto(`https://${NAME}:9444/around`);
        const until = Date.now() + 30_000;
        while (!(await ranIn()).includes(CONTROL)) {
          assert.ok(Date.now() < until, "the frame that nothing refuses runs");
          await page.waitForTimeout(100);
        }
        await page.waitForTimeout(1500);
        assert.deepEqual(await ranIn(), [CONTROL]);
      });

      test("screenshots", async () => {
        const states = [
          ["signed-out", json(200, { bootstrap_complete: true }), "session.signed_out"],
          ["setup", json(200, { bootstrap_complete: false }), "setup.code_needed", json(200, { kind: "code_needed" })],
          ["setup-name", json(200, { bootstrap_complete: false }), "setup.name_needed", json(200, { kind: "name_needed" })],
          ["setup-check", json(200, { bootstrap_complete: false }), "setup.name_chosen", nameChosen(ready(true))],
          ["setup-proxy", json(200, { bootstrap_complete: false }), "setup.name_chosen", nameChosen({ certificate_source: "proxy", certificate: { kind: "behind_proxy" }, can_be_checked: true })],
          ["setup-named", json(200, { bootstrap_complete: false }), "setup.named", json(200, { kind: "named", value: { name: CHOSEN } })],
          ["not-available", refusal("gateway.core_unavailable", "retryable"), "instance.unavailable"],
        ];
        for (const language of languages) {
          for (const colorScheme of ["light", "dark"]) {
            for (const [state, given, heading, step] of states) {
              answer = given;
              await open({ colorScheme, locale: language });
              setup = step ?? setup;
              await page.goto(`${ANSWERED}/`);
              await title(heading, language).waitFor();
              await page.screenshot({ path: `${SHOTS}/${name}-${device}-${language}-${colorScheme}-${state}.png`, fullPage: true });
            }
          }
        }
      });
    });
  }
}
