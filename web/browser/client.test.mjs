// Story 7.3, AC2 and AC4 to AC7, in real browsers (web/browser/run.sh).
import assert from "node:assert/strict";
import { after, before, beforeEach, describe, test } from "node:test";
import { chromium, firefox } from "playwright";

import { bundle } from "../build.mjs";
import { routes } from "../src/api/client-api.generated.ts";
import { AGAIN_MS } from "../src/instance.ts";
import { pages } from "../src/pages.ts";
import { text } from "../src/text.ts";
import { proxy, witness } from "./server.mjs";

const NAME = process.env.NAME;
/** The Gateway itself. */
const GATEWAY = `https://${NAME}`;
/** The Gateway behind a proxy: with the answers of a Core the test names, with the probes, and without policy. */
const ANSWERED = `https://${NAME}:9443`;
const PROBED = `https://${NAME}:9445`;
const CONTROL = `https://${NAME}:9446`;
const SHOTS = "/tmp/shots";

/** The versions of web/browser/Dockerfile. */
const BROWSERS = [
  { name: "chrome-current", engine: chromium, version: "159.0.8154.112" },
  { name: "chrome-previous", engine: chromium, version: "158.0.8127.107" },
  { name: "firefox-current", engine: firefox, version: "162.0.2" },
  { name: "firefox-previous", engine: firefox, version: "161.0.1" },
];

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
const refusal = (code, retry_class) => json(503, { code, message_key: `error.${code}`, retry_class });

let elsewhere;
let content;
/** What the Core of `ANSWERED` says, and how often it was asked. */
let answer;
let asked = 0;
/** Whether the script of the client does not come. */
let isScriptGone = false;

before(async () => {
  const built = await bundle([{ in: "browser/probes.ts", out: "probes" }]);
  const probes = built.outputFiles.find((file) => file.path.endsWith(".js")).contents;
  const isModule = (path) => /^\/assets\/client-.*\.js$/.test(path);
  const withProbes = (path, given) => (isModule(path) ? { ...given, body: probes } : given);

  const html = (body) => ({ type: "text/html", body });
  elsewhere = await witness(9444, {
    "/around": html(`<iframe src="${PROBED}/"></iframe><iframe src="${CONTROL}/"></iframe>`),
    "/image": { type: "image/svg+xml", body: '<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>' },
    "/style-sheet": { type: "text/css", body: "" },
    "/module": { type: "text/javascript", body: "", headers: { "access-control-allow-origin": "*" } },
  });
  content = await witness(8443, { "/leaves": html(`<script>location = "https://${NAME}:9444/left";</script>`) });
  await proxy(9443, (path, given) => {
    if (path !== routes.instance.path) {
      return isScriptGone && isModule(path) ? null : given;
    }
    asked += 1;
    return answer;
  });
  await proxy(9445, withProbes);
  await proxy(9446, (path, given) => {
    const { "content-security-policy": _, ...headers } = given.headers;
    return { ...withProbes(path, given), headers };
  });
});
// The servers would keep the process.
after(() => {
  setTimeout(() => process.exit(), 1000).unref();
});

/** Two policies are the same but for their nonce. */
const withoutNonce = (policy) => policy.replace(/'nonce-[0-9a-f]{32}'/, "'nonce'");

for (const browser of BROWSERS) {
  for (const [device, options] of Object.entries(devices(browser))) {
    describe(`${browser.name}, ${device}`, () => {
      const { engine, name, version } = browser;
      let launched;
      let context;
      let page;
      /** What the page and the browser complained of. */
      let faults;

      before(async () => {
        const isChrome = engine === chromium;
        launched = await engine.launch({
          executablePath: isChrome ? `/browsers/${name}/chrome-linux64/chrome` : `/browsers/${name}/firefox/firefox`,
          ...(isChrome ? { args: [`--ignore-certificate-errors-spki-list=${process.env.SPKI}`] } : { channel: "moz-firefox" }),
        });
      });
      after(() => launched.close());

      async function open(more = {}) {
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
        faults = [];
        page.on("pageerror", (error) => faults.push(String(error)));
        page.on("console", (message) => {
          if (/content.security|trusted/i.test(message.text())) {
            faults.push(message.text());
          }
        });
        page.on("request", (request) => {
          const { origin } = new URL(request.url());
          if (![GATEWAY, ANSWERED, PROBED, CONTROL].includes(origin)) {
            faults.push(`asked ${request.url()}`);
          }
        });
      }
      beforeEach(() => open());
      after(() => context.close());

      const violations = () => page.evaluate(() => globalThis.violations);
      const title = (key) => page.getByRole("heading", { level: 1, name: text(key), exact: true });

      async function assertClean() {
        assert.deepEqual(await violations(), []);
        assert.deepEqual(faults, []);
      }

      /** AC5: whatever a script of the page could read later. */
      async function assertNothingKept() {
        const kept = await page.evaluate(async () => ({
          local: { ...localStorage },
          session: { ...sessionStorage },
          cookies: document.cookie,
          databases: await indexedDB.databases(),
          caches: await caches.keys(),
        }));
        assert.deepEqual(kept, { local: {}, session: {}, cookies: "", databases: [], caches: [] });
        assert.deepEqual(await context.cookies(), []);
      }

      test("is the version named", () => {
        assert.equal(launched.version(), version);
      });

      for (const path of [...Object.keys(pages), "/?a=1", "/nothing/here"]) {
        test(`AC4: ${path} of the Gateway breaks no rule of its policy`, async () => {
          const response = await page.goto(GATEWAY + path);
          const isPage = Object.hasOwn(pages, path.split("?")[0]);
          assert.equal(response.status(), isPage ? 200 : 404);
          assert.match(response.headers()["content-security-policy"], /require-trusted-types-for 'script'/);
          // No Core runs beside this Gateway.
          await title(isPage ? "instance.unavailable" : "page.not_found").waitFor();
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
        });
        const show = (isHidden) => page.evaluate((isHidden) => {
          globalThis.isHidden = isHidden;
          document.dispatchEvent(new Event("visibilitychange", { bubbles: true }));
        }, isHidden);
        const before = asked;
        await page.goto(`${ANSWERED}/nothing`);
        await title("page.not_found").waitFor();
        await show(false);
        await page.waitForTimeout(500);
        assert.equal(asked, before, "on a page that shows nothing of it");
        await page.goto(`${ANSWERED}/`);
        await title("instance.asking").waitFor();
        await page.waitForTimeout(500);
        assert.equal(asked, before, "on a page nobody sees");
        await show(false);
        await title("instance.unavailable").waitFor();
        assert.equal(asked, before + 1);
        await show(true);
        await page.waitForTimeout(AGAIN_MS + 1000);
        assert.equal(asked, before + 1, "on a page nobody sees any more");
        await show(false);
        await page.waitForTimeout(500);
        assert.equal(asked, before + 2);
      });

      test("each state of the instance is told, and none breaks a rule", async () => {
        const cases = [
          [json(200, { bootstrap_complete: false }), "instance.not_set_up", "instance.not_set_up.explanation", true],
          [json(200, { bootstrap_complete: true }), "instance.signed_out", "instance.signed_out.explanation", false],
          [json(200, { bootstrap_complete: true, newer: 1 }), "instance.signed_out", "instance.signed_out.explanation", false],
          [json(200, { other: 1 }), "instance.unreachable", "instance.unreachable.explanation", true],
          [{ ...json(200, ""), body: "<b>a proxy</b>" }, "instance.unreachable", "instance.unreachable.explanation", true],
          [null, "instance.unreachable", "instance.unreachable.explanation", true],
          [refusal("core.stopping", "retryable"), "instance.unavailable", "error.core.stopping", true],
          [refusal("gateway.unexpected_reply", "not_retryable"), "instance.failed", "error.gateway.unexpected_reply", false],
          [refusal("newer.code", "retryable"), "instance.unavailable", "error.retryable", true],
          [refusal("newer.code", "not_retryable"), "instance.failed", "error.not_retryable", false],
          [refusal("newer.code", "newer_class"), "instance.failed", "error.unknown_outcome", true],
        ];
        for (const [given, heading, explanation, hasButton] of cases) {
          answer = given;
          await page.goto(`${ANSWERED}/`);
          await title(heading).waitFor();
          const status = page.getByRole("status");
          assert.equal(await status.getByText(text(explanation), { exact: true }).count(), 1, explanation);
          assert.equal(await page.getByRole("button").count(), hasButton ? 1 : 0, explanation);
          assert.equal(await page.title(), `${text(heading)} - ${text("name")}`);
          await assertNothingKept();
        }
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
        await page.getByText(text("instance.asks_again")).waitFor();
        assert.equal((await focused())[0], "button");
        answer = json(200, { bootstrap_complete: true });
        await page.keyboard.press("Enter");
        await title("instance.signed_out").waitFor();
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
        await title("instance.signed_out").waitFor();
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
        await title("instance.signed_out").waitFor({ timeout: AGAIN_MS + 5000 });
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

      test("AC6 and AC7: the policy stops what it is there to stop", async () => {
        const { policy, results, ...reached } = await probe(PROBED);
        const own = await context.request.get(`${GATEWAY}/`, { ignoreHTTPSErrors: true });
        assert.equal(withoutNonce(policy), withoutNonce(own.headers()["content-security-policy"]));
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
        const paths = ["/beacon", "/fetch", "/font", "/frame", "/image", "/left", "/module", "/socket", "/style-sheet"];
        assert.deepEqual([...reached.elsewhere].sort(), paths);
      });

      test("AC2: no page of another origin holds the client in a frame", async () => {
        await page.goto(`https://${NAME}:9444/around`);
        await page.waitForTimeout(1500);
        const ran = await Promise.all(
          page.frames().map(async (frame) => {
            const has = await frame.evaluate(() => globalThis.probed !== undefined).catch(() => false);
            return has ? new URL(frame.url()).origin : undefined;
          }),
        );
        assert.deepEqual(ran.filter((origin) => origin !== undefined), [CONTROL]);
      });

      test("screenshots", async () => {
        const states = [
          ["signed-out", json(200, { bootstrap_complete: true }), "instance.signed_out"],
          ["not-available", refusal("gateway.core_unavailable", "retryable"), "instance.unavailable"],
        ];
        for (const colorScheme of ["light", "dark"]) {
          for (const [state, given, heading] of states) {
            answer = given;
            await open({ colorScheme });
            await page.goto(`${ANSWERED}/`);
            await title(heading).waitFor();
            await page.screenshot({ path: `${SHOTS}/${name}-${device}-${colorScheme}-${state}.png` });
          }
        }
      });
    });
  }
}
