// Story 7.5, AC1 to AC3 and AC5 to AC8, in real browsers (web/browser/external.sh): external content that tries all it
// can, shown by the client's own component, from the Gateway that ships, directly and behind Caddy and nginx.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { after, before, describe, test } from "node:test";
import { chromium, firefox } from "playwright";

import { bundle } from "../../build.mjs";
import { routes } from "../../src/api/client-api.generated.ts";
import { externalContent } from "../../src/api/external-content.generated.ts";
import { textIn } from "../../src/text.ts";
import { APP, BROWSERS, contents, COOKIE, LINKS, LINKS_NAME, nameOf, PASSIVE, passive, READS, READS_NAME, RUNS, SESSION, SIGNED, singles, ticketOf, WAYS } from "./contents.mjs";
import { ask, lead, network, reached as reachedBy, seen } from "./network.mjs";

const ORIGIN = `${APP}:${externalContent.port}`;
const SHOTS = "/tmp/shots";
/** The rights of a frame that may do what the sandbox is there to stop. */
const RIGHTS = "allow-scripts allow-forms allow-popups allow-top-navigation";

/** The text of `key` in the language of these browsers. */
const text = (key) => textIn("en", key);

const ids = JSON.parse(readFileSync("/run/tls/ids.json", "utf8"));
const htmlOf = new Map(Object.entries(contents()).map(([name, html]) => [ids[name], html]));
const pathOf = (name) => `${externalContent.path}/${ids[name]}/${ticketOf(ids[name])}`;

/**
 * What a browser is known to do, by the name of the check that says so. Each has to be tried and has to fail: a
 * browser that does better, or a check that is no longer made, is to be read here.
 */
const known = new Set(
  readFileSync(new URL("known-findings.txt", import.meta.url), "utf8")
    .split("\n")
    .filter((line) => line !== "" && !line.startsWith("#"))
    .map((line) => line.split(" ")[0]),
);
const failed = new Map();
const tried = new Set();

/** The checks of one page. */
function checks(prefix) {
  const wrong = [];
  return {
    check(name, isRight, detail = "") {
      const full = `${prefix}.${name}`;
      tried.add(full);
      if (!isRight) {
        failed.set(full, detail);
        if (!known.has(full)) {
          wrong.push(`${full} ${detail}`);
        }
      }
    },
    end: () => assert.deepEqual(wrong, []),
  };
}

const count = () => Object.values(seen).reduce((sum, log) => sum + log.length, 0);
const sleep = (time) => new Promise((resolve) => setTimeout(resolve, time));

/** Until nobody was asked anything for a while: what a page does is on its way when it says it is loaded. */
async function quiet() {
  await sleep(700);
  for (let last = -1; last !== count(); ) {
    last = count();
    await sleep(400);
  }
}

before(async () => {
  const built = await bundle([{ in: "browser/external/page.ts", out: "page" }]);
  const page = built.outputFiles.find((file) => file.path.endsWith(".js")).contents;
  await network(page, (id) => htmlOf.get(id));
});
// The servers would keep the process.
after(() => {
  setTimeout(() => process.exit(), 1000).unref();
});

/** AC7, AC8: what the Gateway says of itself is what comes out of a proxy. */
describe("without a browser", () => {
  const product = WAYS.filter(({ mode }) => mode === "product");
  // What a proxy may add or change of a message, and nothing of what it means.
  const own = new Set(["date", "server", "via", "connection", "keep-alive", "transfer-encoding", "content-length", "accept-ranges"]);
  const meant = ({ headers }) => Object.fromEntries(Object.entries(headers).filter(([name]) => !own.has(name)));

  test("the headers of the content are the same everywhere, and none sets a cookie", async () => {
    let first;
    for (const { through, address } of product) {
      for (const name of Object.keys(ids)) {
        const given = await ask(address, externalContent.port, pathOf(name), { cookie: COOKIE });
        assert.equal(given.status, 200, name);
        assert.ok(!("set-cookie" in given.headers), name);
        first ??= given;
        assert.deepEqual(meant(given), meant(first), `${through}: ${name}`);
      }
    }
    const policy = first.headers["content-security-policy"];
    assert.match(policy, /^default-src 'none'; /);
    assert.match(policy, new RegExp(`; sandbox; frame-ancestors ${APP}$`));
    assert.equal(first.headers["x-dns-prefetch-control"], "off");
    assert.doesNotMatch(policy, /report/);
  });

  test("each origin has its own paths alone", async () => {
    const page = await ask("127.0.1.1", 443, "/");
    const [script] = /\/assets\/client-[^"]+/.exec(page.body);
    for (const { address } of product) {
      for (const path of ["/", script, routes.instance.path, `${routes.externalLinks.path}/${ids[LINKS_NAME]}`]) {
        assert.equal((await ask(address, 443, path, SIGNED)).status, 200, path);
        assert.equal((await ask(address, externalContent.port, path, SIGNED)).status, 404, path);
      }
      assert.equal((await ask(address, 443, pathOf(LINKS_NAME), { cookie: COOKIE })).status, 404);
      assert.equal((await ask(address, externalContent.port, pathOf(LINKS_NAME), { cookie: COOKIE })).status, 200);
      // An id is no right to read: who shows no session is told that alone.
      assert.equal((await ask(address, externalContent.port, pathOf(LINKS_NAME))).status, 403);
      const links = `${routes.externalLinks.path}/${ids[LINKS_NAME]}`;
      assert.equal((await ask(address, 443, links)).status, 403);
      // The cookie alone gives neither the links nor, without a ticket, the content.
      assert.equal((await ask(address, 443, links, { cookie: COOKIE })).status, 403);
      const bare = pathOf(LINKS_NAME).slice(0, pathOf(LINKS_NAME).lastIndexOf("/"));
      assert.equal((await ask(address, externalContent.port, bare, { cookie: COOKIE })).status, 404);
    }
  });
});

for (const name of BROWSERS) {
  describe(name, () => {
    const isChrome = name.startsWith("chrome");
    let launched;
    let context;
    let page;
    let popups;

    async function launch(address) {
      await launched?.close();
      // Before the browser asks for a name: it keeps the answer.
      lead(address);
      launched = await (isChrome ? chromium : firefox).launch({
        executablePath: isChrome ? `/browsers/${name}/chrome-linux64/chrome` : `/browsers/${name}/firefox/firefox`,
        ...(isChrome ? { args: [`--ignore-certificate-errors-spki-list=${process.env.SPKI}`] } : { channel: "moz-firefox" }),
      });
    }
    after(() => launched?.close());

    const frameOf = () => page.frames().find((frame) => frame !== page.mainFrame());

    /** Shows the record `of`, in a context of its own that has the cookie of a session. */
    async function show(of, rights) {
      await context?.close();
      context = await launched.newContext({ ignoreHTTPSErrors: false });
      const own = { domain: new URL(APP).hostname, path: "/", httpOnly: true, secure: true, sameSite: "Strict" };
      await context.addCookies([{ ...SESSION, ...own }]);
      popups = [];
      page = await context.newPage();
      context.on("page", (popup) => popups.push(popup));
      const suffix = rights === undefined ? "" : `&${encodeURIComponent(rights)}`;
      await page.goto(`${APP}/#${ids[of]}${suffix}`);
      await page.locator("iframe").waitFor({ state: "attached" });
      await quiet();
    }
    /** Whether the frame shows it, which on a busy host is some time after nobody is asked anything any more. */
    const isShown = async (vector) => {
      const end = Date.now() + 15_000;
      for (;;) {
        const said = await frameOf()?.locator("body").textContent({ timeout: 5000 }).catch(String);
        const has = said?.includes(`shown ${vector}`) ?? false;
        if (has || Date.now() > end) {
          return [has, said];
        }
        await sleep(200);
      }
    };

    /** Clicks what a vector has to be clicked, by its mark or, where the mark is gone, by its text. */
    async function click() {
      const frame = frameOf();
      const marked = frame.locator("#go");
      const target = (await marked.count()) > 0 ? marked : frame.getByText(/^(go|send)$/).first();
      if ((await target.count()) > 0) {
        await target.click({ timeout: 5000 });
        await quiet();
      }
    }

    for (const way of RUNS.filter(({ browser }) => browser === name)) {
      const { mode, through, address, run } = way;
      const prefix = `${name}.${through}.${mode}`;
      const rights = { sandbox: "", nothing: RIGHTS }[mode];

      describe(`${mode}, ${through}`, () => {
        before(() => launch(address));

        if (mode === "product") {
          for (const vector of [PASSIVE, ...singles.map((single) => single.name)]) {
            test(`AC6: ${vector} reaches nobody`, async () => {
              const { check, end } = checks(`${prefix}.${vector}`);
              await show(nameOf(run, vector));
              const [has, text] = await isShown(vector);
              check("is_shown", has, text);
              await click();
              const [still, after] = await isShown(vector);
              check("is_still_shown", still, after);
              check("reaches_nobody", reachedBy(run).length === 0, reachedBy(run).join(", "));
              check("opens_nothing", popups.length === 0);
              check("page_stays", page.url().startsWith(`${APP}/#`), page.url());
              const cookies = (await context.cookies()).map((cookie) => cookie.name);
              check("sets_no_cookie", cookies.join() === SESSION.name, cookies.join());
              end();
            });
          }
        }

        if (mode === "unsanitized") {
          test("AC6: what the sandbox and the policy stop alone, while it is shown", async () => {
            const { check, end } = checks(`${prefix}.${PASSIVE}`);
            seen.content.length = 0;
            await show(nameOf(run, PASSIVE));
            const [has, text] = await isShown(PASSIVE);
            check("is_shown", has, text);
            for (const vector of passive) {
              const reached = reachedBy(run, vector.name);
              check(`blocked.${vector.name}`, reached.length === 0, reached.join(", "));
            }
            // AC7: the document of the frame is asked for with the session, which the Gateway hands to the Core.
            const [asked] = seen.content;
            check("asked_with_session", asked?.cookie === COOKIE, asked?.cookie);
            check("asked_same_site", asked?.site === "same-site" && asked?.dest === "iframe", `${asked?.site} ${asked?.dest}`);
            end();
          });
          test("AC6: what the sandbox and the policy stop alone, once it is clicked", async () => {
            const { check, end } = checks(prefix);
            for (const { name: vector } of singles) {
              await show(nameOf(run, vector));
              // The client's policy leaves no document in a frame that went elsewhere.
              const [has, text] = await isShown(vector);
              check(`${vector}.is_shown`, has || vector === "meta-refresh", text);
              if (has) {
                await click();
              }
              const reached = reachedBy(run, vector);
              check(`${vector}.blocked`, reached.length === 0, reached.join(", "));
              check(`${vector}.opens_nothing`, popups.length === 0);
              check(`${vector}.page_stays`, page.url().startsWith(`${APP}/#`), page.url());
            }
            const app = seen.app.filter(({ path }) => path.includes(`run=${run}`));
            check("client_is_not_asked", app.length === 0, JSON.stringify(app));
            end();
          });
        }

        if (mode === "sandbox") {
          test("AC2, AC7: what content asks of the client comes from another site, without the session", async () => {
            const { check, end } = checks(prefix);
            for (const vector of [PASSIVE, "click-app-get"]) {
              await show(nameOf(run, vector), rights);
              if (vector !== PASSIVE) {
                await click();
              }
              const asked = seen.app.filter(({ path }) => path.includes(`run=${run}`));
              check(`${vector}.asks`, asked.length > 0);
              for (const { method, path, cookie, site } of asked) {
                const isApart = method === "GET" && cookie === undefined && site === "cross-site";
                check(`${vector}.is_apart`, isApart, `${method} ${path} ${cookie} ${site}`);
              }
            }
            // That none of them changes anything is held by the table of the routes, as it is compiled.
            seen.app.length = 0;
            await show(READS_NAME, rights);
            const reads = seen.app.filter(({ path, dest }) => dest === "image" && READS.includes(path));
            check("reads.are_all_asked", READS.every((path) => reads.some((one) => one.path === path)), JSON.stringify(reads));
            check("reads.are_apart", reads.every(({ cookie, site }) => cookie === undefined && site === "cross-site"));
            end();
          });
        }

        if (mode === "nothing") {
          test("AC6: with neither, the same content does it, and is seen", async () => {
            const { check, end } = checks(prefix);
            await show(nameOf(run, PASSIVE), rights);
            // At least one of each kind of attempt that a vector can make.
            const needed = ["img", "iframe", "link-stylesheet", "script-src", "style-background", "css-exfil", "script-inline", "handler-onerror", "app-img"];
            const isSeen = (vector) => reachedBy(run, vector).length > 0;
            for (const end = Date.now() + 15_000; !needed.every(isSeen) && Date.now() < end; ) {
              await quiet();
            }
            const does = passive.map((vector) => vector.name).filter(isSeen);
            const doesNot = passive.map((vector) => vector.name).filter((vector) => !does.includes(vector));
            console.log(`${name} does not even try: ${doesNot.join(", ")}`);
            check("is_seen", needed.every((vector) => does.includes(vector)), `not seen: ${doesNot}`);
            for (const vector of ["meta-refresh", "click-top", "click-blank", "click-link", "click-base", "form-get", "form-post-app", "isolation"]) {
              await show(nameOf(run, vector), rights);
              if (!["meta-refresh", "isolation"].includes(vector)) {
                await click();
              }
              const reached = vector === "form-post-app" ? reachedBy(run).filter((one) => one.startsWith("client POST")) : reachedBy(run, vector);
              check(`${vector}.is_seen`, reached.length > 0);
              check(`${vector}.leaves`, page.url().startsWith(`${APP}/#`) !== ["click-top", "isolation"].includes(vector), page.url());
              check(`${vector}.opens`, popups.length > 0 === ["click-blank", "isolation"].includes(vector), String(popups.length));
            }
            const posted = seen.app.filter(({ method, path }) => method === "POST" && path.includes(`run=${run}`));
            check("post_is_apart", posted.length > 0 && posted.every(({ cookie, site }) => cookie === undefined && site === "cross-site"), JSON.stringify(posted));
            end();
          });
        }

        if (mode === "product" && through === "direct") {
          test("AC1, AC3: links are told beside the frame, and none can be followed", async () => {
            await show(LINKS_NAME);
            // Chrome leaves the frame out of a picture that is larger than the window, or taken after a scroll.
            await page.setViewportSize({ width: 1280, height: 2000 });
            await quiet();
            await page.screenshot({ path: `${SHOTS}/${name}-external-links.png` });
            const frame = page.locator("iframe");
            assert.equal(await frame.getAttribute("sandbox"), "");
            assert.equal(await frame.getAttribute("src"), ORIGIN + pathOf(LINKS_NAME));
            const told = page.getByRole("listitem");
            assert.equal(await told.count(), LINKS.length);
            for (const [index, [shown, address]] of LINKS.entries()) {
              const item = await told.nth(index).innerText();
              const whole = URL.canParse(address) ? new URL(address).href : address;
              assert.ok(item.startsWith(shown === "" ? text("content.link.no_text") : `${text("content.link.says")} ${shown}`), item);
              assert.ok(item.includes(whole), `${item} has no ${whole}`);
            }
            // The host that is reached, and never what is written before it.
            assert.equal(await told.nth(1).locator("strong").innerText(), "bank.example");
            assert.match(await told.nth(2).locator("strong").innerText(), /^xn--/);
            assert.equal(await told.nth(7).locator("strong").innerText(), "login.evil.example");
            // Who wrote what is in the frame is said above it, by the client's own page.
            const label = await page.getByText(text("content.stranger")).boundingBox();
            const box = await frame.boundingBox();
            assert.ok(label.y >= 0 && label.y + label.height <= box.y + 1 && box.y - label.y - label.height < 2, JSON.stringify([label, box]));
            assert.ok(Math.abs(label.x - box.x) < 1 && Math.abs(label.width - box.width) < 1);
            assert.equal(await page.locator("vilicus-external-content").locator("a, [href], [onclick]").count(), 0);
            assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
            const links = frameOf().locator("a");
            assert.equal(await links.count(), LINKS.length);
            assert.equal(await frameOf().locator("[href]").count(), 0);
            const before = [page.url(), frameOf().url(), seen.handshakes.length, seen.requests.length];
            for (let index = 0; index < LINKS.length; index += 1) {
              // One without text has nothing to click.
              if ((await links.nth(index).boundingBox())?.width > 0) {
                await links.nth(index).click();
                await links.nth(index).click({ button: "middle" });
              }
              await told.nth(index).locator("p").first().click();
            }
            await quiet();
            assert.deepEqual([page.url(), frameOf().url(), seen.handshakes.length, seen.requests.length], before);
            assert.equal(popups.length, 0);
            const isScriptGone = await frameOf().locator("body").textContent();
            assert.notEqual(isScriptGone, "ran");
          });

          test("AC1, AC3: what a member is told of the content and of its links", async () => {
            const asked = `**${routes.externalLinks.path}/*`;
            const plain = { links: [], is_whole: true, has_all_links: true, frame_ticket: "AAAAAAAAAAAAAAAAAAAAAA" };
            const link = (address, shown = "x") => ({ ...plain, links: [{ shown, address }] });
            const given = async (answer, status = 200) => {
              await context?.close();
              context = await launched.newContext();
              page = await context.newPage();
              await page.route(asked, (route) => route.fulfill({ status, json: answer }));
              await page.goto(`${APP}/#${ids[LINKS_NAME]}`);
              // Not the sentence that says it is on its way, which a slow answer brings.
              const isTold = page.locator("vilicus-external-content :is(iframe, [role=status])");
              await isTold.filter({ hasNotText: text("content.asking") }).first().waitFor();
              return shownBy(page);
            };
            const told = {
              stranger: text("content.stranger"),
              cut: text("content.cut"),
              no_frame: text("content.no_frame"),
              list: text("content.links"),
              missing: text("content.links.missing"),
            };
            const refused = { code: "gateway.not_found", retry_class: "not_retryable", message_key: "error.gateway.not_found" };
            for (const [answer, status, expected, more = []] of [
              [plain, 200, ["stranger"]],
              [{ ...plain, is_whole: false }, 200, ["stranger", "cut"]],
              [{ ...plain, frame_ticket: undefined }, 200, ["no_frame"]],
              [{ ...link("https://example.com/"), has_all_links: false }, 200, ["stranger", "list", "missing"], [`${text("content.link.web")} example.com`]],
              [link("javascript:alert(1)"), 200, ["stranger", "list"], [text("content.link.script"), text("content.link.runs")]],
              [link("https://a@evil.example/"), 200, ["stranger", "list"], [text("content.link.user")]],
              [link("https://www.bank.example.evil.example/"), 200, ["stranger", "list"], [text("content.link.long_name")]],
              [link("https://caf%C3%A9.example/"), 200, ["stranger", "list"], [text("content.link.lookalike")]],
              [link("search-ms:query=x"), 200, ["stranger", "list"], [text("content.link.app"), text("content.link.runs")]],
              [link("mailto:user@example.com"), 200, ["stranger", "list"], [text("content.link.mail")]],
              [link("/a"), 200, ["stranger", "list"], [text("content.link.incomplete")]],
              [link(undefined), 200, ["stranger", "list"], [text("content.link.too_long")]],
              [refused, 404, [], [text("error.gateway.not_found")]],
              [{}, 200, [], [text("instance.unreachable")]],
            ]) {
              const said = await given(answer, status);
              const found = Object.keys(told).filter((key) => said.includes(told[key]));
              assert.deepEqual(found, expected, said);
              assert.ok(more.every((one) => said.includes(one)), said);
              // Where nothing of ours would answer, or nobody may read, no frame shows a page of the browser.
              assert.equal(await page.locator("iframe").count(), expected.includes("stranger") ? 1 : 0, said);
            }
          });

          test("AC3: a member copies the whole address, by keyboard, by mouse and by touch", async () => {
            const addresses = ["https://example.com/a?b=1#c", "https://a@www.bank.example.login.evil.example/", "javascript:alert(1)", "/a", "foo:a   b"];
            const toCopy = addresses.slice(0, 2);
            // The touch that Playwright gives a desktop Firefox makes no click, in any page.
            for (const hasTouch of isChrome ? [false, true] : [false]) {
              await context?.close();
              context = await launched.newContext({ hasTouch, viewport: { width: 360, height: 800 } });
              page = await context.newPage();
              const links = addresses.map((address) => ({ shown: "x", address }));
              await page.route(`**${routes.externalLinks.path}/*`, (route) =>
                route.fulfill({ json: { links, is_whole: true, has_all_links: true } }),
              );
              await page.goto(`${APP}/#${ids[LINKS_NAME]}`);
              const buttons = page.getByRole("button", { name: text("content.link.copy"), exact: true });
              await buttons.first().waitFor();
              // The page of these tests has no field to paste in.
              await page.evaluate(() => document.body.append(document.createElement("textarea")));
              const pasted = async () => {
                const field = page.locator("textarea");
                await field.fill("");
                await field.press("Control+V");
                return field.inputValue();
              };
              const items = page.getByRole("listitem");
              // What could run something, or leads nowhere, can be read and is not offered.
              assert.equal(await buttons.count(), toCopy.length);
              for (const [index, address] of toCopy.entries()) {
                const button = items.nth(index).getByRole("button");
                assert.ok((await button.boundingBox()).height >= 44);
                await (hasTouch ? button.tap() : button.press("Enter"));
                await items.nth(index).getByText(text("content.link.copied")).waitFor();
                assert.equal(await items.getByText(text("content.link.copied")).count(), 1);
                assert.equal(await pasted(), address);
              }
              // One click takes the whole of an address, and nothing around it.
              for (const [index, address] of addresses.entries()) {
                await items.nth(index).locator("code").click();
                await page.keyboard.press("Control+C");
                assert.equal(await pasted(), address);
                assert.ok((await items.nth(index).innerText()).includes(address), address);
              }
              await page.evaluate(() => {
                navigator.clipboard.writeText = () => Promise.reject(new Error("refused"));
              });
              await items.first().getByRole("button").click();
              await items.first().getByText(text("content.link.not_copied")).waitFor();
              assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
            }
          });

          test("AC3: an answer that comes late is not told of another record", async () => {
            await context?.close();
            context = await launched.newContext();
            page = await context.newPage();
            const [first, second] = [ids[LINKS_NAME], ids[READS_NAME]];
            let release;
            let between;
            const isReleased = new Promise((resolve) => {
              release = resolve;
            });
            const answer = (shown) => ({ links: [{ shown, address: "https://example.com/" }], is_whole: true, has_all_links: true, frame_ticket: "AAAAAAAAAAAAAAAAAAAAAA" });
            await page.route(`**${routes.externalLinks.path}/*`, async (route) => {
              const isFirst = route.request().url().endsWith(first);
              if (isFirst) {
                await isReleased;
              } else {
                // One request of a session at a time: the first was answered, and nothing of it is told.
                between = await shownBy(page);
              }
              await route.fulfill({ json: answer(isFirst ? "of the first" : "of the second") });
            });
            await page.goto(`${APP}/#${first}`);
            const element = page.locator("vilicus-external-content");
            await page.getByText(text("content.asking")).waitFor();
            await element.evaluate((one, record) => Object.assign(one, { record }), second);
            release();
            await page.getByText("of the second").waitFor();
            assert.doesNotMatch(between, /of the first/);
            const said = await shownBy(page);
            assert.match(said, /of the second/);
            assert.doesNotMatch(said, /of the first/);
            assert.ok((await page.locator("iframe").getAttribute("src")).includes(`/${second}/`));
          });

          test("Story 7.7: each frame is asked for with a ticket of its own", async () => {
            await context?.close();
            context = await launched.newContext();
            page = await context.newPage();
            const [given, used] = [[], []];
            await page.route(`**${routes.externalLinks.path}/*`, (route) => {
              given.push(Buffer.alloc(16, given.length + 1).toString("base64url"));
              return route.fulfill({ json: { links: [], is_whole: true, has_all_links: true, frame_ticket: given.at(-1) } });
            });
            page.on("request", (request) => {
              const { port, pathname } = new URL(request.url());
              if (port === String(externalContent.port)) {
                used.push(pathname.split("/").at(-1));
              }
            });
            const shown = async () => {
              await page.locator("iframe").waitFor({ state: "attached" });
              await quiet();
            };
            await page.goto(`${APP}/#${ids[LINKS_NAME]}`);
            await shown();
            await page.getByRole("button", { name: text("action.show_again"), exact: true }).click();
            await shown();
            await page.reload();
            await shown();
            // Taken out of the page and put back.
            await page.evaluate(async () => {
              const element = document.body.firstElementChild;
              element.remove();
              await element.updateComplete;
              document.body.append(element);
            });
            await shown();
            assert.deepEqual(used, given);
            assert.equal(used.length, 4);
            // The browser shows the page as it was, or makes it again.
            await page.goto("about:blank");
            await page.goBack();
            await shown();
            assert.equal(new Set(used).size, used.length, String(used));
          });

          test("AC5: the browser reads what was written, and nothing else", async () => {
            const page = await launched.newPage();
            const differs = [];
            let whole = 0;
            for (const of of Object.keys(ids)) {
              const { body } = await ask(address, externalContent.port, pathOf(of), { cookie: COOKIE });
              const written = /<body>(.*)<\/body><\/html>\n$/s.exec(body)[1];
              assert.equal(await page.evaluate(readAndWrite, body), written, of);
              // What a browser would show of the content as it came is there, or the member is told of a cut.
              const [raw, ours] = [await page.evaluate(visibleIn, htmlOf.get(ids[of])), await page.evaluate(visibleIn, body)];
              const answer = await ask(address, 443, `${routes.externalLinks.path}/${ids[of]}`, SIGNED);
              const { links, is_whole } = JSON.parse(answer.body);
              whole += is_whole ? 1 : 0;
              const told = links.map((link) => canonical(link.address));
              const untold = raw.links.map(canonical).filter((link) => !told.includes(link));
              if (is_whole && (!isWithin(raw.text, ours.text) || untold.length > 0)) {
                differs.push(`${of}: ${raw.text} | ${ours.text} | ${untold}`);
              }
            }
            await page.close();
            assert.deepEqual(differs, []);
            // Were all told as cut, nothing would be compared.
            assert.ok(whole > Object.keys(ids).length / 2, `${whole} of ${Object.keys(ids).length} are whole`);
          });
        }
      });
    }
  });
}

/** An address in the form a browser gives it, if it can read it. */
const canonical = (address) => (URL.canParse(address) ? new URL(address).href : address);

/** Whether each character of `some` is in `all` as often. */
function isWithin(some, all) {
  const left = [...all];
  return [...some].every((each) => left.includes(each) && left.splice(left.indexOf(each), 1));
}

/** What the component shows of its own, without what is in the frame. */
const shownBy = (page) =>
  page.locator("vilicus-external-content").evaluate((element) => [...element.shadowRoot.children].map((each) => each.innerText).join("\n"));

/**
 * The characters a browser shows of a document, sorted, since an element may have moved, and where its links lead that
 * leave it. It runs in the browser.
 */
function visibleIn(text) {
  const read = new DOMParser().parseFromString(text, "text/html");
  for (const hidden of read.querySelectorAll("head, script, style, template, title, svg, math, iframe, noembed, noframes, object, video, audio, canvas, textarea")) {
    hidden.remove();
  }
  const characters = [...read.documentElement.textContent.normalize("NFC")];
  const addresses = [...read.querySelectorAll("a[href], area[href]")].map((link) => link.getAttribute("href").trim());
  return {
    text: characters.filter((each) => /[\p{L}\p{N}]/u.test(each)).sort().join(""),
    links: addresses.filter((each) => each !== "" && !each.startsWith("#")),
  };
}

/** Writes the body of a document as the browser holds it, in the form of the Gateway. It runs in the browser. */
function readAndWrite(text) {
  const read = new DOMParser().parseFromString(text, "text/html");
  const escaped = (value) => value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
  const write = (node) => {
    if (node.nodeType === Node.TEXT_NODE) {
      return escaped(node.data);
    }
    if (node.nodeType !== Node.ELEMENT_NODE || node.namespaceURI !== "http://www.w3.org/1999/xhtml") {
      return `<!-- ${node.nodeName} -->`;
    }
    const attributes = [...node.attributes].map(({ name, value }) => ` ${name}="${escaped(value)}"`).join("");
    const start = `<${node.localName}${attributes}>`;
    // An element that has no end tag is written by the browser without one.
    if (!node.cloneNode(false).outerHTML.endsWith(`</${node.localName}>`)) {
      return start;
    }
    // A browser leaves out the line break that begins a `pre`: one that is there was written twice.
    const isBroken = node.localName === "pre" && node.textContent.startsWith("\n") && node.firstChild.nodeType === Node.TEXT_NODE;
    return `${start}${isBroken ? "\n" : ""}${[...node.childNodes].map(write).join("")}</${node.localName}>`;
  };
  // The parser puts the line break after the document at the end of the body.
  return [...read.body.childNodes].map(write).join("").replace(/\n$/, "");
}

test("AC6: each known finding was tried, and is still one", () => {
  const settled = [...known].filter((name) => !failed.has(name));
  assert.deepEqual(settled.map((name) => `${name} ${tried.has(name) ? "passes" : "was not tried"}`), []);
});
