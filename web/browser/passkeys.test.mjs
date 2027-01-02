// Stories 7.6 to 7.8 in real browsers, with virtual authenticators (web/browser/run.sh): the shipped Gateway before a
// Core of the testbed, which enrols the members and pairs their browsers, as no route of the product does.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";
import net from "node:net";
import { after, before, beforeEach, describe, test as endless } from "node:test";
import { setTimeout as pause } from "node:timers/promises";

import { bundle } from "../build.mjs";
import { byItself, routes } from "../src/api/client-api.generated.ts";
import { pages } from "../src/pages.ts";
import { textIn } from "../src/text.ts";
import { authenticators } from "./authenticator.mjs";
import { CHOSEN, launchForPasskeys } from "./browsers.mjs";
import { witness } from "./server.mjs";

/** Some of what a test asks of a browser has no end of its own, as `evaluate`. No test takes a quarter of this. */
const TEST_MS = 240_000;
const test = (name, run) => endless(name, { timeout: TEST_MS }, run);

const NAME = process.env.NAME;
const ORIGIN = `https://${NAME}`;
/** The browsers here prefer English. */
const text = (key) => textIn("en", key);
const COOKIE = "__Host-vilicus-session";
/** What the browsers signed, which the tests of the Core and its oracle replay from a file. */
const ceremonies = [];

/** Asks the Core of the testbed (testing/vilicus-testbed/src/access.rs). */
async function core(asked) {
  const socket = net.connect(7600, "127.0.0.1");
  socket.write(`${JSON.stringify(asked)}\n`);
  const line = Buffer.concat(await socket.toArray()).toString();
  return JSON.parse(line);
}
async function answered(asked) {
  const { answer, refused } = await core(asked);
  assert.equal(refused, undefined, JSON.stringify(asked));
  return answer;
}

/** A UUIDv7. */
function newMember() {
  const hex = randomBytes(16).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-7${hex.slice(13, 16)}-8${hex.slice(17, 20)}-${hex.slice(20)}`;
}

/** Has the browser make a passkey, in the page and as `options` say. Bytes are in hexadecimal on both sides. */
const make = (page, options) =>
  page.evaluate(async ({ challenge, rp_id, user_handle, held, algorithms }) => {
    const credential = await navigator.credentials.create({
      publicKey: {
        challenge: Uint8Array.fromHex(challenge),
        rp: { id: rp_id, name: "Vilicus" },
        user: { id: Uint8Array.fromHex(user_handle), name: "member", displayName: "member" },
        pubKeyCredParams: algorithms.map((alg) => ({ type: "public-key", alg })),
        excludeCredentials: held.map((id) => ({ type: "public-key", id: Uint8Array.fromHex(id) })),
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
        attestation: "none",
      },
    });
    const hex = (bytes) => new Uint8Array(bytes).toHex();
    return {
      credential_id: hex(credential.rawId),
      client_data: hex(credential.response.clientDataJSON),
      attestation_object: hex(credential.response.attestationObject),
    };
  }, options);

const use = (page, challenge) =>
  page.evaluate(async (challenge) => {
    const { response } = await navigator.credentials.get({
      publicKey: { challenge: Uint8Array.fromHex(challenge), rpId: location.hostname, userVerification: "required" },
    });
    const hex = (bytes) => new Uint8Array(bytes).toHex();
    return {
      client_data: hex(response.clientDataJSON),
      authenticator_data: hex(response.authenticatorData),
      signature: hex(response.signature),
      user_handle: hex(response.userHandle),
    };
  }, challenge);

/** The browser module `name`, bundled. */
async function moduleOf(name) {
  const built = await bundle([{ in: `browser/${name}.ts`, out: name }]);
  return Buffer.from(built.outputFiles.find((file) => file.path.endsWith(".js")).contents).toString();
}

/**
 * A proxy that passes the bytes of connections on. After `cutNext` it cuts the connection on which the next request
 * goes, once its answer comes: the Core did what was asked, and the browser does not know.
 */
async function cuttingProxy() {
  let isArmed = false;
  let cuts = 0;
  const server = net.createServer((client) => {
    client.on("error", () => {});
    client.once("data", (head) => {
      const port = Number(/^CONNECT [^:]+:(\d+)/.exec(head.toString())?.[1]);
      const gateway = net.connect(port, "127.0.0.1", () => client.write("HTTP/1.1 200 ok\r\n\r\n"));
      let isCut = false;
      client.on("data", (bytes) => {
        if (isArmed) {
          [isArmed, isCut] = [false, true];
        }
        gateway.write(bytes);
      });
      gateway.on("data", (bytes) => {
        if (isCut) {
          cuts += 1;
          client.resetAndDestroy();
          gateway.destroy();
        } else {
          client.write(bytes);
        }
      });
      gateway.on("error", () => {});
      client.on("close", () => gateway.destroy());
      gateway.on("close", () => client.destroy());
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    options: { proxy: { server: `http://127.0.0.1:${server.address().port}`, bypass: "" } },
    cutNext: () => {
      isArmed = true;
    },
    cuts: () => cuts,
    close: () => server.close(),
  };
}

let changing;
let confirming;
let destinations;
let auditSink;
/** The instance admin, once there is one: each browser has a passkey of theirs. */
let admin;
let pairing;
let elsewhere;
before(async () => {
  changing = await moduleOf("changing");
  confirming = await moduleOf("confirming");
  destinations = await moduleOf("destinations");
  auditSink = await moduleOf("audit-sink");
  pairing = await moduleOf("pairing");
  elsewhere = await witness(9444, { "/": { type: "text/html", body: "<title>another origin</title>" } });
});
after(() => {
  const file = { rp_id: NAME, origin: ORIGIN, cases: ceremonies };
  // Of one browser alone it is not the whole file that is replayed.
  const name = process.env.BROWSER ? `browsers-${process.env.BROWSER}` : "browsers";
  writeFileSync(`/tmp/shots/${name}.json`, `${JSON.stringify(file, null, 1)}\n`);
  // The server would keep the process.
  setTimeout(() => process.exit(), 1000).unref();
});

for (const browser of CHOSEN) {
  describe(browser.name, () => {
    let launched;
    let context;
    let page;
    let held;
    let faults;
    let requests;

    before(async () => {
      launched = await launchForPasskeys(browser);
      assert.equal(launched.version(), browser.version);
    });
    after(() => launched.close());

    beforeEach(() => begin());

    async function begin(options = {}) {
      await held?.unplug();
      await context?.close();
      context = await launched.newContext(options);
      requests = watchRequests();
      page = await context.newPage();
      faults = [];
      page.on("pageerror", (error) => faults.push(String(error)));
      page.on("console", (message) => {
        if (/content.security|trusted/i.test(message.text())) {
          faults.push(message.text());
        }
      });
      held = await authenticators(browser.engine, page);
      await held.plug();
    }

    /**
     * Has something become of the next requests with these paths in this page, which the Core answers all the same:
     * "twice", as when the browser sends one again by itself after its connection was cut, or "lost". Gives how many
     * are still to come.
     */
    const spoil = (spoiled) =>
      page.evaluate((spoiled) => {
        const real = globalThis.fetch;
        globalThis.spoiled = spoiled;
        globalThis.fetch = async (path, options) => {
          const how = globalThis.spoiled[path];
          delete globalThis.spoiled[path];
          const answer = await real(path, options);
          if (how === "lost") {
            throw new TypeError("lost");
          }
          return how === "twice" ? real(path, options) : answer;
        };
      }, spoiled);
    const stillSpoiled = () => page.evaluate(() => Object.keys(globalThis.spoiled));

    /** Changes what the browser keeps of its session. */
    const keepCounter = (counter) =>
      page.evaluate(async (counter) => {
        const opening = indexedDB.open("vilicus");
        await new Promise((resolve) => opening.addEventListener("success", resolve));
        const transaction = opening.result.transaction("kept", "readwrite");
        const store = transaction.objectStore("kept");
        const asked = store.get("session");
        asked.addEventListener("success", () => store.put({ ...asked.result, counter: BigInt(counter) }, "session"));
        await new Promise((resolve) => transaction.addEventListener("complete", resolve));
        opening.result.close();
      }, String(counter));

    /** What the browser keeps of its session. */
    const kept = () =>
      page.evaluate(async () => {
        const opening = indexedDB.open("vilicus");
        await new Promise((resolve) => opening.addEventListener("success", resolve));
        const asked = opening.result.transaction("kept").objectStore("kept").get("session");
        await new Promise((resolve) => asked.addEventListener("success", resolve));
        opening.result.close();
        return { id: asked.result.id, counter: String(asked.result.counter) };
      });

    const title = (key) => page.getByRole("heading", { level: 1, name: text(key), exact: true });
    const button = (key) => page.getByRole("button", { name: text(key), exact: true });
    const says = (key) => page.getByRole("status").getByText(text(key), { exact: true }).waitFor();
    const session = async () => (await context.cookies()).find(({ name }) => name === COOKIE);

    /** Opens the client in `where`, which was never paired, and adds what pairs it. */
    async function open(where = page) {
      await where.goto(`${ORIGIN}/`);
      await where.getByRole("heading", { level: 1, name: text("device.not_paired"), exact: true }).waitFor();
      assert.equal(await where.getByRole("button").count(), 0);
      await addPairing(where);
    }

    /** The page loads `body`, the client with an element of these tests. Its document names the digest of the client alone. */
    async function loadWith(body) {
      const served = await page.goto(`${ORIGIN}/`);
      const document = (await served.text()).replaceAll(/ integrity="[^"]+"/g, "");
      const headers = await served.allHeaders();
      // Those of the body as it was sent.
      delete headers["content-length"];
      delete headers["content-encoding"];
      await page.route(`${ORIGIN}/`, (route) => route.fulfill({ headers, body: document }));
      await page.route(/\/assets\/client-.*\.js$/, (route) =>
        route.fulfill({ contentType: "text/javascript", body }),
      );
    }

    const addPairing = (where = page) => addModule("pairing", pairing, where);

    async function addModule(name, body, where) {
      const path = `/assets/${name}.js`;
      await where.route(`**${path}`, (route) => route.fulfill({ contentType: "text/javascript", body }));
      await where.evaluate((path) => import(path).then(() => null), path);
    }

    /** What a page reads by itself: who is signed in, whether the clock of the server is trusted, the kill switch, and the new alerts. */
    const AGAIN = `${routes.session.path}?${byItself}`;
    const BY_ITSELF = [routes.session, routes.clock, routes.pendingAdditions, routes.killSwitch, routes.unseenAlerts].map(
      ({ path }) => `${path}?${byItself}`,
    );

    /** Follows the requests of the context: what is sent besides the stream, and the pages that have one open. */
    function watchRequests() {
      const [open, sent, readings, hasRead] = [new Set(), [], new Set(), new Set()];
      const pathOf = (request) => {
        const { pathname, search } = new URL(request.url());
        return pathname + search;
      };
      const isStream = (path) => path.startsWith(routes.changes.path);
      context.on("request", (request) => {
        const path = pathOf(request);
        if (isStream(path)) {
          hasRead.clear();
          readings.clear();
          open.add(request);
        } else if (path.startsWith("/api/")) {
          sent.push(path);
          if (BY_ITSELF.includes(path)) {
            readings.add(request);
          }
        }
      });
      for (const end of ["requestfinished", "requestfailed"]) {
        context.on(end, (request) => {
          open.delete(request);
          if (readings.has(request)) {
            hasRead.add(pathOf(request));
          }
        });
      }
      const streams = () => [...open].map((request) => request.frame().page()).filter((where) => !where.isClosed());
      return { sent, streams, isSettled: () => streams().length === 1 && hasRead.size === BY_ITSELF.length };
    }

    /** Waits until the page has its stream and read what it says first: it then sends nothing by itself for a while. */
    const settled = () => until("a stream and a reading", requests.isSettled);

    /** Waits until `isSo`. */
    async function until(what, isSo) {
      for (const begun = performance.now(); !(await isSo()); await pause(20)) {
        assert.ok(performance.now() - begun < 30_000, what);
      }
    }

    const heardIn = (where) => where.evaluate(() => globalThis.heard);
    const hasHeard = (where, id) => async () =>
      (await heardIn(where)).some(({ changed }) => changed.records.some((record) => record.id === id));

    /** Has the page be seen or not, as when its member goes to another tab. */
    const show = (where, isSeen) =>
      where.evaluate((isSeen) => {
        Object.defineProperty(document, "hidden", { value: !isSeen, configurable: true });
        document.dispatchEvent(new Event("visibilitychange", { bubbles: true }));
      }, isSeen);

    /** Pairs the browser of `where` with the member, and opens the client again. */
    async function pair(member, where = page) {
      const context = randomBytes(16).toString("hex");
      const made = await where.evaluate((context) => globalThis.pairing.make(context), context);
      const device = await answered({ register_device: { member, context, ...made } });
      await where.evaluate((id) => globalThis.pairing.keep(id), device);
      await where.reload();
      await addPairing(where);
      return device;
    }

    const read = (where = page, path = routes.session.path) =>
      where.evaluate((path) => globalThis.pairing.read(path), path);
    const codeOf = ({ status, body }) => [status, body.error?.code ?? body.code];

    /** A member with a passkey in the authenticator, and this browser as their device. */
    async function enrol() {
      const member = await addPasskey();
      await pair(member);
      await title("session.signed_out").waitFor();
      return member;
    }

    async function addPasskey(member = newMember()) {
      const begun = await answered({ begin_registration: { member } });
      const { client_data, attestation_object } = await make(page, begun);
      await answered({ finish_registration: { id: begun.id, client_data, attestation_object } });
      return member;
    }

    async function signIn() {
      await button("action.sign_in").click();
      await title("member.locked").waitFor();
      await settled();
      return (await session()).value;
    }

    test("AC1: a member registers a passkey, signs in with it and out, and no script sees the session", async () => {
      await open();
      const member = await enrol();
      const secret = await signIn();
      const { value, domain, path, expires, httpOnly, secure, sameSite } = await session();
      assert.match(value, /^[\w-]{22}$/);
      assert.deepEqual([domain, path, expires, httpOnly, secure, sameSite], [NAME, "/", -1, true, true, "Strict"]);
      const seen = await page.evaluate(async (path) => ({
        cookies: document.cookie,
        local: { ...localStorage },
        session: { ...sessionStorage },
        unsigned: (await fetch(path)).status,
      }), routes.session.path);
      assert.deepEqual(seen, { cookies: "", local: {}, session: {}, unsigned: 403 });
      const { body } = await read();
      assert.equal(body.member, member);
      await page.getByText(textIn("en", "session.proof_every.hours", { hours: body.proof_minutes / 60 })).waitFor();
      // The pages of the instance admin are none for somebody else (Story 11.6).
      for (const path of Object.keys(pages).filter((path) => !["home", "admin_recovery", "enroll_from_host", "pair", "reenroll", "check", "profile", "additions", "alerts", "audit_log", "devices"].includes(pages[path]))) {
        await page.goto(`${ORIGIN}${path}`);
        await title("page.not_found").waitFor();
      }
      // That of the additions is of each adult (Story 9.6).
      await page.goto(`${ORIGIN}/additions`);
      await title("additions.title").waitFor();
      // What they did is locked with their data (Story 11.10).
      await page.goto(`${ORIGIN}/audit-log`);
      await title("audit.title").waitFor();
      await page.getByText(textIn("en", "audit.locked"), { exact: true }).waitFor();
      assert.equal(await page.getByRole("listitem").count(), 0);
      await page.goto(`${ORIGIN}/`);
      await title("member.locked").waitFor();
      await button("action.sign_out").click();
      await title("session.signed_out").waitFor();
      assert.equal(await session(), undefined);
      assert.deepEqual(await core({ begin_step_up: { session: secret, text: "late" } }), { refused: "session.ended" });
      assert.deepEqual(faults, []);
    });

    test("AC1: the audit log has each sign-in, and each that failed with its reason", async () => {
      await open();
      await enrol();
      const before = (await answered({ audited: {} })).length;
      await signIn();
      await button("action.sign_out").click();
      await title("session.signed_out").waitFor();
      await held.plug();
      const stranger = { rp_id: NAME, user_handle: "07".repeat(32), held: [], algorithms: [-7], challenge: "07".repeat(32) };
      await make(page, stranger);
      await button("action.sign_in").click();
      await title("sign_in.failed").waitFor();
      await says("error.login.refused");
      const entries = (await answered({ audited: {} })).slice(before);
      assert.equal(entries.length, 3, String(entries));
      assert.match(entries[0], /login.*Done/);
      assert.match(entries[1], /logout.*Done/);
      assert.match(entries[2], /login.*passkey\.unknown_credential/);
    });

    test("a device without a passkey, or that does not know its member, is told, and may try again", async () => {
      await open();
      const member = newMember();
      await pair(member);
      await button("action.sign_in").click();
      await title("sign_in.failed").waitFor();
      await says("passkey.not_given");
      await addPasskey(member);
      await held.verifies(false);
      await button("action.sign_in").click();
      await page.getByText(text("passkey.asking")).waitFor({ state: "detached" });
      await title("sign_in.failed").waitFor();
      assert.equal(await session(), undefined);
      await held.verifies(true);
      await signIn();
      assert.deepEqual(faults, []);
    });

    test("an authenticator that has a passkey of the member makes no other", async () => {
      await open();
      const member = await enrol();
      const again = await answered({ begin_registration: { member } });
      assert.equal(again.held.length, 1);
      await assert.rejects(make(page, again), /InvalidStateError|already registered|excluded/i);
    });

    test("AC2 and AC3: what a member confirms is done once, and nothing else is", async () => {
      await loadWith(confirming);
      await open();
      const member = await enrol();
      const session = await signIn();
      const begin = (text) => answered({ begin_step_up: { session, text } });
      const show = (asked, isOther) =>
        page.evaluate(([asked, isOther]) => globalThis.showPrompt(asked, isOther), [asked, isOther]);
      const shows = (text) => page.locator("vilicus-foreign-text bdi").getByText(text, { exact: true }).waitFor();
      const give = (asked) => page.evaluate((asked) => globalThis.givePrompt(asked), asked);
      const confirm = () => button("action.confirm").click();
      const executed = () => answered({ executed: {} });
      const before = (await executed()).length;

      const first = await begin("first");
      await show(first);
      await title("confirm.waiting").waitFor();
      await shows("first");
      assert.equal((await executed()).length, before);
      await confirm();
      await title("confirm.done").waitFor();
      assert.deepEqual((await executed()).slice(before), ["first"]);
      assert.equal(await page.evaluate(() => globalThis.confirmed), 1);
      assert.equal(await page.getByRole("button").count(), 0);

      // The dialog names no action, so the one it is for stays on the screen until it has ended. Another prompt ends
      // it, and then nothing is sent: not when the member approves all the same, which the second way stands for.
      const sent = [];
      page.on("request", (request) => sent.push(new URL(request.url()).pathname));
      await page.evaluate(() => {
        const real = navigator.credentials.get.bind(navigator.credentials);
        navigator.credentials.get = async (options) => {
          const { signal, ...others } = options;
          const given = globalThis.approves ? real(others) : null;
          globalThis.dialogs += 1;
          await new Promise((resolve) => {
            globalThis.endDialog = resolve;
          });
          return given ?? real(options);
        };
      });
      const dialog = async (approves) => {
        await page.evaluate((approves) => Object.assign(globalThis, { approves, dialogs: 0 }), approves);
        await confirm();
        await page.waitForFunction(() => globalThis.dialogs === 1);
      };
      for (const approves of [false, true]) {
        const [seen, next] = [await begin("seen"), await begin("next")];
        await show(seen);
        await shows("seen");
        await dialog(approves);
        await give(next);
        await page.evaluate(() => document.body.firstElementChild.updateComplete);
        await shows("seen");
        assert.equal(await page.getByText("next", { exact: true }).count(), 0);
        await confirm();
        assert.equal(await page.evaluate(() => globalThis.dialogs), 1, "no second dialog over the first");
        await page.evaluate(() => globalThis.endDialog());
        await shows("next");
        await title("confirm.waiting").waitFor();
        await says("confirm.waiting.explanation");
      }
      // Nor for an element that the page took away.
      await show(await begin("gone"));
      await dialog(true);
      const gone = await page.evaluateHandle(() => document.body.firstElementChild);
      await page.evaluate(() => {
        document.body.replaceChildren();
        globalThis.endDialog();
      });
      await page.waitForFunction((gone) => gone.trying === null, gone);
      assert.ok(!sent.includes(routes.stepUp.path), String(sent));
      assert.deepEqual((await executed()).slice(before), ["first"]);

      // One that was sent is done, and the member learns of it before the next is shown. It may be sent twice, as the
      // passkey of the one before gave the session another id.
      let answer;
      const isAnswered = new Promise((resolve) => {
        answer = resolve;
      });
      const isSent = new Promise((resolve) => {
        void page.route(`**${routes.stepUp.path}`, async (route) => {
          resolve();
          await isAnswered;
          await route.continue();
        });
      });
      const done = await begin("seen");
      await show(done);
      await dialog(true);
      await page.evaluate(() => globalThis.endDialog());
      await isSent;
      const next = await begin("next");
      await give(next);
      await page.evaluate(() => document.body.firstElementChild.updateComplete);
      await shows("seen");
      answer();
      await title("confirm.done").waitFor();
      await shows("seen");
      assert.deepEqual((await executed()).slice(before), ["first", "seen"]);
      assert.equal(await page.evaluate(() => globalThis.confirmed), 2);
      await button("action.next").click();
      await shows("next");
      await title("confirm.waiting").waitFor();
      assert.equal(await button("action.next").count(), 0);
      await page.unroute(`**${routes.stepUp.path}`);
      await page.reload();
      await title("member.locked").waitFor();

      // What others wrote turns nothing around, hides nothing and stays in its block.
      const odd = `pay \u202eeno${"\u200b"} \u2764\ufe0f ${"long ".repeat(300)}end`;
      await show(await begin(odd));
      const block = page.locator("vilicus-foreign-text bdi");
      await block.waitFor();
      const drawn = await block.textContent();
      assert.equal(drawn, odd.replace("\u202e", "U+202E").replace("\u200b", "U+200B"));
      const isWhole = await page.locator("vilicus-foreign-text").evaluate(
        (one) => one.scrollHeight <= one.clientHeight && one.scrollWidth <= one.clientWidth,
      );
      assert.ok(isWhole, "a part of it is cut");

      // When it was another action that the page wanted to show, there is nothing to confirm.
      await show(next, true);
      await title("confirm.unreadable").waitFor();
      assert.equal(await page.getByRole("button").count(), 0);
      assert.equal(await page.getByText("next").count(), 0);

      const cases = [
        [async () => done, "error.step_up.used", "confirm.in_doubt"],
        [
          async () => ({ ...(await begin("altered")), request: (await begin("other")).request }),
          "error.step_up.altered",
        ],
        [
          async () => ({ ...(await begin("signed for another")), challenge: (await begin("other")).challenge }),
          "error.step_up.refused",
        ],
        [() => begin("fails"), "error.step_up.failed"],
      ];
      // The Core remembers so many of a session, so each is asked for when its turn comes.
      for (const [asked, explanation, end = "confirm.not_done"] of cases) {
        await show(await asked());
        await confirm();
        await title(end).waitFor();
        await says(explanation);
        assert.equal(await page.getByRole("button").count(), 0, explanation);
      }

      const late = await begin("late");
      await show(late);
      await held.plug();
      await confirm();
      await says("passkey.not_given");
      assert.equal(await button("action.confirm").count(), 1, "the request was not sent, and is still good");
      assert.equal(await answered({ end_sessions: { member } }), 1);
      await addPasskey(member);
      await confirm();
      await says("error.session.ended");
      assert.deepEqual((await executed()).slice(before), ["first", "seen"]);
      assert.deepEqual(faults, []);
    });

    test("another origin of the same site changes nothing with the cookie", async () => {
      await open();
      await enrol();
      await signIn();
      const other = await context.newPage();
      await other.goto(`https://${NAME}:9444/`);
      // A form that goes there takes the cookie along, as both are of one site.
      const [answer] = await Promise.all([
        other.waitForResponse(ORIGIN + routes.logout.path),
        other.evaluate(([action, body]) => {
          const form = document.createElement("form");
          Object.assign(form, { method: "post", enctype: "text/plain", action });
          const field = document.createElement("input");
          // The one `=` a form writes is in a text.
          [field.name, field.value] = body.split("=");
          form.append(field);
          document.body.append(form);
          form.submit();
        }, [ORIGIN + routes.logout.path, '{"call_id":"0b8e4a52-6a43-4d6c-9c1f-2f3f0f0c4a11=","body":{"kind":"this_session"}}']),
      ]);
      assert.equal(answer.status(), 403);
      assert.match((await answer.request().allHeaders()).cookie ?? "", new RegExp(COOKIE));
      await page.reload();
      await title("member.locked").waitFor();
    });

    test("Story 7.7, AC1 and AC5: the key stays in the browser, and a browser without it says what to do", async () => {
      await open();
      const member = await enrol();
      await signIn();
      const taken = await page.evaluate(async () => {
        const opening = indexedDB.open("vilicus");
        await new Promise((resolve) => opening.addEventListener("success", resolve));
        const asked = opening.result.transaction("kept").objectStore("kept").get("device_member");
        await new Promise((resolve) => asked.addEventListener("success", resolve));
        opening.result.close();
        const { key } = asked.result;
        const exports = ["pkcs8", "jwk"].map((format) => crypto.subtle.exportKey(format, key).then(() => format, () => null));
        return { type: key.type, extractable: key.extractable, taken: await Promise.all(exports) };
      });
      assert.deepEqual(taken, { type: "private", extractable: false, taken: [null, null] });

      // The cookie is still there, and is worth nothing.
      await page.evaluate(() => new Promise((resolve, reject) => {
        const gone = indexedDB.deleteDatabase("vilicus");
        gone.addEventListener("success", resolve);
        gone.addEventListener("error", reject);
      }));
      assert.notEqual(await session(), undefined);
      await page.reload();
      await title("device.not_paired").waitFor();
      await page.getByText(text("device.not_paired.explanation")).waitFor();
      assert.equal(await page.getByRole("button").count(), 0);
      await addPairing();
      const device = await pair(member);
      await signIn();

      // The Core removes a device with its sessions.
      await answered({ remove_device: { member, device } });
      await page.reload();
      await title("session.signed_out").waitFor();
      await button("action.sign_in").click();
      await title("device.not_paired").waitFor();
      assert.deepEqual(faults, []);
    });

    test("Story 7.7: a browser that keeps nothing says so", async () => {
      await page.addInitScript(() => {
        IDBFactory.prototype.open = () => {
          throw new DOMException("no", "SecurityError");
        };
      });
      await page.goto(`${ORIGIN}/`);
      await title("device.no_storage").waitFor();
      assert.equal(await page.getByRole("button").count(), 0);
    });

    test("Story 7.7, AC8: nobody signs in on the device of another member", async () => {
      await open();
      await addPasskey();
      await pair(newMember());
      await button("action.sign_in").click();
      await title("sign_in.failed").waitFor();
      await says("error.device.other_member");
      assert.equal(await session(), undefined);
    });

    test("Story 7.7, AC4: a stolen cookie is worth nothing, and its member notices nothing", async () => {
      await open();
      await enrol();
      await signIn();
      const cookie = await session();
      const thief = await launched.newContext();
      try {
        await thief.addCookies([cookie]);
        const other = await thief.newPage();
        await open(other);
        const path = routes.session.path;
        const plain = await other.evaluate(async (path) => {
          const answer = await fetch(path);
          return { status: answer.status, body: await answer.json() };
        }, path);
        assert.deepEqual(codeOf(plain), [403, "request.unsigned"]);
        // With a device of their own, and even the id of the session, which is no secret.
        await pair(newMember(), other);
        const id = await page.evaluate(async () => {
          const opening = indexedDB.open("vilicus");
          await new Promise((resolve) => opening.addEventListener("success", resolve));
          const asked = opening.result.transaction("kept").objectStore("kept").get("session");
          await new Promise((resolve) => asked.addEventListener("success", resolve));
          opening.result.close();
          return asked.result.id;
        });
        assert.notEqual(id, cookie.value);
        await other.evaluate((id) => globalThis.pairing.open(id), id);
        assert.deepEqual(codeOf(await read(other)), [403, "request.refused"]);
      } finally {
        await thief.close();
      }
      await page.reload();
      await title("member.locked").waitFor();
    });

    test("Story 7.7, AC2: requests at once from several tabs arrive in the order of their counters", async () => {
      await open();
      await enrol();
      await signIn();
      const tab = await context.newPage();
      await tab.goto(`${ORIGIN}/`);
      await tab.getByRole("heading", { level: 1, name: text("member.locked"), exact: true }).waitFor();
      await addPairing(tab);
      const many = (where) =>
        where.evaluate(async (path) => {
          // Few at once: on a busy host the last of forty waits for its turn for longer than a tab does.
          const statuses = [];
          for (let round = 0; round < 4; round += 1) {
            const asked = Array.from({ length: 5 }, () => globalThis.pairing.read(path));
            statuses.push(...(await Promise.all(asked)).map(({ status }) => status));
          }
          return statuses;
        }, routes.session.path);
      const statuses = (await Promise.all([many(page), many(tab)])).flat();
      assert.deepEqual(statuses, Array(40).fill(200));

      // The control: out of that order, the one that comes late is refused.
      const outOfOrder = await page.evaluate(async (path) => {
        const [first, second] = [await globalThis.pairing.sign(path), await globalThis.pairing.sign(path)];
        const answers = [];
        for (const headers of [second, first]) {
          const answer = await fetch(path, { headers });
          answers.push({ status: answer.status, body: await answer.json() });
        }
        return answers;
      }, routes.session.path);
      assert.equal(outOfOrder[0].status, 200);
      assert.equal(codeOf(outOfOrder[1])[1], "request.replayed");
      assert.equal((await read()).status, 200, "a refused request moves no counter");
    });

    test("Story 7.7: a browser whose counter went back is told, and signs in again", async () => {
      await open();
      await enrol();
      await signIn();
      await keepCounter(1000);
      assert.equal((await read()).status, 200);
      await keepCounter(0);
      await page.reload();
      await title("session.lost").waitFor();
      await page.getByText(text("error.request.replayed")).waitFor();
      await signIn();
      assert.deepEqual(faults, []);
    });

    test("Story 7.7: a login begins the counter again, whatever a script of the page did to it", async () => {
      await open();
      await enrol();
      await signIn();
      await keepCounter(2n ** 64n - 2n);
      assert.equal((await read()).status, 200, "the last counter there is");
      await page.reload();
      await title("member.locked").waitFor({ state: "hidden" });
      await context.clearCookies();
      await page.reload();
      await button("action.sign_in").waitFor();
      await signIn();
      await addPairing();
      assert.equal((await read()).status, 200);
      await page.reload();
      await title("member.locked").waitFor();
    });

    test("Story 7.7: a login waits for its turn, and a tab that waits too long says so", async () => {
      await open();
      await enrol();
      const holding = async () => {
        const tab = await context.newPage();
        await tab.goto(`${ORIGIN}/`);
        await addPairing(tab);
        await tab.evaluate(() => globalThis.pairing.hold());
        // Firefox asks for no passkey in a tab that nobody sees.
        await page.bringToFront();
        return tab;
      };
      let tab = await holding();
      const nonce = page.waitForResponse((answer) => answer.url().startsWith(ORIGIN + routes.deviceNonce.path));
      await button("action.sign_in").click();
      await (await nonce).finished();
      await pause(500);
      assert.equal(await session(), undefined);
      await tab.close();
      await title("member.locked").waitFor();

      tab = await holding();
      await page.reload();
      await title("device.busy").waitFor({ timeout: 60_000 });
      await tab.close();
      await button("action.again").click();
      await title("member.locked").waitFor();
      assert.deepEqual(faults, []);
    });

    test("Story 7.7: a store that does not answer, and a browser without locks, stop no page for good", async () => {
      await page.addInitScript(() => {
        IDBFactory.prototype.open = () => new EventTarget();
      });
      await page.goto(`${ORIGIN}/`);
      await title("device.busy").waitFor({ timeout: 60_000 });
      const old = await context.newPage();
      await old.addInitScript(() => Object.defineProperty(Navigator.prototype, "locks", { value: undefined }));
      await old.goto(`${ORIGIN}/`);
      await old.getByRole("heading", { level: 1, name: text("device.too_old"), exact: true }).waitFor();
      assert.equal(await old.getByRole("button").count(), 0);
    });

    test("Story 11.7, AC1: the instance admin names a private destination and removes it, each with a passkey", async () => {
      await loadWith(destinations);
      await open();
      await enrol();
      await signIn();
      const showDestinations = async () => {
        await page.evaluate(() => globalThis.showDestinations());
        await title("private.title").waitFor();
      };
      const field = (key) => page.getByRole("textbox", { name: text(key), exact: true });
      const fill = async (host, port, range) => {
        await field("private.host").fill(host);
        await field("private.port").fill(port);
        await field("private.range").fill(range);
      };
      const shows = (words) => page.locator("vilicus-foreign-text bdi").getByText(words, { exact: true });
      const entries = async (action) =>
        (await answered({ audited: {} })).filter((entry) => entry.startsWith(`${action} `)).length;

      // It is for nobody else, and what was typed stays.
      await showDestinations();
      await says("error.instance.admin_only");
      await fill("push.home.arpa", "8443", "10.0.0.0/24");
      await button("private.name_it").click();
      await says("error.instance.admin_only");
      await begin();
      await loadWith(destinations);
      await open();
      if (admin === undefined) {
        admin = newMember();
        await answered({ make_admin: { member: admin } });
      }
      await addPasskey(admin);
      await pair(admin);
      await signIn();
      await showDestinations();
      await page.getByText(text("private.none")).waitFor();
      for (const [host, port, range, error] of [
        ["10.0.0.10", "8443", "10.0.0.0/24", "host"],
        ["push.home.arpa", "http", "10.0.0.0/24", "port"],
        ["push.home.arpa", "65536", "10.0.0.0/24", "port"],
        ["push.home.arpa", "8443", "10.0.0.10/24", "range"],
        ["push.home.arpa", "8443", "203.0.113.0/24", "range"],
      ]) {
        await fill(host, port, range);
        await button("private.name_it").click();
        await says(`error.private_destination.${error}`);
        assert.equal(await field("private.range").inputValue(), range);
      }

      const names = await entries("instance.name_private_destination");
      await fill("push.home.arpa", "8443", "10.0.0.0/24");
      await button("private.name_it").click();
      await title("confirm.waiting").waitFor();
      await page.getByText(text("private.confirm.name")).waitFor();
      assert.equal(await page.getByText(text("private.confirm.replaces")).count(), 0);
      await shows("push.home.arpa").waitFor();
      await shows("10.0.0.0/24").waitFor();
      await page.getByText(textIn("en", "private.port.is", { port: "8443" })).waitFor();
      // Without the passkey, nothing is named.
      await button("private.back").click();
      await page.getByText(text("private.none")).waitFor();
      await fill("push.home.arpa", "8443", "10.0.0.0/24");
      await button("private.name_it").click();
      await button("action.confirm").click();
      await title("confirm.done").waitFor();
      await button("private.back").click();
      await page.getByRole("listitem").waitFor();
      await shows("push.home.arpa").waitFor();
      assert.equal(await entries("instance.name_private_destination"), names + 1);

      // The same server with another range: the one it has now is shown beside it, and is replaced.
      assert.equal(await page.getByText(text("private.confirm.replaces")).count(), 0);
      await fill("push.home.arpa", "8443", "10.0.0.7/32");
      await button("private.name_it").click();
      await page.getByText(text("private.confirm.replaces")).waitFor();
      await shows("10.0.0.7/32").waitFor();
      await shows("10.0.0.0/24").waitFor();
      await button("action.confirm").click();
      await title("confirm.done").waitFor();
      await button("private.back").click();
      await shows("10.0.0.7/32").waitFor();
      assert.equal(await shows("10.0.0.0/24").count(), 0);

      await button("private.remove").click();
      await title("confirm.waiting").waitFor();
      await page.getByText(text("private.confirm.remove")).waitFor();
      await shows("push.home.arpa").waitFor();
      await shows("10.0.0.7/32").waitFor();
      await button("action.confirm").click();
      await title("confirm.done").waitFor();
      await button("private.back").click();
      await page.getByText(text("private.none")).waitFor();
      assert.deepEqual(faults, []);
    });

    test("Story 11.6, AC1: the instance admin sets the audit sink and removes it, each with a passkey", async () => {
      const show = async () => {
        await page.evaluate(() => globalThis.showAuditSink());
        await title("sink.title").waitFor();
      };
      const url = "https://sink.example.org:8443/a-long-path";
      const field = () => page.getByRole("textbox", { name: text("sink.url"), exact: true });
      const shows = (words) => page.locator("vilicus-foreign-text bdi").getByText(words, { exact: true });
      const entries = async (action) =>
        (await answered({ audited: {} })).filter((entry) => entry.startsWith(`${action} `)).length;

      // It is for nobody else.
      await loadWith(auditSink);
      await open();
      await enrol();
      await signIn();
      await show();
      await says("error.instance.admin_only");
      await field().fill(url);
      await button("sink.set").click();
      await says("error.instance.admin_only");

      await begin();
      await loadWith(auditSink);
      await open();
      if (admin === undefined) {
        admin = newMember();
        await answered({ make_admin: { member: admin } });
      }
      await addPasskey(admin);
      await pair(admin);
      await signIn();
      await show();
      await page.getByText(text("sink.none")).waitFor();
      await page.getByText(text("sink.key")).waitFor();
      for (const wrong of ["", "http://sink.example.org/", "https://192.0.2.10/", "https://sink.example.org/?a"]) {
        await field().fill(wrong);
        await button("sink.set").click();
        await says("error.audit_sink.url");
        assert.equal(await field().inputValue(), wrong);
      }

      const set = await entries("instance.set_audit_sink");
      await field().fill(url);
      await button("sink.set").click();
      await title("confirm.waiting").waitFor();
      await page.getByText(text("sink.confirm.set")).waitFor();
      await shows(url).waitFor();
      // Without the passkey, nothing is set.
      await button("sink.back").click();
      await page.getByText(text("sink.none")).waitFor();
      await field().fill(url);
      await button("sink.set").click();
      await button("action.confirm").click();
      await title("confirm.done").waitFor();
      await button("sink.back").click();
      await shows("sink.example.org").waitFor();
      await page.getByText(textIn("en", "private.port.is", { port: "8443" })).waitFor();
      // The path is a password of a kind, and is not told again.
      assert.equal(await page.getByText("a-long-path").count(), 0);
      assert.equal(await entries("instance.set_audit_sink"), set + 1);

      await button("sink.remove").click();
      await title("confirm.waiting").waitFor();
      await page.getByText(text("sink.confirm.remove")).waitFor();
      await shows("sink.example.org").waitFor();
      await button("action.confirm").click();
      await title("confirm.done").waitFor();
      await button("sink.back").click();
      await page.getByText(text("sink.none")).waitFor();
      assert.deepEqual(faults, []);
    });

    test("Story 11.9: an adult sees that the clock jumped, compares it and acknowledges it, with no push", async () => {
      const DAY_MS = 24 * 60 * 60 * 1000;
      const ACTION = "clock.acknowledge_jump";
      const move = (by, days) => answered({ move_clock: { change: newMember(), by, millis: days * DAY_MS } });
      const notice = page.getByRole("heading", { level: 2, name: text("clock.title"), exact: true });
      const shows = (words) => page.locator("vilicus-clock-notice").getByText(words, { exact: false }).waitFor();
      const entries = async () => (await answered({ audited: {} })).filter((entry) => entry.startsWith(`${ACTION} `));
      await open();
      const own = await enrol();
      await signIn();
      assert.equal(await notice.count(), 0);
      const before = (await entries()).length;

      // The page that is open learns of it, without a push and without its member.
      await move(own, 3);
      await notice.waitFor();
      await shows(text("clock.cause.clock_jump.ahead"));
      await shows(textIn("en", "clock.days", { days: 3 }));
      await shows(text("clock.held.adult_veto"));
      await shows(text("clock.own"));
      await shows(text("clock.compare"));
      await shows(text("clock.differ"));
      await button("clock.check").click();
      await title("confirm.waiting").waitFor();
      await shows(text("clock.confirm.own"));

      // It moves again before they confirm: they said that another time is right.
      await move(newMember(), -3);
      await button("action.confirm").click();
      await says("error.step_up.failed");
      await button("sink.back").click();
      await notice.waitFor();
      await shows(text("clock.restored"));
      assert.equal(await page.getByText(text("clock.differ")).count(), 0);
      await button("clock.check").click();
      await button("action.confirm").click();
      await title("confirm.done").waitFor();
      await button("sink.back").click();
      await notice.waitFor({ state: "detached" });
      const [failed, done, ...more] = (await entries()).slice(before);
      assert.match(failed, /Failed/);
      assert.equal(done, `${ACTION} Done`);
      assert.deepEqual(more, []);

      // It is there as soon as the client is opened, and takes the place of a confirmation that is done. The clock is
      // right again for the tests after this one.
      for (const days of [1, -1]) {
        await move(newMember(), days);
        if (days === 1) {
          await page.reload();
        }
        await notice.waitFor();
        await shows(text(days === 1 ? "clock.cause.clock_jump.ahead" : "clock.cause.clock_jump"));
        await button("clock.check").click();
        await button("action.confirm").click();
        await title("confirm.done").waitFor();
      }
      assert.deepEqual(faults, []);
    });

    /** The link to the alerts, which says how many are new. */
    const count = (words, where = page) =>
      where.locator("vilicus-alert-count").getByRole("link", { name: words, exact: true }).waitFor();
    const newOnes = (all) => textIn("en", "alerts.unseen.security", { all });
    /** What was raised just before this member came may be for them too: they saw all of it. */
    const seesWhatThereIs = async () => {
      await page.goto(`${ORIGIN}/alerts`);
      await page.getByText(text("alerts.own"), { exact: true }).waitFor();
      const all = button("alerts.mark_all").or(button("alerts.mark"));
      if ((await all.count()) > 0) {
        await all.first().click();
      }
      await count(text("alerts.list.title"));
      await page.goto(`${ORIGIN}/`);
    };
    const seen = (alert) => alert.getByText(text("alerts.seen"), { exact: true }).waitFor();
    const alertOf = (kind) => page.getByRole("listitem").filter({ has: page.getByRole("heading", { level: 2, name: text(`alert.${kind}`), exact: true }) });

    test("Story 9.16: a locked member is told of an alert without a push, reads what happened and marks it as seen", async () => {
      const host = `please-call-the-bank-${newMember()}.example`;
      await open();
      await enrol();
      await signIn();
      await seesWhatThereIs();
      const other = await context.newPage();
      await other.goto(`${ORIGIN}/`);
      await count(text("alerts.list.title"), other);

      // Both pages learn of it by themselves. The alert to the instance admin is not counted here.
      await answered({ raise_alerts: { host } });
      await count(newOnes(1));
      await count(newOnes(1), other);
      await page.locator("vilicus-alert-count").getByRole("link").click();
      await title("alerts.list.title").waitFor();
      assert.equal(new URL(page.url()).pathname, "/alerts");
      const alert = alertOf("adults.audit_sink_set").filter({ hasText: host });
      await alert.waitFor();
      assert.equal(await page.getByRole("listitem").getByText(text("alerts.new"), { exact: true }).count(), 1);
      await alert.getByText(text("alert.adults.audit_sink_set.do"), { exact: true }).waitFor();
      await alert.locator("vilicus-foreign-text bdi").getByText(host, { exact: true }).waitFor();
      await page.getByText(text("alerts.own"), { exact: true }).waitFor();
      // It leads a member nowhere that is not theirs, and nowhere outside.
      assert.equal(await alert.getByRole("link").count(), 0);

      await alert.getByRole("button", { name: text("alerts.mark"), exact: true }).click();
      await seen(alert);
      await count(text("alerts.list.title"));
      await count(text("alerts.list.title"), other);
      await page.reload();
      await seen(alert);
      assert.equal(await alert.getByRole("button").count(), 0);

      // It happens again, and is new again, without a reload.
      await answered({ raise_alerts: { host } });
      await count(newOnes(1));
      await alert.getByText(textIn("en", "alerts.times", { times: 2 })).waitFor();
      await alert.getByRole("button", { name: text("alerts.mark"), exact: true }).waitFor();

      // The page that is not there says so too.
      await page.goto(`${ORIGIN}/nowhere`);
      await title("page.not_found").waitFor();
      await count(newOnes(1));
      assert.deepEqual(faults, []);
    });

    test("Story 9.16: to mark the alert of a clock jump as seen does not acknowledge the jump", async () => {
      const DAY_MS = 24 * 60 * 60 * 1000;
      const move = (days) => answered({ move_clock: { change: newMember(), by: newMember(), millis: days * DAY_MS } });
      const notice = page.getByRole("heading", { level: 2, name: text("clock.title"), exact: true });
      const acknowledge = async () => {
        await button("clock.check").click();
        await button("action.confirm").click();
        await title("confirm.done").waitFor();
      };
      await open();
      await enrol();
      await signIn();
      await seesWhatThereIs();
      await move(1);
      await notice.waitFor();
      await count(newOnes(1));
      await page.goto(`${ORIGIN}/alerts`);
      const jump = alertOf("adults.security_delays_suspended");
      await jump.getByRole("button", { name: text("alerts.mark"), exact: true }).click();
      await seen(jump);
      await count(text("alerts.list.title"));
      await page.reload();
      await notice.waitFor();

      // Who did acknowledge it is an alert too. The clock is right again for the tests after this one.
      await acknowledge();
      await page.goto(`${ORIGIN}/alerts`);
      const acknowledged = alertOf("adults.suspension_acknowledged");
      await acknowledged.getByText(textIn("en", "audit.by", { who: text("audit.by.you") }), { exact: true }).waitFor();
      await move(-1);
      await notice.waitFor();
      await acknowledge();
      assert.deepEqual(faults, []);
    });

    test("Story 9.16: the instance admin has their own alerts, and not those of the adults", async () => {
      await open();
      if (admin === undefined) {
        admin = newMember();
        await answered({ make_admin: { member: admin } });
      }
      await addPasskey(admin);
      await pair(admin);
      await signIn();
      await answered({ raise_alerts: { host: "sink.example.org" } });
      await page.goto(`${ORIGIN}/alerts`);
      await alertOf("administrator.egress_proxy_away").waitFor();
      assert.equal(await alertOf("adults.audit_sink_set").count(), 0, "there are adults");
      assert.deepEqual(faults, []);
    });

    test("Story 10.9: a member stops everything from a session of their own, and resumes with their passkey", async () => {
      const notice = page.getByRole("heading", { level: 2, name: text("stop.title"), exact: true });
      const entries = async () => (await answered({ audited: {} })).filter((entry) => entry.startsWith("kill_switch."));
      await open();
      await enrol();
      await signIn();
      const before = (await entries()).length;
      assert.equal(await notice.count(), 0);

      // One question in the page, which changes nothing by itself.
      await button("stop.open").click();
      await page.getByText(text("stop.what"), { exact: true }).waitFor();
      await button("stop.keep").click();
      await button("stop.open").waitFor();
      assert.equal((await entries()).length, before);
      await button("stop.open").click();
      await button("stop.now").click();
      await page.locator("vilicus-kill-switch-notice").getByText(text("stopped.explanation"), { exact: true }).waitFor();
      await button("stop.open").waitFor({ state: "detached" });
      assert.equal(await notice.count(), 1);

      // It is on each page, and after the client was opened again.
      await page.reload();
      await notice.waitFor();
      await button("stopped.resume").click();
      await title("confirm.waiting").waitFor();
      await page.getByText(text("stopped.confirm"), { exact: true }).waitFor();
      // What the page says of each end is what holds for the household.
      const words = (key) => page.getByText(text(key), { exact: true }).waitFor();
      const refused = { code: "step_up.failed", message_key: "error.step_up.failed", retry_class: "not_retryable" };
      const refuse = (route) => route.fulfill({ status: 403, contentType: "application/json", body: JSON.stringify(refused) });
      await page.route(`**${routes.stepUp.path}`, refuse);
      await button("action.confirm").click();
      await title("confirm.not_done").waitFor();
      await words("stopped.still");
      await page.unroute(`**${routes.stepUp.path}`, refuse);
      await button("sink.back").click();
      await button("stopped.resume").click();
      await button("action.confirm").click();
      await title("confirm.done").waitFor();
      await words("stopped.resumed");
      await notice.waitFor({ state: "detached" });
      await button("sink.back").click();
      await button("stop.open").waitFor();
      assert.deepEqual((await entries()).slice(before), ["kill_switch.trigger Done", "kill_switch.resume Done"]);

      // It waits for nothing that this browser sends, and the Core takes what is sent after it.
      await page.evaluate(
        () =>
          new Promise((granted) => {
            void navigator.locks.request("vilicus-session", () => {
              granted();
              return new Promise((resolve) => (globalThis.release = resolve));
            });
          }),
      );
      await button("stop.open").click();
      await button("stop.now").click();
      await page.getByText(text("stop.done"), { exact: true }).waitFor();
      await page.evaluate(() => globalThis.release());
      await notice.waitFor();
      await button("stop.open").waitFor({ state: "detached" });

      // While a passkey is due the page says what was done here, and what the Core says once it tells again.
      await answered({ end_proofs: {} });
      await page.reload();
      await title("session.unproven").waitFor();
      await button("stop.open").click();
      await button("stop.now").click();
      await page.getByText(text("stop.done"), { exact: true }).waitFor();
      const lifted = (route) => route.fulfill({ contentType: "application/json", body: "{}" });
      const status = `**${routes.killSwitch.path}?${byItself}`;
      await page.route(status, lifted);
      await button("action.prove").click();
      await title("member.locked").waitFor();
      await button("stop.open").waitFor();
      assert.equal(await page.getByText(text("stop.done"), { exact: true }).count(), 0);
      await page.unroute(status, lifted);
      await page.reload();
      await notice.waitFor();

      // The browsers after this one have the same instance.
      await button("stopped.resume").click();
      await button("action.confirm").click();
      await title("confirm.done").waitFor();
      await notice.waitFor({ state: "detached" });
      assert.deepEqual(faults, []);
    });

    test("Story 11.9: the pages of the way back and of the check have no clock notice, and ask the instance nothing", async () => {
      const DAY_MS = 24 * 60 * 60 * 1000;
      const move = (days) => answered({ move_clock: { change: newMember(), by: newMember(), millis: days * DAY_MS } });
      const noticeOf = (where) => where.locator("vilicus-clock-notice");
      const jumped = (where) => noticeOf(where).getByRole("heading", { level: 2, name: text("clock.title"), exact: true });
      const asked = [];
      page.on("request", (request) => {
        const { pathname } = new URL(request.url());
        if (pathname.startsWith("/api/")) {
          asked.push(pathname);
        }
      });
      await open();
      await enrol();
      await signIn();
      const other = await context.newPage();
      await other.goto(`${ORIGIN}/`);
      await move(1);
      await jumped(page).waitFor();
      await jumped(other).waitFor();
      // As the buttons of the browser lead there, without a load.
      const goTo = (path) =>
        page.evaluate((path) => {
          history.pushState(null, "", path);
          dispatchEvent(new PopStateEvent("popstate"));
        }, path);

      // What the page was about to read as it was left is not read any more: the readings of each tab are in the queue,
      // behind the lock that is held here. It is granted once what the pages read before is read.
      await page.evaluate(
        () =>
          new Promise((granted) => {
            void navigator.locks.request("vilicus-session", () => {
              granted();
              return new Promise((resolve) => (globalThis.release = resolve));
            });
          }),
      );
      await move(1);
      const waiting = () =>
        page.evaluate(async () => {
          const { held, pending } = await navigator.locks.query();
          return [...held, ...pending].filter(({ name }) => name === "vilicus-session").length;
        });
      await until("the readings of both tabs", async () => (await waiting()) >= 1 + 2 * BY_ITSELF.length);
      await goTo("/check");
      await title("check.title").waitFor();
      asked.length = 0;
      await page.evaluate(() => globalThis.release());
      await noticeOf(other).getByText(textIn("en", "clock.days", { days: 2 }), { exact: false }).waitFor();
      await until("the end of the queue", async () => (await waiting()) === 0);
      assert.deepEqual(asked, []);
      await move(-1);
      await page.goto(`${ORIGIN}/`);
      await jumped(page).waitFor();

      for (const [path, name, days, told] of [
        ["/admin-recovery", "recovery.title", -1, "clock.restored"],
        ["/check", "check.title", 1, "clock.cause.clock_jump.ahead"],
      ]) {
        await goTo(path);
        await title(name).waitFor();
        assert.equal(await noticeOf(page).count(), 0);
        await until("the stream of another page", () => requests.streams().every((where) => where !== page));
        asked.length = 0;
        await move(days);
        await noticeOf(other).getByText(text(told)).waitFor();
        assert.equal(await noticeOf(page).count(), 0);
        assert.deepEqual(asked, []);

        await page.reload();
        await title(name).waitFor();
        assert.equal(await noticeOf(page).count(), 0);
        assert.deepEqual(asked, []);
        await page.goto(`${ORIGIN}/`);
        await jumped(page).waitFor();
      }

      // The clock is right again for the tests after this one. Firefox asks for a passkey in the page in front alone.
      await other.close();
      await page.bringToFront();
      await move(-1);
      await noticeOf(page).getByText(text("clock.restored")).waitFor();
      await button("clock.check").click();
      await button("action.confirm").click();
      await title("confirm.done").waitFor();
      assert.deepEqual(faults, []);
    });

    test("Story 7.7: what became of a request whose answer was lost is told as it is", async () => {
      await loadWith(confirming);
      await open();
      await enrol();
      const secret = await signIn();
      const executed = () => answered({ executed: {} });
      const before = (await executed()).length;
      const cases = [
        { [routes.stepUp.path]: "twice" },
        { [routes.stepUp.path]: "lost" },
        { [routes.stepUp.path]: "twice", [routes.sessionId.path]: "twice" },
      ];
      for (const spoiled of cases) {
        const asked = await answered({ begin_step_up: { session: secret, text: "once" } });
        await page.reload();
        await title("member.locked").waitFor();
        await page.evaluate((asked) => globalThis.showPrompt(asked), asked);
        await spoil(spoiled);
        await button("action.confirm").click();
        await title("confirm.done").waitFor();
        assert.deepEqual(await stillSpoiled(), []);
      }
      assert.deepEqual((await executed()).slice(before), cases.map(() => "once"));

      for (const how of ["twice", "lost"]) {
        await answered({ end_proofs: {} });
        await page.reload();
        await title("session.unproven").waitFor();
        await spoil({ [routes.prove.path]: how });
        await button("action.prove").click();
        await title("member.locked").waitFor();
        assert.deepEqual(await stillSpoiled(), []);
      }
      // The id that was asked for is lost as well: the next request asks again.
      await answered({ end_proofs: {} });
      await page.reload();
      await title("session.unproven").waitFor();
      await spoil({ [routes.prove.path]: "lost", [routes.sessionId.path]: "lost" });
      await button("action.prove").click();
      await title("session.unproven").waitFor({ state: "hidden" });
      assert.deepEqual(await stillSpoiled(), []);
      await page.reload();
      await title("member.locked").waitFor();
      assert.deepEqual(faults, []);
    });

    test("Story 7.7: nothing is said of a confirmation that the Core does not know", async () => {
      await loadWith(confirming);
      await open();
      await enrol();
      const asked = await answered({ begin_step_up: { session: await signIn(), text: "unknown" } });
      // Whatever became of the first, the second answer is about a request that nobody remembers.
      const request_id = Buffer.from(randomBytes(16)).toString("base64url");
      await page.evaluate((asked) => globalThis.showPrompt(asked), { ...asked, request_id });
      await spoil({ [routes.stepUp.path]: "lost" });
      await button("action.confirm").click();
      await title("confirm.in_doubt").waitFor();
      assert.deepEqual(await stillSpoiled(), []);
    });

    test("Story 7.7: right after each passkey the browser uses the new id of its session, and a copy gets none", async () => {
      await loadWith(confirming);
      await open();
      await enrol();
      const secret = await signIn();
      const prove = async () => {
        await answered({ end_proofs: {} });
        await page.reload();
        await addPairing();
        await title("session.unproven").waitFor();
        return async () => {
          await button("action.prove").click();
          await title("member.locked").waitFor();
        };
      };
      const stepUp = async () => {
        const asked = await answered({ begin_step_up: { session: secret, text: "new id" } });
        await page.evaluate((asked) => globalThis.showPrompt(asked), asked);
        return async () => {
          await button("action.confirm").click();
          await title("confirm.done").waitFor();
        };
      };
      for (const begin of [prove, stepUp]) {
        const confirm = await begin();
        await keepCounter(1000);
        const before = await kept();
        await confirm();
        if (begin === prove) {
          await settled();
        }
        const after = await kept();
        assert.notEqual(after.id, before.id);
        const counter = Number(after.counter);
        assert.ok(counter > 0 && counter < 1000, "the counter begins again, and the new id is used");
        // The copy has what the browser kept before.
        await page.evaluate((id) => globalThis.pairing.open(id), before.id);
        await keepCounter(2000);
        assert.deepEqual(codeOf(await read(page, routes.sessionId.path)), [403, "request.refused"]);
        await page.evaluate((id) => globalThis.pairing.open(id), after.id);
        await keepCounter(after.counter);
        assert.equal((await read()).status, 200, "the browser goes on");
      }

      // That use is lost, or the id it asks for first: the member is told what they did, and the next request goes on.
      for (const path of [routes.session.path, routes.sessionId.path]) {
        for (const begin of [prove, stepUp]) {
          const confirm = await begin();
          await spoil({ [path]: "lost" });
          await confirm();
          assert.deepEqual(await stillSpoiled(), []);
          await page.reload();
          await addPairing();
          await title("member.locked").waitFor();
        }
      }
      assert.deepEqual(faults, []);
    });

    test("Story 7.7: a connection that is cut has nobody told what is not so", async () => {
      const proxy = await cuttingProxy();
      try {
        await begin(proxy.options);
        await loadWith(confirming);
        await open();
        await enrol();
        const secret = await signIn();
        const before = (await answered({ executed: {} })).length;
        const asked = await answered({ begin_step_up: { session: secret, text: "cut" } });
        await page.evaluate((asked) => globalThis.showPrompt(asked), asked);
        await page.exposeFunction("cutNext", proxy.cutNext);
        await page.evaluate((path) => {
          const real = globalThis.fetch;
          globalThis.fetch = async (asked, options) => {
            if (asked === path) {
              globalThis.fetch = real;
              await globalThis.cutNext();
            }
            return real(asked, options);
          };
        }, routes.stepUp.path);
        // So that there is a connection to use again.
        assert.equal((await read()).status, 200);
        await button("action.confirm").click();
        await title("confirm.done").waitFor();
        assert.equal(proxy.cuts(), 1);
        assert.deepEqual((await answered({ executed: {} })).slice(before), ["cut"]);
      } finally {
        proxy.close();
      }
    });

    test("Story 7.7, AC6: a member shows now and then that it is still them, and the session goes on", async () => {
      await open();
      await enrol();
      const cookie = await signIn();
      await answered({ end_proofs: {} });
      await page.reload();
      await title("session.unproven").waitFor();
      await held.verifies(false);
      await button("action.prove").click();
      await page.getByText(text("passkey.not_given")).waitFor();
      await title("session.unproven").waitFor();
      await held.verifies(true);
      await button("action.prove").click();
      await title("member.locked").waitFor();
      assert.equal((await session()).value, cookie);
      await page.reload();
      await title("member.locked").waitFor();
      assert.deepEqual(faults, []);
    });

    test("Story 7.8, AC1 and AC2: the tabs of a browser share one stream, and read again what changed", async () => {
      await open();
      const member = await enrol();
      const { sent, streams } = requests;
      await signIn();
      const other = await context.newPage();
      await other.goto(`${ORIGIN}/`);
      await other.getByRole("heading", { level: 1, name: text("member.locked"), exact: true }).waitFor();
      sent.length = 0;
      for (const where of [page, other]) {
        await addModule("changing", changing, where);
      }
      const announce = (id, reader) => answered({ announce: { id, reader } });
      const [ofAnother, own] = [newMember(), newMember()];
      await until("both listen", async () => (await heardIn(page)).length > 0 && (await heardIn(other)).length > 0);
      await announce(ofAnother, newMember());
      await announce(own, member);
      for (const where of [page, other]) {
        await until("the notice", hasHeard(where, own));
        const heard = await heardIn(where);
        assert.deepEqual(heard.at(-1), { changed: { everything: false, records: [{ id: own, version: "1" }] }, read: "answered" });
        assert.ok(!JSON.stringify(heard).includes(ofAnother));
      }
      assert.deepEqual(streams(), [page]);
      // Nobody did anything: no request says that the member was there.
      assert.ok(sent.length > 0 && sent.every((path) => BY_ITSELF.includes(path)), String(sent));

      // The tab with the stream is hidden, or closed, and another takes its place.
      const isOf = (where) => () => streams().length === 1 && streams()[0] === where;
      await show(page, false);
      await until("a stream of the other tab", isOf(other));
      await show(page, true);
      await other.close();
      await until("a stream of the first tab", isOf(page));
      const next = newMember();
      await until("a notice of it", async () => {
        await announce(next, member);
        return hasHeard(page, next)();
      });
      assert.deepEqual(streams(), [page]);
    });

    test("Story 7.8, AC3: a page that nobody sees has no stream, and reads everything once it is seen", async () => {
      await open();
      await enrol();
      const { streams } = requests;
      await signIn();
      await show(page, false);
      await until("no stream", () => streams().length === 0);
      await show(page, true);
      await settled();
    });

    test("Story 7.8: the end of a session ends its stream, and every tab says so", async () => {
      await open();
      await enrol();
      const { streams } = requests;
      await signIn();
      const other = await context.newPage();
      await other.goto(`${ORIGIN}/`);
      const saysThere = (key) => other.getByRole("heading", { level: 1, name: text(key), exact: true }).waitFor();
      await saysThere("member.locked");
      await answered({ end_proofs: {} });
      await title("session.unproven").waitFor();
      await saysThere("session.unproven");
      assert.equal(streams().length, 0);
      await page.bringToFront();
      await button("action.prove").click();
      await title("member.locked").waitFor();
      await until("a stream of the same session", () => streams().length === 1);
      await show(other, false);
      await show(other, true);
      await saysThere("member.locked");
      await button("action.sign_out").click();
      await title("session.signed_out").waitFor();
      await saysThere("session.signed_out");
      await until("no stream", () => streams().length === 0);
      assert.deepEqual(faults, []);
    });

    test("Story 7.8, AC3: without a stream a page reads every 30 seconds, until there is one", async () => {
      await page.clock.install();
      await page.addInitScript(() => {
        Math.random = () => 0.5;
      });
      await open();
      await enrol();
      const { sent, streams } = requests;
      const stream = (url) => url.pathname === routes.changes.path;
      // One that something on the way holds back is none, as one that fails.
      let refusals = 0;
      await page.route(stream, (route) => {
        refusals += 1;
        return refusals % 2 === 0 ? route.abort() : route.fulfill({ contentType: "text/event-stream", body: ":\n\n" });
      });
      await button("action.sign_in").click();
      await title("member.locked").waitFor();
      const polls = () => sent.filter((path) => path === AGAIN).length;
      // The clock stands still while something is asked, however long this host takes for it.
      const isAsking = () =>
        page.evaluate(async () => {
          const { held, pending } = await navigator.locks.query();
          return [...held, ...pending].some(({ name }) => name === "vilicus-session");
        });
      const passUntil = (what, isSo) =>
        until(what, async () => {
          if (!isSo() && streams().length === 0 && !(await isAsking())) {
            await page.clock.runFor(500);
          }
          return isSo();
        });
      // How long each wait is, `web/test/changes.test.mjs` says: here the store and the keys of the browser take a time
      // of their own, which its clock does not know.
      await passUntil("some readings", () => polls() >= 3);
      assert.ok(refusals >= 3, "it tries a stream before each");
      await page.unroute(stream);
      await passUntil("a stream", requests.isSettled);
      const count = polls();
      // Less than the time after which it is lost.
      await page.clock.runFor(45_000);
      await pause(200);
      assert.equal(polls(), count);
    });

    test("Story 7.8: a stream without a head, and an id that does not come, hold nobody up for long", async () => {
      await page.clock.install();
      await open();
      await enrol();
      const isStream = (url) => url.pathname === routes.changes.path;
      let openings = 0;
      // Nothing answers it, as behind a proxy that keeps the answer until it ends.
      await page.route(isStream, () => {
        openings += 1;
      });
      await button("action.sign_in").click();
      await title("member.locked").waitFor();
      await until("an opening", () => openings === 1);
      let isOver = false;
      const reading = read().then((answer) => {
        isOver = true;
        return answer;
      });
      await page.clock.runFor(4000);
      assert.equal(isOver, false, "it waits for its turn");
      await page.clock.runFor(1000);
      assert.equal((await reading).status, 200);
      await page.unroute(isStream);

      // The reading that uses the new id of the session has no answer.
      await answered({ end_proofs: {} });
      await page.reload();
      await title("session.unproven").waitFor();
      let readings = 0;
      const isReading = (url) => url.pathname === routes.session.path;
      await page.route(isReading, () => {
        readings += 1;
      });
      await button("action.prove").click();
      await until("the reading", () => readings === 1);
      await page.clock.runFor(10_000);
      await title("member.locked").waitFor();
    });

    test("Story 7.8: what a page reads by itself takes nothing from the screen that is still so", async () => {
      await open();
      const member = await enrol();
      await signIn();
      const { sent, streams } = requests;
      const isReading = (url) => url.pathname === routes.session.path;
      const readings = () => sent.filter((path) => path === AGAIN).length;
      // It has no answer.
      const before = readings();
      let lost = 0;
      page.on("requestfailed", (request) => {
        lost += Number(isReading(new URL(request.url())));
      });
      await page.route(isReading, (route) => route.abort());
      await answered({ change_rights: { member } });
      await until("a reading that fails", () => readings() === before + 1 && lost === 1);
      await page.unroute(isReading);
      const shown = () => page.evaluate(() => document.querySelector("vilicus-shell").updateComplete);
      await shown();
      assert.equal(await title("member.locked").count(), 1);

      // Its answer is from before the member signed out, and is read after that.
      await page.evaluate((again) => {
        const real = globalThis.fetch;
        globalThis.fetch = async (path, options) => {
          const answer = await real(path, options);
          if (path === again) {
            const json = answer.json.bind(answer);
            answer.json = async () => {
              globalThis.isWaiting = true;
              await new Promise((resolve) => {
                globalThis.goOn = resolve;
              });
              return json();
            };
          }
          return answer;
        };
      }, AGAIN);
      await answered({ change_rights: { member } });
      await page.waitForFunction(() => globalThis.isWaiting);
      await button("action.sign_out").click();
      await title("session.signed_out").waitFor();
      await page.evaluate(async () => {
        globalThis.goOn();
        // After whatever the answer had wait for it.
        await new Promise((resolve) => setTimeout(resolve, 100));
        await document.querySelector("vilicus-shell").updateComplete;
      });
      assert.equal(await title("session.signed_out").count(), 1);
      assert.equal(streams().length, 0);
    });

    test("what the browser signs is recorded", async () => {
      await open();
      const own = {
        challenge: randomBytes(32).toString("hex"),
        rp_id: NAME,
        user_handle: randomBytes(32).toString("hex"),
        held: [],
        algorithms: [-7, -257],
      };
      const { credential_id, ...made } = await make(page, own);
      const challenge = randomBytes(32).toString("hex");
      const used = await use(page, challenge);
      assert.equal(used.user_handle, own.user_handle);
      ceremonies.push({
        title: `${browser.name} ${browser.version}`,
        registration: { challenge: own.challenge, credential_id, ...made },
        authentication: { challenge, ...used },
      });
    });
  });
}
