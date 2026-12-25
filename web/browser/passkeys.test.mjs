// Stories 7.6 and 7.7 in real browsers, with virtual authenticators (web/browser/run.sh): the shipped Gateway before a
// Core of the testbed, which enrols the members and pairs their browsers, as no route of the product does.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";
import net from "node:net";
import { after, before, beforeEach, describe, test } from "node:test";
import { setTimeout as pause } from "node:timers/promises";

import { bundle } from "../build.mjs";
import { routes } from "../src/api/client-api.generated.ts";
import { textIn } from "../src/text.ts";
import { authenticators } from "./authenticator.mjs";
import { BROWSERS, launchForPasskeys } from "./browsers.mjs";
import { witness } from "./server.mjs";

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

let confirming;
let destinations;
/** The instance admin, once there is one: each browser has a passkey of theirs. */
let admin;
let pairing;
let elsewhere;
before(async () => {
  confirming = await moduleOf("confirming");
  destinations = await moduleOf("destinations");
  pairing = await moduleOf("pairing");
  elsewhere = await witness(9444, { "/": { type: "text/html", body: "<title>another origin</title>" } });
});
after(() => {
  const file = { rp_id: NAME, origin: ORIGIN, cases: ceremonies };
  writeFileSync("/tmp/shots/browsers.json", `${JSON.stringify(file, null, 1)}\n`);
  // The server would keep the process.
  setTimeout(() => process.exit(), 1000).unref();
});

for (const browser of BROWSERS) {
  describe(browser.name, () => {
    let launched;
    let context;
    let page;
    let held;
    let faults;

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

    async function addPairing(where = page) {
      const path = "/assets/pairing.js";
      await where.route(`**${path}`, (route) => route.fulfill({ contentType: "text/javascript", body: pairing }));
      await where.evaluate((path) => import(path).then(() => null), path);
    }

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
      await title("session.signed_in").waitFor();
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
      await page.reload();
      await title("session.signed_in").waitFor();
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
      await page.route(/\/assets\/client-.*\.js$/, (route) =>
        route.fulfill({ contentType: "text/javascript", body: confirming }),
      );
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
      await title("session.signed_in").waitFor();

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
        [async () => done, "error.step_up.used"],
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
      for (const [asked, explanation] of cases) {
        await show(await asked());
        await confirm();
        await title("confirm.not_done").waitFor();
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
      await title("session.signed_in").waitFor();
    });

    test("Story 7.7, AC1 and AC5: the key stays in the browser, and a browser without it says what to do", async () => {
      await open();
      const member = await enrol();
      await signIn();
      const taken = await page.evaluate(async () => {
        const opening = indexedDB.open("vilicus");
        await new Promise((resolve) => opening.addEventListener("success", resolve));
        const asked = opening.result.transaction("kept").objectStore("kept").get("device");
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
      await answered({ remove_device: { device } });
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
      await title("session.signed_in").waitFor();
    });

    test("Story 7.7, AC2: requests at once from several tabs arrive in the order of their counters", async () => {
      await open();
      await enrol();
      await signIn();
      const tab = await context.newPage();
      await tab.goto(`${ORIGIN}/`);
      await tab.getByRole("heading", { level: 1, name: text("session.signed_in"), exact: true }).waitFor();
      await addPairing(tab);
      const many = (where) =>
        where.evaluate(async (path) => {
          const asked = Array.from({ length: 20 }, () => globalThis.pairing.read(path));
          return (await Promise.all(asked)).map(({ status }) => status);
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
      await title("session.signed_in").waitFor({ state: "hidden" });
      await context.clearCookies();
      await page.reload();
      await button("action.sign_in").waitFor();
      await signIn();
      await addPairing();
      assert.equal((await read()).status, 200);
      await page.reload();
      await title("session.signed_in").waitFor();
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
      await title("session.signed_in").waitFor();

      tab = await holding();
      await page.reload();
      await title("device.busy").waitFor({ timeout: 60_000 });
      await tab.close();
      await button("action.again").click();
      await title("session.signed_in").waitFor();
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
      await page.route(/\/assets\/client-.*\.js$/, (route) =>
        route.fulfill({ contentType: "text/javascript", body: destinations }),
      );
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
      await page.route(/\/assets\/client-.*\.js$/, (route) =>
        route.fulfill({ contentType: "text/javascript", body: destinations }),
      );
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

      await button("private.remove").click();
      await title("confirm.waiting").waitFor();
      await page.getByText(text("private.confirm.remove")).waitFor();
      await shows("push.home.arpa").waitFor();
      await button("action.confirm").click();
      await title("confirm.done").waitFor();
      await button("private.back").click();
      await page.getByText(text("private.none")).waitFor();
      assert.deepEqual(faults, []);
    });

    test("Story 7.7: what became of a request whose answer was lost is told as it is", async () => {
      await page.route(/\/assets\/client-.*\.js$/, (route) =>
        route.fulfill({ contentType: "text/javascript", body: confirming }),
      );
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
        await title("session.signed_in").waitFor();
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
        await title("session.signed_in").waitFor();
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
      await title("session.signed_in").waitFor();
      assert.deepEqual(faults, []);
    });

    test("Story 7.7: a connection that is cut has nobody told what is not so", async () => {
      const proxy = await cuttingProxy();
      try {
        await begin(proxy.options);
        await page.route(/\/assets\/client-.*\.js$/, (route) =>
          route.fulfill({ contentType: "text/javascript", body: confirming }),
        );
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
      await title("session.signed_in").waitFor();
      assert.equal((await session()).value, cookie);
      await page.reload();
      await title("session.signed_in").waitFor();
      assert.deepEqual(faults, []);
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
