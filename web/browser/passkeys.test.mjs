// Story 7.6 in real browsers, with virtual authenticators (web/browser/run.sh): the shipped Gateway before a Core of
// the testbed, which enrols the members, as no route of the product does.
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

let confirming;
let elsewhere;
before(async () => {
  const built = await bundle([{ in: "browser/confirming.ts", out: "confirming" }]);
  confirming = Buffer.from(built.outputFiles.find((file) => file.path.endsWith(".js")).contents).toString();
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

    beforeEach(async () => {
      await held?.unplug();
      await context?.close();
      context = await launched.newContext();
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
    });

    const title = (key) => page.getByRole("heading", { level: 1, name: text(key), exact: true });
    const button = (key) => page.getByRole("button", { name: text(key), exact: true });
    const says = (key) => page.getByRole("status").getByText(text(key), { exact: true }).waitFor();
    const session = async () => (await context.cookies()).find(({ name }) => name === COOKIE);

    async function open() {
      await page.goto(`${ORIGIN}/`);
      await title("session.signed_out").waitFor();
    }

    /** A member with a passkey in the authenticator. */
    async function enrol(member = newMember()) {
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
        state: await (await fetch(path)).json(),
      }), routes.session.path);
      assert.deepEqual(seen, { cookies: "", local: {}, session: {}, state: { member } });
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
      await button("action.sign_in").click();
      await title("sign_in.failed").waitFor();
      await says("passkey.not_given");
      await enrol();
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

      // One that was sent is done, and the member learns of it before the next is shown.
      let answer;
      const isSent = new Promise((resolve) => {
        void page.route(`**${routes.stepUp.path}`, async (route) => {
          await new Promise((go) => {
            answer = go;
            resolve();
          });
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
      await enrol(member);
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
