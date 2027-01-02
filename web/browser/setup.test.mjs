// Story 8.4 in a real browser, with a virtual authenticator (web/browser/run.sh): the whole way from the setup code to an
// instance that is set up, and Story 8.5: another recovery code, the way back with it, and Story 9.2: a first member whom root lets in. All of it goes through the
// shipped Gateway, before a Core of the testbed that plays root at the host. An instance is set up once, so each browser
// has a Gateway and a Core of its own.
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import net from "node:net";
import { after, afterEach, before, test } from "node:test";

import { routes } from "../src/api/client-api.generated.ts";
import { AGAIN_MS } from "../src/instance.ts";
import { pages } from "../src/pages.ts";
import { textIn } from "../src/text.ts";
import { authenticators } from "./authenticator.mjs";
import { BROWSERS, launchForPasskeys } from "./browsers.mjs";

const ORIGIN = `https://${process.env.NAME}`;
const place = BROWSERS.findIndex(({ name }) => name === process.env.BROWSER);
const browser = BROWSERS[place];
/** Both languages have their turn with each engine. */
const language = place % 2 === 0 ? "fr" : "en";
const text = (key, ...given) => textIn(language, key, ...given);
/** The page looks again by itself in this time, on a host that is busy too. */
const BY_ITSELF = { timeout: 6 * AGAIN_MS };

/** Has the Core of the testbed do something (testing/vilicus-testbed/src/access.rs). */
async function host(asked) {
  const socket = net.connect(7600, "127.0.0.1");
  socket.write(`${JSON.stringify(asked)}\n`);
  const { answer, refused } = JSON.parse(Buffer.concat(await socket.toArray()).toString());
  assert.equal(refused, undefined, JSON.stringify(asked));
  return answer;
}

let launched;
let context;
let page;
let held;
const faults = [];
/** Before a screenshot of Firefox, Playwright writes this style into the page, whose policy refuses it. */
const OF_PLAYWRIGHT = createHash("sha256").update("body {}").digest("base64");
const ADMIN_PAGES = Object.keys(pages).filter((path) => !["home", "admin_recovery", "enroll_from_host", "pair", "reenroll", "check"].includes(pages[path]));
/** What the browser was answered, whole. */
const answers = [];
/** The requests that have no answer yet. */
const underWay = new Set();

before(async () => {
  launched = await launchForPasskeys(browser);
  assert.equal(launched.version(), browser.version);
  context = await launched.newContext({ locale: language });
  page = await context.newPage();
  // Firefox tells what a policy refuses as an error of the page.
  const isFault = (told) => !told.includes(OF_PLAYWRIGHT);
  page.on("pageerror", (error) => faults.push(...[String(error)].filter(isFault)));
  page.on("console", (message) => {
    if (/content.security|trusted/i.test(message.text())) {
      faults.push(...[message.text()].filter(isFault));
    }
  });
  page.on("request", (request) => underWay.add(request));
  for (const over of ["requestfinished", "requestfailed"]) {
    page.on(over, (request) => underWay.delete(request));
  }
  page.on("response", async (response) => {
    if (new URL(response.url()).pathname.startsWith("/api/")) {
      answers.push(await response.text().catch(() => ""));
    }
  });
  held = await authenticators(browser.engine, page);
  await held.plug();
});
/** What the page showed as a test failed. */
afterEach(async (ended) => {
  if (!ended.passed) {
    const asked = [...underWay].map((request) => `${request.method()} ${new URL(request.url()).pathname}`);
    const shown = await page.locator("main").innerText({ timeout: 5_000 }).catch(String);
    console.error(`${ended.name}: at ${page.url()}, with ${asked.join(", ") || "no request"} under way, the page shows:\n${shown}`);
    await shoot("failed").catch(() => {});
  }
});
after(async () => {
  await launched.close();
  // The server would keep the process.
  setTimeout(() => process.exit(), 1000).unref();
});

const title = (key, where = page) => where.getByRole("heading", { level: 1, name: text(key), exact: true });
const button = (key) => page.getByRole("button", { name: text(key), exact: true });
const says = (key) => page.getByRole("status").getByText(text(key), { exact: true }).waitFor();
/** The admin recovery code, once root has one. */
let recoveryCode;
/** Where the administrator is alerted. */
let alertedAt;
let shots = 0;
const shoot = (name) => {
  shots += 1;
  const step = String(shots).padStart(2, "0");
  return page.screenshot({ path: `/tmp/shots/way-${browser.name}-${language}-${step}-${name}.png`, fullPage: true });
};

/** The next answer of `path` is lost on its way, after the Core did what was asked. */
const lose = (path, where = page) =>
  where.evaluate((lost) => {
    const real = globalThis.fetch;
    globalThis.fetch = async (path, options) => {
      const answer = await real(path, options);
      if (path !== lost) {
        return answer;
      }
      globalThis.fetch = real;
      throw new TypeError("lost");
    };
  }, path);

/** The next `count` requests to `path` do not reach the Core. */
const cut = (path, count, where = page) =>
  where.evaluate(
    ([lost, times]) => {
      const real = globalThis.fetch;
      let left = times;
      globalThis.fetch = async (path, options) => {
        if (path !== lost) {
          return real(path, options);
        }
        left -= 1;
        globalThis.fetch = left === 0 ? real : globalThis.fetch;
        throw new TypeError("cut");
      };
    },
    [path, count],
  );

/** The id that this browser's key has for the Core. */
const deviceId = () =>
  page.evaluate(
    () =>
      new Promise((resolve) => {
        const opening = indexedDB.open("vilicus");
        opening.onsuccess = () => {
          const [store] = opening.result.objectStoreNames;
          const asked = opening.result.transaction(store).objectStore(store).get("device_administrator");
          asked.onsuccess = () => {
            opening.result.close();
            resolve(String(asked.result?.id));
          };
        };
      }),
  );

/** The reference of the last of `count` notifications, which came to `topic`. */
async function arrivedAt(topic, count) {
  const pushed = await host({ pushed: {} });
  assert.equal(pushed.length, count);
  assert.equal(pushed.at(-1).topic, topic);
  return pushed.at(-1).text.match(/\((\w{8})\)$/)[1];
}

/** The reference of the last test that came to `topic`. An alert about security that comes meanwhile has another text. */
async function referenceAt(topic) {
  const isTest = (one) => one.topic === topic && /attention\. \(\w{8}\)$/.test(one.text);
  const last = (await host({ pushed: {} })).findLast(isTest);
  assert.ok(last !== undefined, `nothing came to ${topic}`);
  return last.text.match(/\((\w{8})\)$/)[1];
}

/** What the page of another browser shows first. */
async function elsewhere(key, path = "/") {
  const other = await launched.newContext({ locale: language });
  try {
    const where = await other.newPage();
    await where.goto(`${ORIGIN}${path}`);
    await title(key, where).waitFor();
  } finally {
    await other.close();
  }
}

/** What the operator does in a private window: the number that their passkey gives there, and nothing that is kept. */
async function numberOfCheck(name) {
  const other = await launched.newContext({ locale: language });
  try {
    const where = await other.newPage();
    const goOn = await held.shareWith(where);
    await where.goto(`${ORIGIN}/check`);
    await title("check.title", where).waitFor();
    await where.getByRole("button", { name: text("check.use"), exact: true }).click();
    const number = await where.locator(".number").textContent();
    assert.match(number, /^\d{6}$/);
    await goOn();
    if (name !== undefined) {
      await where.screenshot({ path: `/tmp/shots/way-${browser.name}-${language}-${name}.png`, fullPage: true });
    }
    assert.deepEqual(await other.cookies(), []);
    // It is no session, and cannot become one.
    await where.goto(`${ORIGIN}/`);
    await title("device.not_paired", where).waitFor();
    return number;
  } finally {
    await other.close();
  }
}

test(`the whole setup in ${browser?.name}: from the code to an instance that is set up`, async () => {
  const code = await host({ setup_code: {} });
  await page.goto(`${ORIGIN}/`);
  await title("setup.code_needed").waitFor();
  await shoot("code");
  await page.getByRole("textbox").fill(code);
  await button("setup.open_it").click();
  await title("setup.admin_needed").waitFor();
  await shoot("passkey");
  await elsewhere("setup.code_needed");

  // The operator does not show who they are, and tries again.
  await held.verifies(false);
  await button("setup.admin.make").click();
  await says("setup.admin.not_given");
  await held.verifies(true);
  // AC10, AC12: the answer is lost. The browser learns that there is an administrator, and the sign-in says whose.
  await lose(routes.makeAdministrator.path);
  await button("setup.admin.make").click();
  await title("setup.admin_made").waitFor();
  await page.getByText(text("setup.command.finish"), { exact: true }).waitFor();
  await shoot("made");
  // AC2: there is no setup any more.
  const gone = await page.evaluate(async (path) => (await fetch(path)).status, routes.setup.path);
  assert.equal(gone, 404);
  await elsewhere("device.not_paired");

  // Before root began there is no number, and the page says what to do at the server. The operator is told to close the
  // tab, which has no button to stay in.
  assert.equal(await button("action.sign_in").count(), 0);
  await page.goto(`${ORIGIN}/`);
  await button("action.sign_in").click();
  await title("setup.server").waitFor();
  await page.getByText(text("setup.command.finish"), { exact: true }).waitFor();
  await shoot("server");
  // No page of the administrator is there for them before root confirmed that it is theirs (Story 11.6).
  for (const path of ADMIN_PAGES) {
    await page.goto(`${ORIGIN}${path}`);
    await title("setup.server").waitFor();
    assert.equal(await page.getByRole("textbox").count(), 0, path);
  }
  await page.goto(`${ORIGIN}/`);
  await title("setup.server").waitFor();
  assert.deepEqual(await host({ finish_number: { number: "000000" } }), { refused: "admin.finish_not_begun" });
  assert.equal(await host({ finish_begin: {} }), "done");
  await title("session.signed_out").waitFor(BY_ITSELF);
  // The browser that the old Gateway served proves nothing, and says so before it asks for the passkey.
  await page.goto(`${ORIGIN}/check`);
  await button("check.use").click();
  await says("check.known_browser");
  await shoot("check-known");
  const number = await numberOfCheck("check");
  const other = number === "000000" ? "000001" : "000000";
  assert.deepEqual(await host({ finish_number: { number: other } }), { refused: "admin.other_number" });
  const admin = await host({ finish_number: { number } });
  const groupsOf = ({ secret, groups }) => groups.map((group) => secret.split("-")[group - 1]);
  const wrong = groupsOf(admin).map(() => "00000");
  assert.deepEqual(await host({ finish_copied: { groups: wrong } }), { refused: "admin.code_not_copied" });
  assert.equal(await host({ finish_copied: { groups: groupsOf(admin) } }), "done");
  // The number was of the passkey alone. That the browser is theirs shows as they sign in.
  assert.equal(await host({ finish_signed_in: {} }), false);
  await page.goto(`${ORIGIN}/`);
  await button("action.sign_in").click();
  await title("setup.server").waitFor();
  await says("setup.signed_in.explanation");
  await shoot("signed-in");
  // Whoever has that session would have the role.
  assert.deepEqual(await host({ finish_without_sign_in: {} }), { refused: "admin.somebody_signed_in" });
  assert.equal(await host({ finish_signed_in: {} }), true);
  await title("setup.destination").waitFor(BY_ITSELF);
  await shoot("destination");

  // AC3: where the alerts go. The answer to the first test is lost, and the test arrives all the same.
  await page.getByRole("radio", { name: text("alerts.server.app"), exact: true }).check();
  const topic = await page.locator("code").textContent();
  await shoot("destination-app");
  await lose(routes.testDestination.path);
  await button("alerts.send").click();
  await says("alerts.sent_in_doubt");
  await shoot("destination-sent");
  // The phone dropped the page while the operator was in the app.
  await page.reload();
  const reference = page.getByRole("textbox", { name: text("alerts.reference"), exact: true });
  await reference.fill("22222222");
  await button("alerts.check").click();
  await says("error.push.reference");
  await button("alerts.nothing.back").click();
  await page.getByRole("radio", { name: text("alerts.server.app"), exact: true }).check();
  assert.equal(await page.locator("code").textContent(), topic, "the one they subscribed to");
  await button("alerts.send").click();
  await reference.waitFor();
  await reference.fill(await arrivedAt(topic, 2));
  await button("alerts.check").click();
  await title("setup.secret").waitFor();
  await shoot("secret-before");
  await button("setup.secret.show").click();
  await page.getByRole("heading", { level: 2, name: text("setup.secret.write"), exact: true }).waitFor();
  const secret = await page.locator(".secret").textContent();
  await shoot("secret");
  await button("setup.secret.written").click();
  const fields = page.getByRole("textbox");
  await fields.first().waitFor();
  assert.equal(await page.getByText(secret).count(), 0, "what is typed comes from the paper");
  const asked = (await page.getByRole("textbox").all()).length;
  const shown = JSON.parse(answers.findLast((answer) => answer.includes(secret)));
  assert.equal(asked, shown.groups.length);
  const right = groupsOf(shown);
  await fields.first().fill("00000");
  for (let each = 1; each < asked; each += 1) {
    await fields.nth(each).fill(right[each]);
  }
  await button("setup.secret.confirm").click();
  await says("error.setup.secret_not_copied");
  await shoot("groups");
  // They look at it again, and go on.
  await button("setup.secret.see_again").click();
  await page.getByText(secret).waitFor();
  await button("setup.secret.written").click();
  for (const [each, group] of right.entries()) {
    await fields.nth(each).fill(group.toLowerCase());
  }
  await button("setup.secret.confirm").click();
  await title("setup.finished").waitFor();
  await says("setup.second_passkey");
  await shoot("finished");

  // Story 11.6: what an administrator sets later has a page of its own, whoever comes to its address.
  await page.getByRole("link", { name: text("private.title"), exact: true }).click();
  await title("private.title").waitFor();
  await page.waitForFunction((shown) => document.title.startsWith(shown), text("private.title"));
  await page.getByText(text("private.none"), { exact: true }).waitFor();
  await shoot("destinations");
  await page.getByRole("link", { name: text("not_found.home"), exact: true }).click();
  await title("setup.finished").waitFor();
  await page.getByRole("link", { name: text("sink.title"), exact: true }).click();
  await title("sink.title").waitFor();
  assert.ok(await title("sink.title").evaluate((shown) => shown.matches(":focus")), "a reader starts at the title");
  await page.getByText(text("sink.none"), { exact: true }).waitFor();
  await page.getByRole("textbox").fill("https://sink.example.org:8443/a-long-path");
  await button("sink.set").click();
  await title("confirm.waiting").waitFor();
  await button("action.confirm").click();
  await title("confirm.done").waitFor();
  await button("sink.back").click();
  await page.getByText("sink.example.org", { exact: true }).waitFor();
  await shoot("audit-sink");
  await page.reload();
  await page.getByText("sink.example.org", { exact: true }).waitFor();
  await elsewhere("device.not_paired", "/audit-sink");
  await page.goto(`${ORIGIN}/`);
  await title("setup.finished").waitFor();

  // AC7: another destination is confirmed with the passkey first, and takes the place once its test arrived.
  await button("alerts.change").click();
  // A server at home is to be named first, and the page leads there and back.
  await page.getByRole("radio", { name: text("alerts.server.home"), exact: true }).check();
  await shoot("destination-home");
  await button("alerts.home.name").click();
  await page.getByRole("heading", { name: text("private.title"), exact: true }).waitFor();
  await button("alerts.back").click();
  await page.getByRole("radio", { name: text("alerts.server.own"), exact: true }).check();
  await page.getByRole("textbox", { name: text("alerts.host"), exact: true }).fill("push.example.org");
  await page.getByRole("textbox", { name: text("alerts.token"), exact: true }).fill("tk_1");
  const other_topic = await page.locator("code").textContent();
  assert.notEqual(other_topic, topic);
  await shoot("destination-own");
  await button("alerts.send").click();
  await title("confirm.waiting").waitFor();
  for (const what of ["push.example.org", other_topic]) {
    await page.getByText(what, { exact: true }).waitFor();
  }
  await shoot("destination-confirm");
  await button("action.confirm").click();
  await reference.waitFor();
  await reference.fill(await arrivedAt(other_topic, 3));
  await button("alerts.check").click();
  await title("setup.finished").waitFor();
  alertedAt = other_topic;

  // AC5: the admin recovery code went to root alone, and nothing of either is in the log.
  const log = String(await host({ audited: {} }));
  for (const [each, where] of [[admin.secret, answers.join()], [admin.secret, log], [secret, log], [secret, await page.content()]]) {
    assert.ok(!where.includes(each));
  }
  for (const action of ["administrator.create", "administrator.code_kept", "administrator.destination", "backup.secret"]) {
    assert.ok(log.includes(`${action} Done`), `${action} in ${log}`);
  }
  await button("action.sign_out").click();
  await title("session.signed_out").waitFor();
  await button("action.sign_in").click();
  await title("setup.finished").waitFor();
  recoveryCode = admin.secret;
  assert.deepEqual(faults, []);
});

/** Root runs `vilicus bootstrap finish`, with the administrator beside them. The next admin recovery code. */
async function finishAtTheHost({ then, number }) {
  assert.equal(await host({ finish_begin: {} }), "done");
  await title("session.signed_out").waitFor(BY_ITSELF);
  const { secret, groups } = await host({ finish_number: { number: await number() } });
  const typed = groups.map((group) => secret.split("-")[group - 1]);
  assert.equal(await host({ finish_copied: { groups: typed } }), "done");
  if ((await button("action.sign_in").count()) === 1) {
    await button("action.sign_in").click();
    await says("setup.signed_in.explanation");
    assert.equal(await host({ finish_signed_in: {} }), true);
  }
  await title(then).waitFor(BY_ITSELF);
  return secret;
}

/** The number of this browser, which shows one only once root had the check passed over. */
async function numberOfSession() {
  await button("action.sign_in").click();
  await title("setup.server").waitFor();
  assert.equal(await page.locator(".number").count(), 0);
  assert.equal(await host({ finish_pass_over: {} }), "done");
  await title("setup.number").waitFor(BY_ITSELF);
  const number = await page.locator(".number").textContent();
  assert.match(number, /^\d{6}$/);
  await shoot("number");
  return number;
}

test(`Story 8.5, AC6: the administrator and root replace the recovery code, in ${browser?.name}`, async () => {
  await button("replace.open").click();
  await title("replace.title").waitFor();
  await shoot("replace");
  await button("replace.keep").click();
  await title("setup.finished").waitFor();
  await button("replace.open").click();
  await button("replace.ask").click();
  await title("confirm.waiting").waitFor();
  await page.getByText(text("replace.confirm"), { exact: true }).waitFor();
  await shoot("replace-confirm");
  await button("action.confirm").click();
  await title("setup.server").waitFor();
  await says("recovery.server.explanation");
  await shoot("replace-server");
  const next = await finishAtTheHost({ then: "setup.finished", number: numberOfSession });
  assert.notEqual(next, recoveryCode);
  assert.equal(await host({ recover: { code: recoveryCode } }), "wrong");
  recoveryCode = next;
  assert.deepEqual(faults, []);
});

/** D196: the administrator who came back says whether their alerts still reach them. */
async function confirmAgain() {
  const reference = page.getByRole("textbox", { name: text("alerts.reference"), exact: true });
  await shoot("again");
  // The server there is away: the page says so, and nothing else waits for it.
  assert.equal(await host({ push_server: { is_away: true } }), "done");
  await button("alerts.there.send").click();
  await says("error.push.not_sent");
  await button("replace.open").click();
  await title("replace.title").waitFor();
  await button("replace.keep").click();
  await title("setup.destination_again").waitFor();
  assert.equal(await host({ push_server: { is_away: false } }), "done");
  // Another place is offered, and the way back from it.
  await button("alerts.there.other").click();
  await page.getByRole("radio", { name: text("alerts.server.app"), exact: true }).waitFor();
  await button("alerts.back").click();
  await button("alerts.there.send").click();
  await reference.waitFor();
  await page.getByText(text("alerts.there.nothing"), { exact: true }).waitFor();
  await shoot("again-sent");
  // The page is loaded again while they look for the phone.
  await page.reload();
  await reference.fill(await referenceAt(alertedAt));
  await button("alerts.check").click();
  await title("setup.finished").waitFor();
}

test(`Story 8.5: an administrator who lost their passkey comes back, in ${browser?.name}`, async () => {
  const sent = [];
  page.on("request", (request) => sent.push(request.postData() ?? ""));
  await button("action.sign_out").click();
  await title("session.signed_out").waitFor();
  await held.plug();
  await page.goto(`${ORIGIN}/admin-recovery`);
  await title("recovery.title").waitFor();
  assert.equal(await page.title(), text("page.title", { page: text("recovery.title") }));
  await page.getByText(text("recovery.code_never_here"), { exact: true }).waitFor();
  await shoot("recovery");

  // AC3: who types the code here is told where it goes, and it does not leave the page.
  const field = page.getByRole("textbox", { name: text("recovery.token"), exact: true });
  await field.fill(recoveryCode);
  await button("recovery.token.give").click();
  await says("recovery.token.is_code");
  assert.equal(await field.inputValue(), "");
  await shoot("recovery-code-typed");
  // Nor what is as long as a token, or a code whose first letter is wrong, which does not stay on the screen.
  await field.fill(recoveryCode.replaceAll("-", "").slice(0, 28));
  await button("recovery.token.give").click();
  await says("recovery.token.mistyped");
  await field.fill(`K${recoveryCode.slice(1)}`);
  await button("recovery.token.give").click();
  await page.waitForFunction(() => document.activeElement !== null);
  await says("recovery.token.mistyped");
  assert.equal(await field.inputValue(), "");
  assert.ok(!sent.some((body) => body.includes(recoveryCode.slice(2, 12))), "it left the page");
  // A token of the right form, while none is out.
  await field.fill("000G-40R4-0M30-E209-185G-R38E-1XHC");
  await button("recovery.token.give").click();
  await says("recovery.token.refused");

  // The answer to the token is lost, and that to the passkey too.
  let token = await host({ recover: { code: recoveryCode } });
  // A second after the wrong code before, the Core looks at the next one.
  while (token === "wrong") {
    await new Promise((resolve) => setTimeout(resolve, 200));
    token = await host({ recover: { code: recoveryCode } });
  }
  await lose(routes.openRecovery.path);
  await field.fill(token.toLowerCase());
  await button("recovery.token.give").click();
  await page.getByRole("heading", { level: 2, name: text("recovery.passkey"), exact: true }).waitFor();
  await shoot("recovery-passkey");

  // The passkey does not reach the Core: the page says that it does not know, and keeps the key this browser had.
  const before = await deviceId();
  assert.match(before, /\w{8}/);
  await cut(routes.recover.path, 3);
  await button("setup.admin.make").click();
  await says("recovery.passkey.in_doubt");
  await shoot("recovery-in-doubt");
  // Root has another token made, so nothing says any more what became of it.
  token = await host({ recover: { code: recoveryCode } });
  await button("setup.admin.make").click();
  await says("recovery.passkey.not_known");
  await shoot("recovery-not-known");
  assert.equal(new URL(page.url()).pathname, "/admin-recovery");
  assert.equal(await deviceId(), before);

  // It arrives at the second try, and its answer is lost: the third says that it is stored.
  await held.plug();
  await field.fill(token);
  await button("recovery.token.give").click();
  await page.getByRole("heading", { level: 2, name: text("recovery.passkey"), exact: true }).waitFor();
  await cut(routes.recover.path, 2);
  await button("setup.admin.make").click();
  await says("recovery.passkey.in_doubt");
  await lose(routes.recover.path);
  await button("setup.admin.make").click();
  await title("setup.admin_made").waitFor();
  assert.equal(new URL(page.url()).pathname, "/");
  await page.getByText(text("recovery.made.explanation"), { exact: true }).waitFor();
  assert.notEqual(await deviceId(), before);
  await shoot("recovered");

  // They are signed in, in a new page, and can do nothing before root checked them.
  assert.equal(await button("action.sign_in").count(), 0);
  await page.goto(`${ORIGIN}/`);
  await button("action.sign_in").click();
  await title("setup.server").waitFor();
  await says("recovery.server.explanation");
  assert.equal(await button("replace.open").count(), 0);
  const next = await finishAtTheHost({ then: "setup.destination_again", number: numberOfCheck });
  await confirmAgain();
  assert.notEqual(next, recoveryCode);
  const log = String(await host({ audited: {} }));
  for (const action of ["administrator.recover", "administrator.open_recovery", "administrator.recovered", "administrator.replace_code"]) {
    assert.ok(log.includes(`${action} Done`), `${action} in ${log}`);
  }
  for (const secret of [recoveryCode, next, token]) {
    assert.ok(!log.includes(secret));
    assert.ok(!answers.join().includes(secret));
  }
  recoveryCode = next;
  assert.deepEqual(faults, []);
});

test(`Story 9.2: the first member makes their passkey with a token of the server, in ${browser?.name}`, async () => {
  const other = await launched.newContext({ locale: language });
  // Firefox has one set of authenticators for all its windows, and Chrome one for each page.
  const [administrates] = await held.passkeys();
  await held.unplug();
  try {
    const where = await other.newPage();
    const own = await authenticators(browser.engine, where);
    await enrollFromHost(where, own);
    await own.unplug();
  } finally {
    await other.close();
    await held.plug();
    await held.holds(administrates);
  }
  assert.deepEqual(faults, []);
});

/**
 * Has `give` bring a token to the Gateway from the page `where` until it is looked at. The tokens of the tests before count
 * too: an address has so many tries at once, and one more in each while. The page says to wait, and that the token stays good.
 */
async function giveOnceItMay(where, give) {
  const answer = where.waitForResponse((response) => new URL(response.url()).pathname === routes.openHostEnrollment.path);
  await give();
  if ((await (await answer).json()).code !== "setup.too_many_tries") {
    return;
  }
  await where.getByRole("status").getByText(text("recovery.too_many_tries"), { exact: true }).waitFor();
  await new Promise((resolve) => setTimeout(resolve, 30_000));
  await giveOnceItMay(where, give);
}

/** Story 9.2, in the page `where` of a browser that has nothing of the instance. */
async function enrollFromHost(where, own) {
  await own.plug();
  const sent = [];
  where.on("request", (request) => sent.push(request.postData() ?? ""));
  await where.addInitScript(withAnotherTab);
  const pressed = (key) => where.getByRole("button", { name: text(key), exact: true });
  const told = (key) => where.getByRole("status").getByText(text(key), { exact: true }).waitFor();
  const shootThere = (name) => where.screenshot({ path: `/tmp/shots/host-${browser.name}-${language}-${name}.png`, fullPage: true });
  const token = async (name = " Ella ") => {
    const given = await host({ enroll_first: { name, language, code: recoveryCode } });
    assert.match(given, /^(\w{4}-){6}\w{4}$/);
    return given;
  };
  await where.goto(`${ORIGIN}/enroll`);
  await title("enroll_host.title", where).waitFor();
  await where.getByText(text("recovery.code_never_here"), { exact: true }).waitFor();
  const field = where.getByRole("textbox", { name: text("enroll_host.token"), exact: true });
  const give = async (typed) => {
    await field.fill(typed);
    await pressed("recovery.token.give").click();
  };
  const gives = (typed) => giveOnceItMay(where, () => give(typed));
  const named = text("enroll_host.passkey", { name: "Ella" });
  const isOpen = () => where.getByRole("heading", { level: 2, name: named, exact: true }).waitFor();
  // The recovery code does not leave this page either.
  await give(recoveryCode);
  await told("recovery.token.is_code");
  assert.equal(await field.inputValue(), "");
  assert.ok(!sent.some((body) => body.includes(recoveryCode.slice(2, 12))), "it left the page");
  await gives("000G-40R4-0M30-E209-185G-R38E-1XHC");
  await told("enroll_host.token.refused");
  await shootThere("token");

  // AC2: the answer to the token is lost, and this browser has it all the same. It is good once.
  const first = await token();
  await lose(routes.openHostEnrollment.path, where);
  await give(first.toLowerCase());
  await isOpen();
  await shootThere("passkey");
  // A page that is loaded again asks for the token, and this browser may type the same one.
  await where.reload();
  await where.getByText(text("recovery.token.hint"), { exact: true }).waitFor();
  await gives(first);
  await isOpen();
  const elsewhere = await launched.newContext({ locale: language });
  try {
    const stranger = await elsewhere.newPage();
    await stranger.goto(`${ORIGIN}/enroll`);
    await giveOnceItMay(stranger, async () => {
      await stranger.getByRole("textbox").fill(first);
      await stranger.getByRole("button", { name: text("recovery.token.give"), exact: true }).click();
    });
    await stranger.getByRole("status").getByText(text("enroll_host.token.used"), { exact: true }).waitFor();
  } finally {
    await elsewhere.close();
  }

  // Another tab begins, and has its key kept, while the dialog of this one is open. The Core refuses the late passkey, and
  // this tab overwrites nothing.
  await where.evaluate(anotherTabBegins, routes.beginHostEnrollment.path);
  await pressed("enroll_host.make").click();
  await told("error.registration.expired");
  const kept = () => where.evaluate(memberKey);
  assert.deepEqual(await kept(), { id: "theirs", isUnsettled: true });
  // Nor does one that does not reach the Core.
  await cut(routes.enrollFromHost.path, 1, where);
  await pressed("enroll_host.make").click();
  await told("recovery.in_doubt");
  assert.equal((await kept()).id, "theirs");
  // Root has another token made, which takes it from this browser.
  const next = await token();
  await pressed("enroll_host.make").click();
  await told("enroll_host.ended");
  await where.locator("input:focus").waitFor();
  await gives(first);
  await told("enroll_host.token.used");
  await shootThere("ended");

  // Root names somebody else, and another tab brings that token. The page that shows Ella makes no passkey for them.
  await gives(next);
  await isOpen();
  const ofBob = await token("Bob");
  const beside = await where.context().newPage();
  await beside.goto(`${ORIGIN}/enroll`);
  await giveOnceItMay(beside, async () => {
    await beside.getByRole("textbox").fill(ofBob);
    await beside.getByRole("button", { name: text("recovery.token.give"), exact: true }).click();
  });
  const bob = { level: 2, name: text("enroll_host.passkey", { name: "Bob" }), exact: true };
  await beside.getByRole("heading", bob).waitFor();
  await beside.close();
  const made = (await own.passkeys()).length;
  await pressed("enroll_host.make").click();
  await told("enroll_host.other_name");
  await where.getByRole("heading", bob).waitFor();
  assert.equal((await own.passkeys()).length, made);
  const last = await token();
  await pressed("enroll_host.make").click();
  await told("enroll_host.ended");

  await gives(last);
  await isOpen();
  // The authenticator of Chrome has room for three.
  await own.plug();
  await pressed("enroll_host.make").click();
  await title("enroll.passphrase", where).waitFor();
  assert.equal(new URL(where.url()).pathname, "/");
  const { id, isUnsettled } = await kept();
  assert.match(id, /^\w{8}-/);
  assert.equal(isUnsettled, true);
  // It is the enrollment that the administration begins, and goes on in this session.
  await where.reload();
  await title("enroll.passphrase", where).waitFor();
  await shootThere("passphrase");
  await pressed("enroll.leave").click();
  await title("session.signed_out", where).waitFor();
  // Nobody administers the instance in this browser, so nothing else says what is good for nothing.
  await where.getByText(text("sign_in.unsettled_alone"), { exact: true }).waitFor();
  await shootThere("left");
  const log = String(await host({ audited: {} }));
  assert.ok(log.includes("member.enroll_first Done") && log.includes("member.open_enrollment Done"), log);
  assert.ok(!log.includes("member.enroll_from_host Done") && ![first, next, ofBob, last].some((one) => log.includes(one)));
}

test(`Story 9.1: the administrator becomes the first member too, in ${browser?.name}`, async () => {
  await enrollFirstMember();
  assert.deepEqual(faults, []);
});

test(`Story 9.3: a member locks and unlocks their data, in ${browser?.name}`, async () => {
  await unlockAndLock();
  assert.deepEqual(faults, []);
});

test(`Story 9.7: a member pairs a further browser from the server, in ${browser?.name}`, async () => {
  const other = await launched.newContext({ locale: language });
  try {
    const where = await other.newPage();
    const goOn = await held.shareWith(where);
    await pairFurtherBrowser(where);
    await removeDevices(where);
    await goOn();
  } finally {
    await other.close();
  }
  assert.deepEqual(faults, []);
});

test(`Story 9.12: a member who lost every passkey comes back with their passphrase, in ${browser?.name}`, async () => {
  await comeBack();
  assert.deepEqual(faults, []);
});

test(`Story 9.5: an adult is added with a token of the server, in ${browser?.name}`, async () => {
  // This browser is Ella's: it takes nobody else's token, and spends none.
  const [here] = await held.passkeys();
  const adds = async (passphrase) => {
    const answer = await host({ add_adult: { name: "Bob", language, passphrase } });
    if (answer.refused !== "admin.passphrase_too_soon") {
      return answer;
    }
    await new Promise((resolve) => setTimeout(resolve, 300));
    return adds(passphrase);
  };
  assert.deepEqual(await adds("quartz umbrella ninety candle"), { refused: "admin.wrong_passphrase" });
  const given = await adds(ella.passphrase);
  assert.match(given, /^(\w{4}-){6}\w{4}$/);
  const give = async (where, typed) => {
    await where.goto(`${ORIGIN}/enroll`);
    await where.getByRole("textbox", { name: text("enroll_host.token"), exact: true }).fill(typed);
    await where.getByRole("button", { name: text("recovery.token.give"), exact: true }).click();
  };
  await page.evaluate(withAnotherTab);
  const settled = await page.evaluate(memberKey);
  assert.ok(settled.id && !settled.isUnsettled);
  const sent = [];
  const note = (request) => sent.push(new URL(request.url()).pathname);
  page.on("request", note);
  await give(page, given);
  await says("enroll_host.taken");
  assert.ok(!sent.includes(routes.openHostEnrollment.path));
  page.off("request", note);
  await page.evaluate(withAnotherTab);
  assert.deepEqual(await page.evaluate(memberKey), settled);

  const other = await launched.newContext({ locale: language });
  await held.unplug();
  try {
    const where = await other.newPage();
    const own = await authenticators(browser.engine, where);
    await own.plug();
    await addAdult(where, (typed) => giveOnceItMay(where, () => give(where, typed)), given);
    await own.unplug();
  } finally {
    await other.close();
    await held.plug();
    await held.holds(here);
  }
  assert.deepEqual(faults, []);
});

/** Story 9.6: whoever added them, who is signed in, takes the addition back on the page, which then has nobody any more. */
async function refuseTheAdded() {
  const spoken = language === "fr" ? "en" : "fr";
  const pressed = (key) => page.getByRole("button", { name: textIn(spoken, key), exact: true });
  const shown = (key) => page.getByRole("heading", { level: 1, name: textIn(spoken, key), exact: true });
  const told = (words) => page.getByText(words, { exact: true }).waitFor();
  await page.goto(`${ORIGIN}/`);
  await told(textIn(spoken, "additions.notice"));
  await shoot("additions-notice");
  await page.getByRole("link", { name: textIn(spoken, "additions.notice.look"), exact: true }).click();
  await shown("additions.title").waitFor();
  await told("Bob");
  await told(textIn(spoken, "additions.by_you"));
  // Root said at the end of Story 9.5 that it is them.
  assert.equal(await page.getByText(textIn(spoken, "additions.not_checked"), { exact: true }).count(), 0);
  await shoot("additions");
  await pressed("additions.take_back").click();
  await shown("confirm.waiting").waitFor();
  await told(textIn(spoken, "additions.confirm.own"));
  await told(textIn(spoken, "additions.confirm.lost"));
  await told("Bob");
  await shoot("additions-confirm");
  await pressed("action.confirm").click();
  await shown("confirm.done").waitFor();
  await told(textIn(spoken, "additions.refused.done"));
  await pressed("private.back").click();
  await told(textIn(spoken, "additions.none"));
  assert.ok(String(await host({ audited: {} })).includes("member.refuse_addition Done"));
}

/** Story 9.7: Ella, of {@link enrollFirstMember}, in the page `where` of a browser that has nothing of the instance. */
async function pairFurtherBrowser(where) {
  const pressed = (key) => where.getByRole("button", { name: text(key), exact: true });
  const told = (key) => where.getByRole("status").getByText(text(key), { exact: true }).waitFor();
  const shootThere = (name) => where.screenshot({ path: `/tmp/shots/pair-${browser.name}-${language}-${name}.png`, fullPage: true });
  // What the page sends, as it gives it to the browser: Playwright has no body of a request of Firefox.
  await where.addInitScript(() => {
    const real = globalThis.fetch;
    globalThis.bodies = [];
    globalThis.fetch = (path, options) => {
      globalThis.bodies.push(String(options?.body ?? ""));
      return real(path, options);
    };
  });
  const bodies = () => where.evaluate(() => globalThis.bodies);
  const keyOfMember = async () => {
    await where.evaluate(withAnotherTab);
    return (await where.evaluate(memberKey)).id;
  };
  const begin = async (passphrase = ella.passphrase) => {
    for (;;) {
      const given = await host({ pair_begin: { name: "Ella", passphrase } });
      if (given.refused !== "admin.passphrase_too_soon") {
        return given;
      }
      await new Promise((resolve) => setTimeout(resolve, 300));
    }
  };
  await where.goto(`${ORIGIN}/pair`);
  await title("pair.title", where).waitFor();
  await where.getByText(text("pair.never_here"), { exact: true }).waitFor();
  const field = where.getByRole("textbox", { name: text("pair.code"), exact: true });
  const give = async (typed) => {
    await field.fill(typed);
    await pressed("pair.give").click();
  };
  /** Gives it until `seen`: the tests before used tries of this address, and the next one grows in half a minute. */
  const giveUntil = async (seen, typed) => {
    const noneLeft = where.getByText(text("pair.too_many_tries"), { exact: true });
    while (!(await seen.isVisible())) {
      await give(typed);
      await seen.or(noneLeft).waitFor();
      if (await noneLeft.isVisible()) {
        await new Promise((resolve) => setTimeout(resolve, 5_000));
      }
    }
  };
  // AC1: what is no code does not leave the page, a passphrase above all.
  await give(ella.passphrase);
  await told("pair.code.mistyped");
  assert.equal(await field.inputValue(), "");
  assert.ok(!(await bodies()).some((body) => body.includes(ella.passphrase)), "it left the page");
  await where.getByText(text("pair.keeps"), { exact: true }).waitFor();
  await giveUntil(where.getByText(text("pair.code.refused"), { exact: true }), "000-0000-0000");
  await shootThere("code");
  assert.deepEqual(await begin("nobody chose this one"), { refused: "admin.wrong_passphrase" });

  // The answer is lost, and the same code goes on with the same key.
  const first = await begin();
  assert.match(first, /^\d{3}-\d{4}-\d{4}$/);
  await lose(routes.openPairing.path, where);
  await give(first);
  await told("pair.in_doubt");
  const number = where.locator(".number");
  await giveUntil(number, first);
  const refused = await number.textContent();
  assert.match(refused, /^\d{4} \d{4} \d{4}$/);
  await where.getByRole("heading", { level: 2, name: text("pair.number"), exact: true }).waitFor();
  await shootThere("number");
  // D206: the last group of the code stays in the browser, and the Core knows it from the number alone.
  const sent = await bodies();
  const codes = sent.filter((body) => body.includes('"device_key"')).map((body) => JSON.parse(body).body.code);
  assert.deepEqual(codes.slice(-2), [first, first].map((code) => code.replaceAll("-", "").slice(0, 7)));
  assert.ok(!sent.some((body) => body.replaceAll("-", "").includes(first.replaceAll("-", ""))), "all of it left the page");
  // AC2: another number pairs nothing, and after three of them the page begins again.
  const wrong = refused.startsWith("0") ? "1111 1111 1111" : "0000 0000 0000";
  for (const code of ["admin.other_pairing_number", "admin.other_pairing_number", "admin.pairing_numbers_used"]) {
    assert.deepEqual(await host({ pair_number: { number: wrong } }), { refused: code });
  }
  await told("pair.over");
  assert.equal(await keyOfMember(), undefined);
  await shootThere("over");

  // Another member stopped at where they are alerted in this tab before, with a topic that their phone has.
  const kept = { "vilicus-topic-member": "topic-of-somebody-else", "vilicus-test-sent-member": "" };
  await where.evaluate((kept) => Object.assign(sessionStorage, kept), kept);
  await giveUntil(number, await begin());
  const counts = await host({ pair_number: { number: await number.textContent() } });
  assert.equal(counts.devices, 2);
  // AC4: the passkey they have opens the session here, and nothing else does.
  await pressed("action.sign_in").waitFor();
  assert.equal(new URL(where.url()).pathname, "/");
  assert.match(await keyOfMember(), /^\w{8}-/);
  const left = await where.evaluate((names) => names.map((name) => sessionStorage.getItem(name)), Object.keys(kept));
  assert.deepEqual(left, [null, null], "the topic of somebody else would be offered");
  await shootThere("paired");
  // Nobody signs in here before root goes on at the server, and then with no need to load the page again.
  await pressed("action.sign_in").click();
  await where.getByText(text("error.login.unchecked"), { exact: true }).waitFor();
  await shootThere("unchecked");
  assert.equal(await host({ pair_signed_in: {} }), false);
  assert.equal(await host({ pair_sign_out: {} }), "done");
  await pressed("action.sign_in").click();
  const spoken = language === "fr" ? "en" : "fr";
  await where.getByRole("heading", { level: 1, name: textIn(spoken, "member.locked"), exact: true }).waitFor();
  assert.equal(await host({ pair_signed_in: {} }), true);
  // Whoever comes back to the page is told that this browser has a key already.
  await where.goto(`${ORIGIN}/pair`);
  await where.getByText(text("pair.paired_already"), { exact: true }).waitFor();
  await shootThere("again");
  const log = String(await host({ audited: {} }));
  assert.ok(log.includes("member.open_pairing Done") && log.includes("device.confirm_pairing Done"), log);
  assert.ok(!log.includes(first), log);
}

/**
 * Story 9.8: {@link pairFurtherBrowser} left the member signed in in the browser of `where`, as they are in the first one. It
 * ends with that first one alone, as it began.
 */
async function removeDevices(where) {
  const spoken = language === "fr" ? "en" : "fr";
  const said = (key, at = page) => at.getByText(textIn(spoken, key), { exact: true });
  const pressed = (key, at = page) => at.getByRole("button", { name: textIn(spoken, key), exact: true });
  const shown = (key, at = page) => at.getByRole("heading", { level: 1, name: textIn(spoken, key), exact: true });
  const rows = (at = page) => at.getByRole("listitem");
  const own = (at = page) => rows(at).filter({ hasText: textIn(spoken, "devices.this") });
  const other = (at = page) => rows(at).filter({ hasNotText: textIn(spoken, "devices.this") });
  const shootThere = (name, at = page) =>
    at.screenshot({ path: `/tmp/shots/devices-${browser.name}-${language}-${name}.png`, fullPage: true });
  const open = async (at) => {
    await at.goto(`${ORIGIN}/profile`);
    await at.getByRole("link", { name: textIn(spoken, "devices.title"), exact: true }).click();
    await shown("devices.title", at).waitFor();
    await own(at).waitFor();
  };

  // AC1: both are there, and which one this is. The way there comes with the account that stands above it: a link that
  // moves as it is pressed is not followed.
  await page.goto(`${ORIGIN}/`);
  await page.evaluate((profile) => {
    const real = globalThis.fetch;
    const mayAnswer = new Promise((goOn) => {
      globalThis.answerProfile = goOn;
    });
    globalThis.fetch = async (path, options) => {
      const answer = await real(path, options);
      if (path.split("?")[0] === profile) {
        const json = answer.json.bind(answer);
        answer.json = async () => {
          globalThis.isHeld = true;
          await mayAnswer;
          return json();
        };
      }
      return answer;
    };
  }, routes.profile.path);
  await page.getByRole("link", { name: textIn(spoken, "profile.title"), exact: true }).click();
  await shown("profile.title").waitFor();
  await page.waitForFunction(() => globalThis.isHeld === true);
  const toDevices = page.getByRole("link", { name: textIn(spoken, "devices.title"), exact: true });
  assert.equal(await toDevices.count(), 0);
  await page.evaluate(() => globalThis.answerProfile());
  await toDevices.click();
  await shown("devices.title").waitFor();
  await own().waitFor();
  // The other browser is in front, and Firefox has `:focus` for the one in front alone.
  const isActive = await shown("devices.title").evaluate((one) => one === one.getRootNode().activeElement);
  assert.ok(isActive, "a reader starts at the title");
  assert.deepEqual([await rows().count(), await own().count()], [2, 1]);
  await said("devices.signed_in", other()).waitFor();
  await shootThere("list");
  // Nothing is done before the member said it twice.
  await pressed("devices.remove", other()).click();
  await said("devices.confirm.other").waitFor();
  await said("devices.confirm.again").waitFor();
  await shootThere("other");
  await pressed("devices.confirm.keep").click();
  assert.equal(await rows().count(), 2);

  // AC2: the other browser is signed out without being looked at, also when the answer is lost, and signs in no more.
  await where.goto(`${ORIGIN}/`);
  await shown("member.locked", where).waitFor();
  await pressed("devices.remove", other()).click();
  await lose(routes.removeDevice.path);
  await pressed("devices.confirm.remove").click();
  await said("devices.in_doubt").waitFor();
  await other().waitFor({ state: "detached" });
  await title("session.signed_out", where).waitFor(BY_ITSELF);
  await where.getByRole("button", { name: text("action.sign_in"), exact: true }).click();
  await title("device.not_paired", where).waitFor();

  // It is paired anew, and the list of the first one is read again.
  let code;
  do {
    code = await host({ pair_begin: { name: "Ella", passphrase: ella.passphrase } });
  } while (code.refused === "admin.passphrase_too_soon" && (await new Promise((resolve) => setTimeout(resolve, 300))) === undefined);
  await where.goto(`${ORIGIN}/pair`);
  const number = where.locator(".number");
  const noneLeft = where.getByText(text("pair.too_many_tries"), { exact: true });
  while (!(await number.isVisible())) {
    await where.getByRole("textbox", { name: text("pair.code"), exact: true }).fill(code);
    await where.getByRole("button", { name: text("pair.give"), exact: true }).click();
    await number.or(noneLeft).waitFor();
    if (await noneLeft.isVisible()) {
      await new Promise((resolve) => setTimeout(resolve, 5_000));
    }
  }
  assert.equal((await host({ pair_number: { number: await number.textContent() } })).devices, 2);
  const signIn = where.getByRole("button", { name: text("action.sign_in"), exact: true });
  await signIn.waitFor();
  assert.equal(await host({ pair_sign_out: {} }), "done");
  await signIn.click();
  await shown("member.locked", where).waitFor();
  assert.equal(await host({ pair_signed_in: {} }), true);

  // AC4: removed in itself, it is a browser that Vilicus does not know, and keeps nothing of the member.
  await open(where);
  await pressed("devices.remove", own(where)).click();
  await said("devices.confirm.this", where).waitFor();
  await shootThere("this", where);
  await where.waitForFunction(() => !document.querySelector("vilicus-shell").isAsking);
  // The page looks at its session by itself as the browser is removed: it is asked before the key is forgotten, and its
  // answer is read after that.
  await where.evaluate(
    ([removal, instance, session]) => {
      let isOfInstance = false;
      const real = globalThis.fetch;
      globalThis.fetch = async (path, options) => {
        const answer = await real(path, options);
        if (path === instance) {
          const json = answer.json.bind(answer);
          answer.json = async () => {
            const told = await json();
            // By then the shell has asked for the turn of the next request.
            setTimeout(() => {
              isOfInstance = true;
            });
            return told;
          };
        } else if (path === removal) {
          isOfInstance = false;
          document.dispatchEvent(new Event("visibilitychange", { bubbles: true }));
          while (!isOfInstance) {
            await new Promise((next) => setTimeout(next));
          }
        } else if (path === session && globalThis.answerLate === undefined) {
          const json = answer.json.bind(answer);
          answer.json = async () => {
            await new Promise((goOn) => {
              globalThis.answerLate = goOn;
            });
            return json();
          };
        }
        return answer;
      };
    },
    [routes.removeDevice.path, routes.instance.path, routes.session.path],
  );
  await pressed("devices.confirm.remove", where).click();
  await where.waitForFunction(() => globalThis.answerLate !== undefined && location.pathname === "/");
  await where.evaluate(() => globalThis.answerLate());
  // Nobody is signed in there any more, so the page speaks the language of the browser again.
  await title("device.not_paired", where).waitFor();
  assert.equal(new URL(where.url()).pathname, "/");
  await where.evaluate(withAnotherTab);
  const kept = await where.evaluate(() => globalThis.inKept((store, done) => done(store.getAllKeys())));
  assert.ok(!kept.includes("device_member") && !kept.includes("session"), String(kept));
  assert.equal((await where.context().cookies()).length, 0);

  // A notice comes while the list is read for the first time, and nothing that is read for a notice has an answer: the
  // first one is shown all the same.
  await page.goto(`${ORIGIN}/profile`);
  await page.evaluate((list) => {
    const real = globalThis.fetch;
    globalThis.fetch = async (path, options) => {
      if (path.startsWith(`${list}?`)) {
        globalThis.isLost = true;
        throw new TypeError("lost");
      }
      const answer = await real(path, options);
      if (path === list) {
        const json = answer.json.bind(answer);
        answer.json = async () => {
          await new Promise((goOn) => {
            globalThis.answerList = goOn;
          });
          return json();
        };
      }
      return answer;
    };
  }, routes.devices.path);
  await page.getByRole("link", { name: textIn(spoken, "devices.title"), exact: true }).click();
  await page.waitForFunction(() => globalThis.answerList !== undefined);
  await page.evaluate(() => {
    for (const hidden of [true, false]) {
      Object.defineProperty(document, "hidden", { value: hidden, configurable: true });
      document.dispatchEvent(new Event("visibilitychange", { bubbles: true }));
    }
  });
  await page.waitForFunction(() => globalThis.isLost === true);
  await page.evaluate(() => globalThis.answerList());
  await own().waitFor();
  // The other way round: the first one is lost while another is under way, whose answer leaves nothing of the error.
  await page.goto(`${ORIGIN}/profile`);
  await page.evaluate((list) => {
    const real = globalThis.fetch;
    const mayFail = new Promise((goOn) => {
      globalThis.loseFirst = goOn;
    });
    const mayAnswer = new Promise((goOn) => {
      globalThis.answerNext = goOn;
    });
    globalThis.fetch = async (path, options) => {
      const answer = await real(path, options);
      const json = answer.json.bind(answer);
      if (path === list) {
        answer.json = async () => {
          globalThis.isFirstHeld = true;
          await mayFail;
          throw new TypeError("lost");
        };
      } else if (path.startsWith(`${list}?`)) {
        answer.json = async () => {
          globalThis.isNextHeld = true;
          await mayAnswer;
          return json();
        };
      }
      return answer;
    };
  }, routes.devices.path);
  await page.getByRole("link", { name: textIn(spoken, "devices.title"), exact: true }).click();
  await page.waitForFunction(() => globalThis.isFirstHeld === true);
  await page.evaluate(() => {
    for (const hidden of [true, false]) {
      Object.defineProperty(document, "hidden", { value: hidden, configurable: true });
      document.dispatchEvent(new Event("visibilitychange", { bubbles: true }));
    }
  });
  await page.waitForFunction(() => globalThis.isNextHeld === true);
  await page.evaluate(() => globalThis.loseFirst());
  const saidOfIt = page.locator("vilicus-devices").getByRole("status");
  await saidOfIt.getByText(/\S/).waitFor();
  await page.evaluate(() => globalThis.answerNext());
  await own().waitFor();
  assert.equal((await saidOfIt.textContent()).trim(), "");
  // The session ended, and the list is the first to hear of it.
  const ended = { code: "session.ended", message_key: "error.session.ended", retry_class: "not_retryable" };
  let isHeard = false;
  const isOver = ({ pathname, search }) => {
    isHeard ||= pathname === routes.devices.path;
    return pathname === routes.devices.path || (isHeard && pathname === routes.session.path && search !== "");
  };
  await page.goto(`${ORIGIN}/profile`);
  const link = page.getByRole("link", { name: textIn(spoken, "devices.title"), exact: true });
  await link.waitFor();
  await page.route(isOver, (route) => route.fulfill({ status: 403, contentType: "application/json", body: JSON.stringify(ended) }));
  await link.click();
  await title("session.signed_out").waitFor();
  await page.unroute(isOver);

  // The last one has words of its own, and may be kept.
  await open(page);
  assert.equal(await rows().count(), 1);
  await pressed("devices.remove", own()).click();
  await said("devices.confirm.last").waitFor();
  await shootThere("last");
  await pressed("devices.confirm.keep").click();
  await page.goto(`${ORIGIN}/`);
  await shown("member.locked").waitFor();
  const log = String(await host({ audited: {} }));
  assert.equal(log.split("member.remove_device Done").length, 3, log);
}

/**
 * Story 9.12: Ella, whom {@link removeDevices} left signed in here with their one passkey and their one browser. They have
 * another of each at the end, in this browser, and are signed in again.
 */
async function comeBack() {
  const shown = (key, ...given) => page.getByRole("heading", { level: 2, name: text(key, ...given), exact: true }).waitFor();
  const shootThis = (name) => page.screenshot({ path: `/tmp/shots/reenroll-${browser.name}-${language}-${name}.png`, fullPage: true });
  const keyOfMember = async () => {
    await page.evaluate(withAnotherTab);
    return (await page.evaluate(memberKey)).id;
  };
  const begin = async () => {
    for (;;) {
      const given = await host({ reenroll: { name: "Ella", passphrase: ella.passphrase } });
      if (given.refused !== "admin.passphrase_too_soon") {
        return given;
      }
      await new Promise((resolve) => setTimeout(resolve, 300));
    }
  };
  const token = await begin();
  assert.match(token, /^(\w{4}-){6}\w{4}$/);
  const open = async () => {
    await page.goto(`${ORIGIN}/reenroll`);
    await title("reenroll.title").waitFor();
  };
  const field = page.getByRole("textbox", { name: text("reenroll.token"), exact: true });
  await open();
  await page.getByText(text("reenroll.paired_already"), { exact: true }).waitFor();
  const before = await keyOfMember();
  await shootThis("token");
  // AC2: the token and then the passphrase. The answer to the token is lost, and the page still has it.
  const isAnswer = (response) => new URL(response.url()).pathname === routes.openReenrollment.path;
  for (;;) {
    const answer = page.waitForResponse(isAnswer);
    await lose(routes.openReenrollment.path);
    await field.fill(token);
    await button("recovery.token.give").click();
    if ((await answer).status() !== 429) {
      break;
    }
    // As in giveOnceItMay, but the page did not see that answer, and a browser keeps no body that nobody read.
    await new Promise((resolve) => setTimeout(resolve, 30_000));
  }
  await shown("reenroll.passphrase", { name: "Ella" });
  const secret = page.getByLabel(text("enroll.passphrase.field"), { exact: true });
  const prove = async (typed) => {
    await secret.fill(typed);
    await button("recovery.token.give").click();
  };
  await prove("quartz umbrella ninety candle");
  await says("reenroll.passphrase.wrong");
  assert.equal(await secret.inputValue(), "", "it does not stay on the screen");
  await shootThis("passphrase");
  const passkeyNext = page.getByRole("heading", { level: 2, name: text("reenroll.passkey", { name: "Ella" }), exact: true });
  const tooSoon = page.getByRole("status").getByText(text("error.unlock.too_soon"), { exact: true });
  while (!(await passkeyNext.isVisible())) {
    await prove(ella.passphrase);
    await passkeyNext.or(tooSoon).waitFor();
    await new Promise((resolve) => setTimeout(resolve, 300));
  }

  // The authenticator that has their passkey makes no other. A new one does.
  await button("reenroll.passkey.make").click();
  await says("reenroll.passkey.held");
  await shootThis("passkey");
  await held.plug();
  // An answer that is lost leaves a browser that has no key for what the Core took: both are made again.
  await lose(routes.takeReenrollmentPasskey.path);
  await button("reenroll.passkey.make").click();
  await page.getByText(text("reenroll.passkey.again"), { exact: true }).waitFor();
  await held.plug();
  await button("reenroll.passkey.make").click();
  await shown("reenroll.destination");
  assert.equal(await keyOfMember(), before, "what signs them in is as it was");

  // AC3: the page comes back to where it was when a phone dropped it, before the test and after.
  await open();
  await shown("reenroll.destination");
  await shootThis("destination");
  await button("alerts.there.send").click();
  const reference = page.getByRole("textbox", { name: text("alerts.reference"), exact: true });
  await reference.waitFor();
  await open();
  await reference.waitFor();
  const isTest = (one) => /\(\w{8}\)$/.test(one.text);
  const last = (await host({ pushed: {} })).findLast(isTest);
  await reference.fill("22222222");
  await button("alerts.check").click();
  await says("error.push.reference");
  await reference.fill(last.text.match(/\((\w{8})\)$/)[1]);
  await button("alerts.check").click();

  // AC4: nothing is ticked, also after a try that did not arrive. What is ticked is what is sent.
  await shown("reenroll.keep");
  const ticks = page.getByRole("checkbox");
  const ticked = page.locator("input:checked");
  assert.deepEqual([await ticks.count(), await ticked.count()], [1, 0]);
  await page.getByText(text("reenroll.keep.this"), { exact: true }).waitFor();
  await shootThis("keep");
  await ticks.check();
  await page.evaluate((path) => {
    const real = globalThis.fetch;
    globalThis.fetch = async (asked, options) => {
      if (asked !== path) {
        return real(asked, options);
      }
      globalThis.fetch = real;
      globalThis.wouldKeep = JSON.parse(options.body).body;
      throw new TypeError("cut");
    };
  }, routes.completeReenrollment.path);
  await button("reenroll.finish").click();
  await says("recovery.in_doubt");
  const wouldKeep = await page.evaluate(() => globalThis.wouldKeep);
  assert.deepEqual([wouldKeep.passkeys.length, wouldKeep.devices], [1, []]);
  assert.equal(await ticked.count(), 0);
  // The answer is lost, and the page learns that it is done.
  await lose(routes.completeReenrollment.path);
  await button("reenroll.finish").click();
  await shown("reenroll.done");
  await shootThis("done");
  const after = await keyOfMember();
  assert.notEqual(after, before);

  // The browser is checked at the host, as one that was paired there.
  await button("reenroll.done.sign_in").click();
  await button("action.sign_in").click();
  await page.getByText(text("error.login.unchecked"), { exact: true }).waitFor();
  assert.equal(await host({ pair_sign_out: {} }), "done");
  await button("action.sign_in").click();
  const spoken = language === "fr" ? "en" : "fr";
  await page.getByRole("heading", { level: 1, name: textIn(spoken, "member.locked"), exact: true }).waitFor();
  assert.equal(await host({ pair_signed_in: {} }), true);
  const log = String(await host({ audited: {} }));
  for (const action of ["member.begin_reenrollment", "member.open_reenrollment", "member.reenroll"]) {
    assert.ok(log.includes(`${action} Done`), `${action} in ${log}`);
  }
  assert.ok(!log.includes(token) && !log.includes(ella.passphrase), log);
}

/** Story 9.5, in the page `where` of a browser that has nothing of the instance. `token` is the one that root was given. */
async function addAdult(where, give, token) {
  const pressed = (key) => where.getByRole("button", { name: text(key), exact: true });
  const told = (key) => where.getByRole("status").getByText(text(key), { exact: true }).waitFor();
  const shootThere = (name) => where.screenshot({ path: `/tmp/shots/add-${browser.name}-${language}-${name}.png`, fullPage: true });
  const timeLeft = async () => {
    const words = await where.locator("vilicus-time-left p").textContent();
    const minutes = Number(/\d+/.exec(words)?.[0]);
    assert.equal(words.trim(), text("enroll.time_left", { minutes }));
    assert.ok(minutes > 0 && minutes <= 15, words);
  };
  await give("000G-40R4-0M30-E209-185G-R38E-1XHC");
  await told("enroll_host.token.refused");
  // Somebody stopped at the last step in this tab before, with a topic that their phone has.
  await where.evaluate(() => {
    sessionStorage.setItem("vilicus-topic-member", "topic-of-somebody-else");
    sessionStorage.setItem("vilicus-test-sent-member", "");
  });
  // AC6: how long all of it may take still, from here to the last step, and for a page that is loaded again.
  for (const _ of ["first", "again"]) {
    await give(token);
    await where.getByRole("heading", { level: 2, name: text("enroll_host.passkey", { name: "Bob" }), exact: true }).waitFor();
    await timeLeft();
  }
  await shootThere("passkey");
  await pressed("enroll_host.make").click();
  await title("enroll.passphrase", where).waitFor();
  await timeLeft();
  await shootThere("passphrase");
  const chosen = randomBytes(24).toString("hex").match(/.{8}/g).join(" ");
  for (const field of ["enroll.passphrase.field", "enroll.passphrase.again"]) {
    await where.getByLabel(text(field), { exact: true }).fill(chosen);
  }
  await pressed("enroll.passphrase.give").click();
  await title("enroll.secret", where).waitFor();
  await timeLeft();
  const shown = where.waitForResponse((response) => new URL(response.url()).pathname === routes.beginRecoverySecret.path);
  await pressed("enroll.secret.show").click();
  const { groups } = await (await shown).json();
  const secret = await where.locator(".secret").textContent();
  await pressed("setup.secret.written").click();
  for (const [each, group] of groups.entries()) {
    await where.getByRole("textbox").nth(each).fill(secret.split("-")[group - 1]);
  }
  await pressed("setup.secret.confirm").click();
  await title("enroll.destination", where).waitFor();
  await timeLeft();
  const before = (await host({ pushed: {} })).length;
  await where.getByRole("radio", { name: text("alerts.server.offered"), exact: true }).check();
  const topic = await where.locator("code").textContent();
  assert.notEqual(topic, "topic-of-somebody-else");
  await pressed("alerts.send").click();
  const reference = where.getByRole("textbox", { name: text("alerts.reference"), exact: true });
  await reference.waitFor();
  await reference.fill(await arrivedAt(topic, before + 1));

  // Another tab stands at the same step, on a device whose clock goes ahead. It asks Vilicus, and the step stays.
  const tab = await where.context().newPage();
  await tab.clock.install();
  const opens = async () => {
    await tab.goto(`${ORIGIN}/`);
    await title("enroll.destination", tab).waitFor();
  };
  const runsOut = async () => {
    const asked = tab.waitForResponse((response) => new URL(response.url()).pathname === routes.session.path);
    await tab.clock.fastForward("16:00");
    await asked;
  };
  await opens();
  await runsOut();
  await tab.locator("vilicus-time-left p").getByText(text("enroll.time_over"), { exact: true }).waitFor();
  await title("enroll.destination", tab).waitFor();
  await opens();
  await pressed("alerts.check").click();
  await title("session.signed_in", where).waitFor();
  // The time runs out there once they are a member by the first tab: nobody is told that nothing is stored.
  await runsOut();
  await title("session.signed_in", tab).waitFor();
  assert.equal(await tab.locator("vilicus-time-left").count(), 0);
  await tab.close();
  // AC4: they have their own data, and none of the household's. The time is over with the enrollment.
  await where.getByText(text("member.no_household"), { exact: true }).waitFor();
  assert.equal(await where.locator("vilicus-time-left").count(), 0);
  await shootThere("added");

  // Root has them sign in once more, and nobody else is added before it.
  const unchecked = await host({ add_adult: { name: "Cleo", language, passphrase: ella.passphrase } });
  assert.deepEqual(unchecked, { refused: "admin.added_unchecked" });
  assert.equal(await host({ added_sign_out: {} }), "done");
  assert.equal(await host({ added_signed_in: {} }), false);
  await where.goto(`${ORIGIN}/`);
  await pressed("action.sign_in").click();
  await title("session.signed_in", where).waitFor();
  await where.getByText(text("member.no_household"), { exact: true }).waitFor();
  assert.equal(await host({ added_signed_in: {} }), true);
  const log = String(await host({ audited: {} }));
  for (const one of [token, chosen, secret, ella.passphrase]) {
    assert.ok(!log.includes(one));
  }
}

test(`Story 11.10: a member reads what the audit log says of them, in ${browser?.name}`, async () => {
  await readTheAuditLog();
  assert.deepEqual(faults, []);
});

test(`Story 9.9: a member changes their passkeys, passphrase, language and destination, in ${browser?.name}`, async () => {
  await changeAccount();
  assert.deepEqual(faults, []);
});

test(`Story 11.8: the administrator sees how the account of each member stands, in ${browser?.name}`, async () => {
  await listMembers();
  assert.deepEqual(faults, []);
});

/**
 * The first member, once there is one, whose passkey is the one that the authenticator has: what they unlock with,
 * and the passkeys of them and of the administrator.
 */
const ella = {};

/** Story 9.3: the member that {@link enrollFirstMember} left, whose data is unlocked and who is signed out. */
async function unlockAndLock() {
  const spoken = language === "fr" ? "en" : "fr";
  const said = (key, ...given) => textIn(spoken, key, ...given);
  const pressed = (key, where = page) => where.getByRole("button", { name: said(key), exact: true });
  const shown = (key, where = page) => where.getByRole("heading", { level: 1, name: said(key), exact: true });
  const told = (key) => page.getByRole("status").getByText(said(key), { exact: true });
  const left = (hours, where = page) => where.getByText(said("window.left.hours", { hours, minutes: 0 }), { exact: true });
  const typed = async (passphrase) => {
    await page.getByLabel(said("enroll.passphrase.field"), { exact: true }).fill(passphrase);
    await pressed("unlock.give").click();
  };
  await page.goto(`${ORIGIN}/`);
  await button("action.sign_out").click();
  await title("session.signed_out").waitFor();
  await button("action.sign_in").click();
  await shown("session.signed_in").waitFor();
  await shoot("unlocked");

  // "Lock now" is on every page, one that is not there too.
  await page.goto(`${ORIGIN}/nowhere`);
  await shown("page.not_found").waitFor();
  await shoot("unlocked-nowhere");
  await pressed("window.lock").click();
  await pressed("window.lock").waitFor({ state: "detached" });
  await page.goto(`${ORIGIN}/`);
  await shown("member.locked").waitFor();
  await page.getByText(said("member.locked.explanation"), { exact: true }).waitFor();
  await shoot("locked");

  // Five wrong ones in a row, each after its wait, and a passkey is due. The Core says when it looked at one.
  const looked = [];
  while (looked.length < 5) {
    const answer = page.waitForResponse((response) => new URL(response.url()).pathname === routes.unlock.path);
    await typed("nobody chose this one");
    const { code } = await (await answer).json();
    if (code === "unlock.too_soon") {
      await told("error.unlock.too_soon").waitFor();
      await new Promise((resolve) => setTimeout(resolve, 300));
    } else {
      looked.push(code);
      await (looked.length < 5 ? told("error.unlock.passphrase") : shown("session.unproven")).waitFor();
    }
  }
  assert.deepEqual(looked, [...Array(4).fill("unlock.passphrase"), "unlock.tries_used"]);
  await told("error.unlock.tries_used").waitFor();
  await shoot("tries-used");
  await pressed("action.prove").click();
  await shown("member.locked").waitFor();

  // The right one, for an hour, once the wait after the fifth is over.
  await page.getByRole("radio", { name: said("unlock.hours", { hours: 1 }), exact: true }).check();
  while (!(await left(1).isVisible())) {
    const answer = page.waitForResponse((response) => new URL(response.url()).pathname === routes.unlock.path);
    await typed(ella.passphrase);
    const { code } = await (await answer).json();
    if (code === undefined) {
      break;
    }
    assert.equal(code, "unlock.too_soon");
    await new Promise((resolve) => setTimeout(resolve, 300));
  }
  await left(1).waitFor();
  await shown("session.signed_in").waitFor();

  // Another end, and what it was is over.
  await pressed("unlock.another").click();
  await page.getByRole("radio", { name: said("unlock.hours", { hours: 4 }), exact: true }).check();
  await page.getByLabel(said("enroll.passphrase.field"), { exact: true }).fill(ella.passphrase);
  await shoot("another-end");
  await pressed("unlock.change").click();
  await left(4).waitFor();

  // Another tab shows the same, and that it is over once it is locked here.
  const beside = await page.context().newPage();
  await beside.goto(`${ORIGIN}/`);
  await left(4, beside).waitFor();
  // So does one at an address that has no page, without being looked at again.
  const nowhere = await page.context().newPage();
  await nowhere.goto(`${ORIGIN}/nowhere`);
  await left(4, nowhere).waitFor();
  await page.bringToFront();
  await pressed("window.lock").click();
  await shown("member.locked").waitFor();
  await beside.bringToFront();
  await shown("member.locked", beside).waitFor(BY_ITSELF);
  await beside.close();
  await pressed("window.lock", nowhere).waitFor({ ...BY_ITSELF, state: "detached" });
  await nowhere.close();

  const log = String(await host({ audited: {} }));
  for (const action of ["member.unlock", "member.extend_unlock", "member.lock"]) {
    assert.ok(log.includes(`${action} Done`), `${action} in ${log}`);
  }
  assert.ok(!log.includes(ella.passphrase) && !answers.join().includes(ella.passphrase));
}

/** Story 9.9: the member has one passkey, and {@link readTheAuditLog} left the administrator signed in. */
async function changeAccount() {
  const other = language;
  let spoken = language === "fr" ? "en" : "fr";
  const said = (key, ...given) => textIn(spoken, key, ...given);
  const pressed = (key) => page.getByRole("button", { name: said(key), exact: true });
  const shown = (key, level = 1) => page.getByRole("heading", { level, name: said(key), exact: true });
  const told = (key) => page.getByRole("status").getByText(said(key), { exact: true }).waitFor();
  const radio = (key) => page.getByRole("radio", { name: said(key), exact: true });
  const typed = (key, value) => page.getByLabel(said(key), { exact: true }).fill(value);
  const back = async () => {
    await pressed("profile.back").click();
    await shown("profile.title").waitFor();
  };
  const confirms = async (passkey) => {
    await shown("confirm.waiting").waitFor();
    if (passkey !== undefined) {
      await held.holds(passkey);
    }
    await pressed("action.confirm").click();
    await shown("confirm.done").waitFor();
  };
  const unlock = async (passphrase) => {
    await page.goto(`${ORIGIN}/`);
    await shown("member.locked").waitFor();
    await typed("enroll.passphrase.field", passphrase);
    await pressed("unlock.give").click();
    await shown("session.signed_in").waitFor();
  };
  const goToProfile = async () => {
    await page.goto(`${ORIGIN}/profile`);
    await shown("profile.title").waitFor();
  };
  const passkeys = page.locator("ul.passkeys > li");
  /** What the page reads by itself has more behind the path. */
  const isOfSession = (url) => url.pathname === routes.session.path;

  const [administrates] = await held.passkeys();
  await page.goto(`${ORIGIN}/`);
  await button("action.sign_out").click();
  await title("session.signed_out").waitFor();
  await held.holds(ella.belongs);
  await button("action.sign_in").click();
  await shown("session.signed_in").waitFor();
  await pressed("window.lock").click();

  // AC7: somebody with one passkey is told why another one is good, and is led to where they add it.
  await shown("member.locked").waitFor();
  await shown("notice.one_passkey", 2).waitFor();
  await shoot("one-passkey");
  await pressed("notice.one_passkey.go").click();
  await shown("profile.title").waitFor();
  await page.getByText(said("profile.passphrase.locked"), { exact: true }).waitFor();
  assert.equal(await passkeys.count(), 1);
  assert.equal(await pressed("profile.passkey.remove").count(), 0, "the last one stays");
  await shoot("profile");

  // Whoever is not admitted to the household is told when they can change their passphrase, and what to do meanwhile.
  const read = page.waitForResponse((response) => new URL(response.url()).pathname === routes.session.path);
  await goToProfile();
  const answer = await (await read).json();
  assert.equal(answer.account.value.has_household, true);
  answer.account.value.has_household = false;
  await page.route(isOfSession, (route) => route.fulfill({ json: answer }));
  await goToProfile();
  await page.getByText(said("profile.passphrase.not_admitted"), { exact: true }).waitFor();
  await page.getByText(said("profile.passphrase.not_admitted.meanwhile"), { exact: true }).waitFor();
  assert.equal(await page.getByText(said("profile.passphrase.locked"), { exact: true }).count(), 0);
  await shoot("profile-not-admitted");
  await page.unroute(isOfSession);
  await goToProfile();
  await page.getByText(said("profile.passphrase.locked"), { exact: true }).waitFor();

  // AC1: the device that has one makes no other. Another one does, and the first confirms it.
  await pressed("profile.add").click();
  await told("profile.add.held");
  const [first] = await held.passkeys();
  await held.plug();
  await pressed("profile.add").click();
  await shown("confirm.waiting").waitFor();
  const [second] = await held.passkeys();
  assert.notEqual(second.credentialId, first.credentialId);
  await shoot("add-passkey");
  await confirms(first);
  await back();
  await passkeys.first().waitFor();
  assert.equal(await passkeys.count(), 2);
  await shoot("two-passkeys");
  await page.goto(`${ORIGIN}/`);
  await shown("member.locked").waitFor();
  assert.equal(await shown("notice.one_passkey", 2).count(), 0);

  // The first goes, confirmed with the one that is kept.
  await goToProfile();
  await pressed("profile.passkey.remove").first().click();
  await shown("confirm.waiting").waitFor();
  await shoot("remove-passkey");
  await confirms(second);
  await back();
  await passkeys.first().waitFor();
  assert.equal(await passkeys.count(), 1);

  // AC6: the page is in the other language at once, and nothing is confirmed. One that Vilicus did not take is not chosen.
  const [spokenNow, asked] = spoken === "fr" ? ["french", "english"] : ["english", "french"];
  await page.route(`**${routes.setLanguage.path}`, (route) => route.abort());
  await radio(`enroll.language.${asked}`).click();
  await page.locator(".said .wrong").waitFor();
  assert.equal(await radio(`enroll.language.${spokenNow}`).isChecked(), true);
  assert.equal(await page.locator("html").getAttribute("lang"), spoken);
  await page.unroute(`**${routes.setLanguage.path}`);
  await radio(other === "fr" ? "enroll.language.french" : "enroll.language.english").check();
  spoken = other;
  await shown("profile.title").waitFor();
  assert.equal(await page.locator("html").getAttribute("lang"), spoken);
  await shoot("profile-other-language");

  // AC2: another passphrase, in the place of the one there is.
  await unlock(ella.passphrase);
  await goToProfile();
  const fill = async (current, chosen, known) => {
    await pressed("passphrase.title").click();
    await shown("passphrase.title").waitFor();
    await radio(known).check();
    await typed("passphrase.current", current);
    await typed("passphrase.chosen", chosen);
    await typed("enroll.passphrase.again", chosen);
  };
  const change = async (...given) => {
    await fill(...given);
    await shoot("passphrase");
    await pressed("enroll.passphrase.give").click();
  };
  const [next, last] = [0, 1].map(() => randomBytes(24).toString("hex").match(/.{8}/g).join(" "));
  await change(ella.passphrase, ella.passphrase, "passphrase.known.no");
  await told("error.passphrase.unchanged");
  await back();
  // Vilicus is away for a moment as the page looks again: what is typed stays.
  await fill(ella.passphrase, next, "passphrase.known.no");
  const isLooking = (url) => [routes.instance.path, routes.session.path].includes(url.pathname);
  await page.route(isLooking, (route) => route.abort());
  const looked = page.waitForEvent("requestfailed", (request) => isLooking(new URL(request.url())));
  await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange", { bubbles: true })));
  await looked;
  // What the page makes of it is there with the next frame.
  await page.evaluate(() => new Promise((seen) => requestAnimationFrame(() => setTimeout(seen))));
  await shown("passphrase.title").waitFor();
  assert.equal(await page.getByLabel(said("passphrase.chosen"), { exact: true }).inputValue(), next);
  await page.unroute(isLooking);
  // Nor does a passkey that is due take it away before they give it: then it is asked for.
  const due = { code: "session.unproven", message_key: "error.session.unproven", retry_class: "not_retryable" };
  const isDue = (route) => route.fulfill({ status: 403, contentType: "application/json", body: JSON.stringify(due) });
  await page.route(isOfSession, isDue);
  await page.route(`**${routes.changePassphrase.path}`, isDue);
  const told403 = page.waitForResponse((response) => new URL(response.url()).pathname === routes.session.path);
  await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange", { bubbles: true })));
  await (await told403).finished();
  await page.evaluate(() => new Promise((seen) => requestAnimationFrame(() => setTimeout(seen))));
  assert.equal(await page.getByLabel(said("passphrase.chosen"), { exact: true }).inputValue(), next);
  await pressed("enroll.passphrase.give").click();
  await shown("session.unproven").waitFor();
  await page.unroute(isOfSession);
  await page.unroute(`**${routes.changePassphrase.path}`);
  await goToProfile();
  await fill(ella.passphrase, next, "passphrase.known.no");
  // A lock is no such moment: the change is over, and the page says it.
  await pressed("window.lock").click();
  await told("passphrase.over");
  await shown("profile.title").waitFor();
  await unlock(ella.passphrase);
  await goToProfile();
  await change(ella.passphrase, next, "passphrase.known.no");
  await confirms();
  await page.getByText(said("passphrase.done"), { exact: true }).waitFor();
  await back();
  await pressed("window.lock").click();
  await page.getByText(said("profile.passphrase.locked"), { exact: true }).waitFor();
  await unlock(next);

  // Somebody may know it: a new paper, and the data is locked until the new passphrase is given.
  const writesPaper = async () => {
    await change(next, last, "passphrase.known.yes");
    await shown("passphrase.paper").waitFor();
    await shoot("new-paper");
    await pressed("enroll.secret.show").click();
    const secret = await page.locator(".secret").textContent();
    assert.match(secret, /^R/);
    await pressed("setup.secret.written").click();
    const { groups } = JSON.parse(answers.findLast((answer) => answer.includes(secret))).value;
    for (const right of [false, true]) {
      for (const [each, group] of groups.entries()) {
        await page.getByRole("textbox").nth(each).fill(right ? secret.split("-")[group - 1] : "00000");
      }
      await pressed("setup.secret.confirm").click();
      await (right ? shown("confirm.waiting").waitFor() : told("error.setup.secret_not_copied"));
    }
    await page.getByText(said("passphrase.confirm.keys"), { exact: true }).waitFor();
    return secret;
  };
  // What becomes of the two papers is said for each end, and the former text, which was of a change to come, is gone.
  const failed = { code: "step_up.failed", message_key: "error.step_up.failed", retry_class: "not_retryable" };
  const ends = [
    ["not_done", (route) => route.fulfill({ status: 409, contentType: "application/json", body: JSON.stringify(failed) })],
    ["in_doubt", (route) => route.abort()],
  ];
  for (const [end, answer] of ends) {
    await goToProfile();
    await writesPaper();
    await page.route(`**${routes.stepUp.path}`, answer);
    await pressed("action.confirm").click();
    await shown(`confirm.${end}`).waitFor();
    await page.getByText(said(`passphrase.${end}.keys`), { exact: true }).waitFor();
    assert.equal(await page.getByText(said("passphrase.confirm.keys"), { exact: true }).count(), 0);
    await shoot(`keys-${end}`);
    await page.unroute(`**${routes.stepUp.path}`);
  }
  await goToProfile();
  const secret = await writesPaper();
  await shoot("confirm-keys");
  await confirms();
  await page.getByText(said("passphrase.done.keys"), { exact: true }).waitFor();
  await unlock(last);

  // AC5: where they are alerted, after a confirmation and a test that arrived.
  await goToProfile();
  await pressed("alerts.change").click();
  await shown("alerts.change").waitFor();
  await radio("alerts.server.app").check();
  const topic = await page.locator("code").textContent();
  await pressed("alerts.send").click();
  await shown("confirm.waiting").waitFor();
  await pressed("action.confirm").click();
  const reference = page.getByRole("textbox", { name: said("alerts.reference"), exact: true });
  await reference.waitFor();
  await reference.fill(await referenceAt(topic));
  await shoot("destination-of-member");
  await pressed("alerts.check").click();
  await shown("profile.title").waitFor();
  await page.getByText("ntfy.sh", { exact: true }).waitFor();

  const log = String(await host({ audited: {} }));
  for (const action of [
    "member.add_passkey", "member.remove_passkey", "member.change_passphrase", "member.change_destination", "member.destination",
  ]) {
    assert.ok(log.includes(`${action} Done`), `${action} in ${log}`);
  }
  for (const each of [next, last, secret]) {
    assert.ok(!log.includes(each));
  }
  assert.ok(!answers.join().includes(last));

  // What comes after finds them in the language they had, with what they have now, and the administrator signed in.
  spoken = language === "fr" ? "en" : "fr";
  await page.getByRole("radio", { name: text(spoken === "fr" ? "enroll.language.french" : "enroll.language.english"), exact: true }).check();
  await shown("profile.title").waitFor();
  ella.passphrase = last;
  [ella.belongs] = await held.passkeys();
  await page.goto(`${ORIGIN}/`);
  await pressed("action.sign_out").click();
  // Signed out, the page speaks as the browser does.
  await title("session.signed_out").waitFor();
  await held.holds(administrates);
  await button("action.administer").click();
  await title("session.signed_in").waitFor();
}

/** Story 11.10: the member that {@link unlockAndLock} left, whose data is locked, unlocks it and reads. */
async function readTheAuditLog() {
  const spoken = language === "fr" ? "en" : "fr";
  const said = (key, ...given) => textIn(spoken, key, ...given);
  const pressed = (key) => page.getByRole("button", { name: said(key), exact: true });
  const shown = (key) => page.getByRole("heading", { level: 1, name: said(key), exact: true });
  const entries = page.getByRole("listitem");
  const { member } = JSON.parse(answers.findLast((answer) => answer.includes('"proof_minutes":')));
  let planted = 0;
  const plant = async (asked, by) => {
    planted += 1;
    const id = `017f22e2-79b0-7cc3-98c4-${planted.toString(16).padStart(12, "0")}`;
    const [[kind, given]] = Object.entries(asked);
    await host({ [kind]: { id, member: by, ...given } });
  };
  const stranger = "017f22e2-79b0-7cc3-98c4-dc0c0c0739aa";

  // Locked, it says nothing of what is there.
  await page.goto(`${ORIGIN}/audit-log`);
  await shown("audit.title").waitFor();
  await page.getByText(said("audit.locked"), { exact: true }).waitFor();
  assert.equal(await entries.count(), 0);
  await shoot("audit-log-locked");
  await page.getByRole("link", { name: said("not_found.home"), exact: true }).click();
  await shown("member.locked").waitFor();
  const unlock = async () => {
    while (!(await shown("session.signed_in").isVisible())) {
      const answer = page.waitForResponse((response) => new URL(response.url()).pathname === routes.unlock.path);
      await page.getByLabel(said("enroll.passphrase.field"), { exact: true }).fill(ella.passphrase);
      await pressed("unlock.give").click();
      if ((await (await answer).json()).code === undefined) {
        await shown("session.signed_in").waitFor();
      }
    }
  };
  await unlock();

  // AC1, AC2 and AC3: their unlock, a command of root, a tool call that was refused, and a server of the household; and
  // nothing of somebody else.
  await plant({ refuse_tool: { action: "tasks.of_somebody_else" } }, stranger);
  for (let more = 0; more < 30; more += 1) {
    await plant({ refuse_tool: { action: "tasks.earlier" } }, member);
  }
  await plant({ refuse_tool: { action: "tasks.of_somebody_else" } }, stranger);
  await plant({ refuse_tool: { action: "tasks.delete" } }, member);
  await plant({ name_server: { host: "push.home.arpa" } }, stranger);
  await page.getByRole("link", { name: said("audit.title"), exact: true }).click();
  await shown("audit.title").waitFor();
  assert.ok(await shown("audit.title").evaluate((title) => title.matches(":focus")), "a reader starts at the title");
  const named = entries.filter({ hasText: said("audit.did.instance.name_private_destination") });
  await named.getByText("push.home.arpa", { exact: true }).waitFor();
  await named.getByText("10.0.0.0/24", { exact: true }).waitFor();
  await named.getByText(said("audit.by", { who: said("audit.by.administrator") }), { exact: true }).waitFor();
  const refused = entries.filter({ hasText: "tasks.delete" });
  for (const words of [
    said("audit.action.unknown"),
    said("audit.by", { who: said("audit.by.AiTask") }),
    said("audit.at", { when: new Date(0) }),
    said("audit.tier.2"),
  ]) {
    await refused.getByText(words, { exact: true }).waitFor();
  }
  await refused.getByText("policy.denied", { exact: true }).waitFor();
  await refused.getByText(said("audit.parameters"), { exact: true }).click();
  await refused.getByText(said("audit.parameters.explanation"), { exact: true }).waitFor();
  await shoot("audit-log");
  const first = await entries.count();
  assert.equal(first, 25);

  // What is added meanwhile does not move the pages, and what came before is there, once each.
  await plant({ refuse_tool: { action: "tasks.meanwhile" } }, member);
  while (await pressed("audit.earlier").isVisible()) {
    const count = await entries.count();
    await pressed("audit.earlier").click();
    await page.waitForFunction((count) => {
      const shell = document.querySelector("vilicus-shell").shadowRoot.querySelector("vilicus-audit-log").shadowRoot;
      return shell.querySelectorAll("li").length > count;
    }, count);
  }
  assert.equal(await entries.filter({ hasText: "tasks.earlier" }).count(), 30);
  assert.equal(await entries.filter({ hasText: "tasks.meanwhile" }).count(), 0);
  for (const action of ["member.unlock", "bootstrap.token"]) {
    assert.ok(await entries.filter({ hasText: said(`audit.did.${action}`) }).count() > 0, action);
  }
  // Their passphrase was typed on the server to add somebody (Story 9.5), and it is not said that they did it.
  const typed = entries.filter({ hasText: said("audit.did.member.authorize_addition") });
  const byThem = typed.getByText(said("audit.by", { who: said("audit.by.at_host") }), { exact: true });
  assert.ok(await typed.count() > 0);
  assert.equal(await byThem.count(), await typed.count());
  assert.ok(!answers.join().includes("tasks.of_somebody_else"));
  // AC4: what the head hash is for, and the sink without its place: the administrator set one before.
  for (const key of ["audit.head.title", "audit.head.explanation", "audit.head.information", "audit.sink.title"]) {
    await page.getByText(said(key), { exact: true }).waitFor();
  }
  const view = JSON.parse(answers.findLast((answer) => answer.includes('"head_hash"')));
  await page.getByText(view.head_hash, { exact: true }).waitFor();
  assert.notEqual(view.sink.kind, "absent");
  assert.ok(!JSON.stringify(view).includes("sink.example.org"));
  await shoot("audit-log-whole");

  await pressed("audit.latest").click();
  await entries.filter({ hasText: "tasks.meanwhile" }).waitFor();
  assert.equal(await entries.count(), first);

  // The entries leave the page with the lock.
  await pressed("window.lock").click();
  await page.getByText(said("audit.locked"), { exact: true }).waitFor();
  assert.equal(await entries.count(), 0);

  // Nor do they stay for another account of this browser. Another tab signs the member out and the administrator in while
  // this one is not seen, which hears of neither: once it is seen again, the session is that of somebody else.
  const isSeen = (seen) =>
    page.evaluate((seen) => {
      Object.defineProperty(document, "hidden", { value: !seen, configurable: true });
      document.dispatchEvent(new Event("visibilitychange", { bubbles: true }));
    }, seen);
  await page.getByRole("link", { name: said("not_found.home"), exact: true }).click();
  await shown("member.locked").waitFor();
  await unlock();
  await page.getByRole("link", { name: said("audit.title"), exact: true }).click();
  await entries.filter({ hasText: "tasks.meanwhile" }).waitFor();
  await isSeen(false);
  [ella.belongs] = await held.passkeys();
  await held.holds(ella.administrates);
  const beside = await page.context().newPage();
  const goOn = await held.shareWith(beside);
  await beside.goto(`${ORIGIN}/`);
  await beside.getByRole("button", { name: said("action.sign_out"), exact: true }).click();
  await title("session.signed_out", beside).waitFor();
  await beside.getByRole("button", { name: text("action.administer"), exact: true }).click();
  await title("session.signed_in", beside).waitFor();
  await goOn();
  assert.ok(await entries.filter({ hasText: "tasks.meanwhile" }).count() > 0, "the page heard of it, and this shows nothing");
  await isSeen(true);
  await title("audit.title").waitFor();
  await entries.filter({ hasText: text("audit.did.instance.name_private_destination") }).first().waitFor();
  assert.equal(await entries.filter({ hasText: "tasks." }).count(), 0);
  await beside.close();
}

/**
 * Story 11.8: {@link changeAccount} left the administrator signed in, and the data of the member unlocked. It ends with
 * the member suspended, so it is the last.
 */
async function listMembers() {
  const spoken = language === "fr" ? "en" : "fr";
  const pressed = (key) => page.getByRole("button", { name: textIn(spoken, key), exact: true });
  const [administrates] = await held.passkeys();
  // AC4: the page is not there for a member, and the Core refuses what it would show.
  await page.goto(`${ORIGIN}/`);
  await button("action.sign_out").click();
  await title("session.signed_out").waitFor();
  await held.holds(ella.belongs);
  await button("action.sign_in").click();
  await pressed("window.lock").waitFor();
  await page.goto(`${ORIGIN}/members`);
  await page.getByRole("heading", { level: 1, name: textIn(spoken, "page.not_found"), exact: true }).waitFor();
  await page.goto(`${ORIGIN}/`);
  await pressed("action.sign_out").click();
  await title("session.signed_out").waitFor();

  // AC1: what is unlocked stays so without a session, and the administrator reads that. A passkey counts its uses, so it
  // is taken from the authenticator after each.
  [ella.belongs] = await held.passkeys();
  await held.holds(administrates);
  await button("action.administer").click();
  await title("session.signed_in").waitFor();
  const reads = [];
  page.on("request", (request) => {
    const { pathname, search } = new URL(request.url());
    if (pathname === routes.members.path) {
      reads.push(search);
    }
  });
  await page.getByRole("link", { name: text("members.title"), exact: true }).click();
  await title("members.title").waitFor();
  assert.ok(await title("members.title").evaluate((shown) => shown.matches(":focus")), "a reader starts at the title");
  const rows = page.getByRole("listitem");
  const rowOf = (name) => rows.filter({ has: page.getByText(name, { exact: true }) });
  const stands = (name, key) => rowOf(name).getByText(text(key), { exact: true });
  await stands("Ella", "members.unlocked").waitFor();
  await stands("Ella", "members.active").waitFor();
  assert.equal(await stands("Ella", "members.waiting").count(), 0);
  // Story 9.5 left Bob, who has no key of the household.
  await stands("Bob", "members.waiting").waitFor();
  assert.equal(await rows.count(), 2);
  assert.equal(reads[0], "", "the administrator opened the page");
  await shoot("members");

  // Story 9.6: whoever was refused is not in the list any more.
  await page.goto(`${ORIGIN}/`);
  await button("action.sign_out").click();
  await title("session.signed_out").waitFor();
  const [administers] = await held.passkeys();
  await held.holds(ella.belongs);
  await button("action.sign_in").click();
  await pressed("window.lock").waitFor();
  await refuseTheAdded();
  await page.goto(`${ORIGIN}/`);
  await pressed("action.sign_out").click();
  await title("session.signed_out").waitFor();
  await held.holds(administers);
  await button("action.administer").click();
  await title("session.signed_in").waitFor();
  await page.goto(`${ORIGIN}/members`);
  await stands("Ella", "members.unlocked").waitFor();
  assert.equal(await rows.count(), 1);
  reads.length = 0;

  // AC3, with Story 10.9: the administrator stops everything from here, and the list says by itself who was locked with it.
  const notice = page.getByRole("heading", { level: 2, name: text("stop.title"), exact: true });
  await button("stop.open").click();
  await button("stop.now").click();
  await notice.waitFor(BY_ITSELF);
  await stands("Ella", "members.locked").waitFor(BY_ITSELF);
  await page.getByText(text("stopped.not_yours.admin"), { exact: true }).waitFor();
  assert.equal(await button("stopped.resume").count(), 0, "an adult resumes");
  await button("stop.open").waitFor({ state: "detached" });
  await shoot("members-stopped");

  // Root suspends them, and the page says so by itself.
  assert.equal(await host({ suspend_first_member: { passphrase: ella.passphrase } }), "done");
  await stands("Ella", "members.suspended").waitFor(BY_ITSELF);
  await stands("Ella", "members.locked").waitFor();
  assert.ok(reads.length > 0 && reads.every((search) => search === "?by-itself"), String(reads));
  await shoot("members-suspended");
}

/** Story 9.1: the administrator becomes the first member too, in the same browser, and in the other language. */
async function enrollFirstMember() {
  await page.evaluate(withAnotherTab);
  const [{ credentialId }] = await held.passkeys();
  // With the count of its signatures as it is now.
  const ofAdministration = async () => (await held.passkeys()).find((passkey) => passkey.credentialId === credentialId);
  const other = language === "fr" ? "en" : "fr";
  const said = (key, ...given) => textIn(other, key, ...given);
  const pressed = (key) => page.getByRole("button", { name: said(key), exact: true });
  const shown = (key) => page.getByRole("heading", { level: 1, name: said(key), exact: true });
  const told = (key) => page.getByRole("status").getByText(said(key), { exact: true }).waitFor();
  // The passkey of the enrollment that was left.
  let left;
  const begin = async (isOvertaken) => {
    await button("enroll.start").click();
    await title("enroll.begin").waitFor();
    await page.getByRole("textbox", { name: text("enroll.name"), exact: true }).fill(" Ella ");
    await page.getByRole("radio", { name: text(other === "fr" ? "enroll.language.french" : "enroll.language.english"), exact: true }).check();
    await shoot("enroll");
    await button("enroll.ask").click();
    // What nobody can undo is confirmed as the administrator, by the name that was typed.
    await title("confirm.waiting").waitFor();
    await page.getByText(text("enroll.confirm.for_good"), { exact: true }).waitFor();
    await page.getByText("Ella", { exact: true }).waitFor();
    await shoot("enroll-confirm");
    await button("enroll.confirm.back").click();
    assert.equal(await page.getByRole("textbox", { name: text("enroll.name"), exact: true }).inputValue(), " Ella ");
    await button("enroll.ask").click();
    await title("confirm.waiting").waitFor();
    const isConfirmed = () => page.getByRole("heading", { level: 2, name: text("enroll.confirmed"), exact: true }).waitFor();
    if (!isOvertaken) {
      // A passkey that the Core knows of nobody uses the request up. It asks again, and another one is taken.
      const administrates = await ofAdministration();
      await held.holds(left);
      await button("action.confirm").click();
      await title("confirm.not_done").waitFor();
      assert.equal(await button("action.confirm").count(), 0);
      await shoot("enroll-refused");
      await held.holds(administrates);
      await button("action.again").click();
      await title("confirm.waiting").waitFor();
    }
    await button("action.confirm").click();
    await isConfirmed();
    await shoot("enroll-confirmed");
    if (isOvertaken) {
      // Another tab enrolls somebody while the dialog of the browser is open here: what this browser keeps is theirs then.
      await page.evaluate(anotherTabGoesOn);
      await button("enroll.make").click();
      await says("device.other_session.explanation");
      const label = text("passkey.name.member", { name: "Ella", host: process.env.NAME });
      assert.deepEqual(await page.evaluate(mineAgain), { owner: "member", isTheirs: true, label });
      // Without a key that is kept, nothing is sent.
      await page.evaluate(keepNoKeyOnce);
      await button("enroll.make").click();
      await says("device.no_storage.explanation");
      // The authenticator of Chrome has room for three.
      await held.holds(await ofAdministration());
      // Nor when the other tab signed the administrator in once more: this passkey is of the session before.
      await page.evaluate(anotherTabGoesOn, "administrator");
      await button("enroll.make").click();
      await says("device.other_session.explanation");
      assert.deepEqual(await page.evaluate(mineAgain), { owner: "administrator", isTheirs: true, label });
      await held.holds(await ofAdministration());
      // Who took too long confirms again, and types nothing again.
      const late = JSON.stringify({ code: "registration.expired", message_key: "error.registration.expired", retry_class: "not_retryable" });
      await page.evaluate(answersOnce, [routes.beginMemberPasskey.path, 409, late]);
      await button("enroll.make").click();
      await says("error.registration.expired");
      assert.equal(await page.getByRole("textbox", { name: text("enroll.name"), exact: true }).inputValue(), " Ella ");
      await button("enroll.ask").click();
      await title("confirm.waiting").waitFor();
      await button("action.confirm").click();
      await isConfirmed();
    }
    await button("enroll.make").click();
    // AC6: the page is in the language of the member from the first thing it says to them.
    await shown("enroll.passphrase").waitFor();
  };
  await begin(true);
  assert.equal(await page.locator("html").getAttribute("lang"), other);
  // AC3: who stops leaves nothing, and is no member. The browser is the administrator's again.
  await pressed("enroll.leave").click();
  await title("session.signed_out").waitFor();
  assert.ok(!String(await host({ audited: {} })).includes("member.enroll Done"));
  // The administration is first, as nobody said that there is a member, and the other button is no dead end.
  await page.getByText(text("sign_in.unsettled"), { exact: true }).waitFor();
  await shoot("enroll-left");
  const administrates = await ofAdministration();
  left = (await held.passkeys()).find((passkey) => passkey.credentialId !== credentialId);
  await held.holds(left);
  const isKept = () => page.evaluate(hasMemberKey);
  // Whoever has it may be stored a moment later. So the key stays, and the page says where to go.
  await button("action.sign_in").click();
  await title("device.not_paired").waitFor();
  await page.getByText(text("sign_in.unsettled"), { exact: true }).waitFor();
  assert.equal(await isKept(), true);
  await held.holds(administrates);
  await button("action.administer").click();
  await title("setup.finished").waitFor();
  // The Core said that there is no member, so their key goes. That of a member whom another tab enrolled since stays.
  assert.equal(await isKept(), false);
  await page.evaluate(anotherTabGoesOnFirst, routes.session.path);
  await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange", { bubbles: true })));
  await page.waitForFunction(() => globalThis.turnAfter !== undefined);
  await page.evaluate(() => globalThis.turnAfter);
  assert.deepEqual(await page.evaluate(mineAgain), { owner: "member", isTheirs: true });
  await page.goto(`${ORIGIN}/`);
  await title("setup.finished").waitFor();
  await begin(false);
  await shoot("enroll-passphrase");

  // AC1: a passphrase that would be guessed is refused with a reason, and nothing goes on.
  const passphrase = async (first, second = first) => {
    await page.getByLabel(said("enroll.passphrase.field"), { exact: true }).fill(first);
    await page.getByLabel(said("enroll.passphrase.again"), { exact: true }).fill(second);
    await pressed("enroll.passphrase.give").click();
  };
  await passphrase("a", "b");
  await told("enroll.passphrase.differ");
  await passphrase("short");
  await told("error.passphrase.too_short");
  await passphrase("password password password");
  await told("error.passphrase.too_guessable");
  await shoot("enroll-passphrase-refused");
  const chosen = randomBytes(24).toString("hex").match(/.{8}/g).join(" ");
  await passphrase(chosen);
  await shown("enroll.secret").waitFor();
  await shoot("enroll-papers");

  // AC2: shown once, and typed back.
  await pressed("enroll.secret.show").click();
  await page.getByRole("heading", { level: 2, name: said("enroll.papers.new.title", { name: "Ella" }), exact: true }).waitFor();
  const secret = await page.locator(".secret").textContent();
  assert.match(secret, /^R/);
  await shoot("enroll-secret");
  await pressed("setup.secret.written").click();
  const { groups } = JSON.parse(answers.findLast((answer) => answer.includes(secret)));
  const typed = page.getByRole("textbox");
  // The administrator began to change where their own alerts go, in this very tab.
  await page.evaluate(() => sessionStorage.setItem("vilicus-topic", "topic-of-the-administrator"));
  for (const right of [false, true]) {
    for (const [each, group] of groups.entries()) {
      await typed.nth(each).fill(right ? secret.split("-")[group - 1] : "00000");
    }
    await pressed("setup.secret.confirm").click();
    await (right ? shown("enroll.destination").waitFor() : told("error.setup.secret_not_copied"));
  }
  assert.equal(answers.filter((answer) => answer.includes(secret)).length, 1);

  // AC3: the server of the administrator is offered, and nothing is stored before the reference is typed.
  await page.getByRole("radio", { name: said("alerts.server.offered"), exact: true }).check();
  const topic = await page.locator("code").textContent();
  assert.ok(!(await host({ pushed: {} })).some((sent) => JSON.stringify(sent).includes(topic)), "it is a topic of their own");
  assert.notEqual(topic, "topic-of-the-administrator");
  await page.evaluate(() => sessionStorage.removeItem("vilicus-topic"));
  await shoot("enroll-destination");
  await pressed("alerts.send").click();
  const reference = page.getByRole("textbox", { name: said("alerts.reference"), exact: true });
  await reference.fill("22222222");
  await pressed("alerts.check").click();
  await told("error.push.reference");
  assert.ok(!String(await host({ audited: {} })).includes("member.enroll Done"));
  await reference.fill(await referenceAt(topic));
  await pressed("alerts.check").click();
  await shown("session.signed_in").waitFor();
  await told("member.unlocked");
  await shoot("enrolled");

  // AC5: what the log has of it, and that no secret is in it.
  const log = String(await host({ audited: {} }));
  assert.ok(log.includes("member.enroll Done"), log);
  for (const each of [chosen, secret]) {
    assert.ok(!log.includes(each));
  }

  // One passkey for each account, on one device. Each is used alone, as whoever picks one in the dialog of the browser
  // does: a button opens its own account or none.
  await pressed("action.sign_out").click();
  await title("session.signed_out").waitFor();
  await page.getByText(text("sign_in.two"), { exact: true }).waitFor();
  await shoot("two-accounts");
  const passkeys = await held.passkeys();
  assert.equal(passkeys.length, 2);
  const isOfAdministration = (passkey) => passkey.credentialId === credentialId;
  await held.holds(passkeys.find((one) => !isOfAdministration(one)));
  await button("action.administer").click();
  await says("passkey.of_member");
  await shoot("other-account");
  await button("action.sign_in").click();
  await shown("session.signed_in").waitFor();
  await pressed("action.sign_out").click();
  await title("session.signed_out").waitFor();
  // With the count of its signatures as it is now, for what comes after.
  const [ofMember] = await held.passkeys();
  await held.holds(passkeys.find(isOfAdministration));
  await button("action.sign_in").click();
  await says("passkey.of_administration");
  await button("action.administer").click();
  await title("session.signed_in").waitFor();

  const [ofAdministrator] = await held.passkeys();

  // Whoever confirms with the other one is told which it was, and confirms again.
  await held.holds(ofMember);
  await button("replace.open").click();
  await button("replace.ask").click();
  await button("action.confirm").click();
  await title("confirm.not_done").waitFor();
  await says("passkey.of_member");
  assert.equal(await button("action.confirm").count(), 1);
  ella.passphrase = chosen;
  ella.administrates = ofAdministrator;
}

/**
 * Runs in the page before anything of it: `inKept` acts on what the browser keeps, and `theyWentOn` makes the session, which
 * is of `owner` then, and the key of a member those of another tab. That tab takes its turn for it with `inTheirTurn`, as
 * each does: a request that the page makes by itself writes the session back that it read before.
 */
function withAnotherTab() {
  globalThis.inTheirTurn = (act) => navigator.locks.request("vilicus-session", act);
  globalThis.inKept = async (act) => {
    const done = (asked) => new Promise((resolve) => asked.addEventListener("success", () => resolve(asked.result)));
    const database = await done(indexedDB.open("vilicus"));
    const result = await act(database.transaction("kept", "readwrite").objectStore("kept"), done);
    database.close();
    return result;
  };
  globalThis.theyWentOn = (owner = "member") =>
    globalThis.inKept(async (store, done) => {
      globalThis.mine = await done(store.get("session"));
      store.put({ ...globalThis.mine, id: "theirs", owner }, "session");
      await done(store.put({ id: "theirs", isUnsettled: true }, "device_member"));
    });
}

/** Runs in the page: once the next passkey is made, the session and the key of a member are those of another tab. */
function anotherTabGoesOn(owner) {
  const { create } = CredentialsContainer.prototype;
  CredentialsContainer.prototype.create = async function overtaken(options) {
    CredentialsContainer.prototype.create = create;
    const made = await create.call(this, options);
    globalThis.label = options.publicKey.user.name;
    await globalThis.inTheirTurn(() => globalThis.theyWentOn(owner));
    return made;
  };
}

/**
 * Runs in the page: the same, once the next answer of `path` is there and before the page has it, which is in the turn of
 * the page. `turnAfter` is over when the page did what it does with that answer.
 */
function anotherTabGoesOnFirst(path) {
  const { fetch } = globalThis;
  const { request } = LockManager.prototype;
  globalThis.fetch = async (asked, how) => {
    const answer = await fetch(asked, how);
    if (String(asked).split("?")[0] === path) {
      globalThis.fetch = fetch;
      await globalThis.theyWentOn();
      LockManager.prototype.request = function next(...given) {
        // Not the turn of the tab that holds the stream, which lasts.
        if (given[0] !== "vilicus-session") {
          return request.apply(this, given);
        }
        LockManager.prototype.request = request;
        const turn = request.apply(this, given);
        globalThis.turnAfter = turn.then(() => null);
        return turn;
      };
    }
    return answer;
  };
}

/**
 * Runs in the page: once the next passkey is made, another tab of this browser asked `path` for one too, and the key of a
 * member is theirs.
 */
function anotherTabBegins(path) {
  const { create } = CredentialsContainer.prototype;
  CredentialsContainer.prototype.create = async function overtaken(options) {
    CredentialsContainer.prototype.create = create;
    const made = await create.call(this, options);
    await fetch(path, { method: "POST" });
    await globalThis.inKept((store, done) => done(store.put({ id: "theirs", isUnsettled: true }, "device_member")));
    return made;
  };
}

/** Runs in the page: what there is of the key of a member. */
const memberKey = () =>
  globalThis.inKept(async (store, done) => {
    const { id, isUnsettled } = (await done(store.get("device_member"))) ?? {};
    return { id, isUnsettled };
  });

/** Runs in the page: whose session and key there are. The session is that of this tab again. */
function mineAgain() {
  const { label } = globalThis;
  delete globalThis.label;
  const putBack = async (store, done) => {
    const [{ owner }, device] = [await done(store.get("session")), await done(store.get("device_member"))];
    await done(store.put(globalThis.mine, "session"));
    return { owner, isTheirs: device?.id === "theirs", ...(label && { label }) };
  };
  return globalThis.inTheirTurn(() => globalThis.inKept(putBack));
}

/** Runs in the page: the next key is not kept, as by a browser that runs short of space. */
function keepNoKeyOnce() {
  const { put } = IDBObjectStore.prototype;
  IDBObjectStore.prototype.put = function refusing(value, key) {
    if (key === "device_member") {
      IDBObjectStore.prototype.put = put;
      throw new DOMException("full", "QuotaExceededError");
    }
    return put.call(this, value, key);
  };
}

/** Runs in the page: the next request to `path` gets this answer, and does not reach the Core. */
function answersOnce([path, status, body]) {
  const { fetch } = globalThis;
  globalThis.fetch = async (asked, how) => {
    if (String(asked).split("?")[0] !== path) {
      return fetch(asked, how);
    }
    globalThis.fetch = fetch;
    return new Response(body, { status, headers: { "content-type": "application/json" } });
  };
}

/** Runs in the page. */
const hasMemberKey = () =>
  globalThis.inKept(async (store, done) => (await done(store.get("device_member"))) !== undefined);

