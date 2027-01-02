// Story 7.3: what the client makes of an answer and of an address.
import assert from "node:assert/strict";
import { test } from "node:test";

import { routes } from "../src/api/client-api.generated.ts";
import {
  ADDITION_ENDS,
  change,
  isAnotherPasskey,
  isDeviceNonce,
  isInstanceState,
  isLoggedIn,
  isLoginChallenge,
  isLogoutScope,
  isMemberList,
  isDeviceList,
  isRemovedDevice,
  isNamedDestinations,
  isPassphraseNext,
  isPendingAdditions,
  isProfile,
  isRecoveryStep,
  isSessionState,
  isSetupMark,
  isSetupState,
  isShownSecret,
  isDestinationNext,
  isStepUpPrompt,
  isStepUpResult,
  read,
  readAtName,
  isAuditView,
} from "../src/api/request.ts";
import { whoOf } from "../src/audit-who.ts";
import { confirmationView } from "../src/confirmation.ts";
import { viewOf } from "../src/instance.ts";
import { pageAt, pages } from "../src/pages.ts";
import { checkErrorKey } from "../src/check.ts";
import { hostErrorKey, isRecoveryCode, isToken, isTooLong, keptShut, recoveryErrorKey } from "../src/recovery.ts";
import { proofView, sessionView, signedOut, signInView, unproven, unsignedView } from "../src/session.ts";
import {
  administratorErrorKey,
  codeErrorKey,
  enrollStepErrorKey,
  firstSignInView,
  mayHaveOpened,
  newTopic,
  setupView,
  understood,
} from "../src/setup.ts";
import { isAskingAllowed } from "../src/setup-policy.ts";
import { en } from "../src/text/en.ts";
import { fr } from "../src/text/fr.ts";
import { errorTextKey, unsignedTextKey } from "../src/text.ts";
import { leftUntil, nextChange, windowsBeside } from "../src/window.ts";
import * as samples from "./samples.generated.ts";

const refused = (message_key, retry_class) => ({
  kind: "refused",
  error: { code: "newer.code", message_key, retry_class },
});

const MEMBER = { kind: "member", value: { name: "Ella", language: "en", window_minutes: 720, has_household: true } };

test("an error is told by its key, and one that is not known by its retry class", () => {
  const key = (message_key, retry_class) => errorTextKey(refused(message_key, retry_class).error);
  assert.equal(key("error.core.busy", "retryable"), "error.core.busy");
  assert.equal(key("error.newer", "retryable"), "error.retryable");
  assert.equal(key("error.newer", "not_retryable"), "error.not_retryable");
  assert.equal(key("error.newer", "unknown_outcome"), "error.unknown_outcome");
  assert.equal(key("error.newer", "newer_class"), "error.unknown_outcome");
  // A key of a text that is no error, or of no text, is not one that is known.
  for (const other of ["name", "toString", "__proto__", "error.toString"]) {
    assert.equal(key(other, "retryable"), "error.retryable", other);
  }
});

test("only what may be over by itself is asked again without the member", () => {
  const again = (outcome) => viewOf(outcome).again;
  assert.equal(again({ kind: "no_answer" }), "by_itself");
  assert.equal(again({ kind: "answered", answer: { bootstrap_complete: false } }), "by_itself");
  assert.equal(viewOf({ kind: "answered", answer: { bootstrap_complete: true } }), null);
  assert.equal(again(refused("error.newer", "retryable")), "by_itself");
  assert.equal(again(refused("error.newer", "not_retryable")), "never");
  assert.equal(again(refused("error.newer", "newer_class")), "on_demand");
});

test("a member is not told to check what a request did that only read", () => {
  for (const key of ["error.core.no_answer", "error.gateway.outcome_unknown", "error.newer"]) {
    const { title, explanation } = viewOf(refused(key, "unknown_outcome"));
    assert.deepEqual([title, explanation], ["instance.failed", "error.retryable"]);
  }
});

test("an answer is taken for one only when it is of its type", () => {
  assert.ok(isInstanceState({ bootstrap_complete: true, newer: 1 }));
  for (const other of [null, undefined, "true", [], {}, { bootstrap_complete: "true" }, { bootstrap_complete: null }]) {
    assert.ok(!isInstanceState(other), JSON.stringify(other));
  }
});

test("the answers of a login are taken for ones only when they are of their types", () => {
  const cases = [
    [isLoginChallenge, { token: "a", challenge: "a", rp_id: "a", timeout_seconds: 1 }],
    [isSessionState, { member: "a", account: MEMBER, proof_minutes: 15, notices: [] }],
    [isDeviceNonce, { token: "a", nonce: "a" }],
    [isLoggedIn, { session: "a", state: { member: "a", account: MEMBER, proof_minutes: 15, notices: [] } }],
    [isLogoutScope, { kind: "this_session" }],
    [isStepUpPrompt, { request_id: "a", request: "a", challenge: "a", rp_id: "a", timeout_seconds: 1 }],
    [isNamedDestinations, { destinations: [{ host: "a", port: 1, range: "a", named_at: "a" }] }],
    [isMemberList, { members: [{ name: "a", is_unlocked: true, is_suspended: false, is_waiting: false }] }],
    [isDeviceList, { devices: [{ id: "a", paired_at: "a", is_signed_in: true, is_this: true }] }],
    [isRemovedDevice, { was_this: false }],
    [isStepUpResult, { kind: "done" }],
  ];
  for (const [isAnswer, answer] of cases) {
    assert.ok(isAnswer({ ...answer, newer: 1 }));
    assert.ok(!isAnswer(null));
    for (const field of Object.keys(answer)) {
      assert.ok(!isAnswer({ ...answer, [field]: null }), field);
      assert.ok(!isAnswer({ ...answer, [field]: undefined }), field);
    }
  }
});

test("Story 9.9: the profile, another passkey and what comes next of a passphrase are taken when they are of their types", () => {
  const passkey = { credential: "AA", registered_at: "2026-12-31T00:00:00.000Z", is_synced: false };
  const profile = { passkeys: [passkey], devices: 1 };
  const destination = { host: "push.example.org", port: 443, language: "fr", confirmed_at: passkey.registered_at, is_failing: false };
  for (const good of [profile, { ...profile, destination }, { ...profile, passkeys: [{ ...passkey, signed_in_at: passkey.registered_at }] }]) {
    assert.ok(isProfile(good), JSON.stringify(good));
  }
  for (const [each, whole] of [[passkey, (one) => ({ ...profile, passkeys: [one] })], [destination, (one) => ({ ...profile, destination: one })], [profile, (one) => one]]) {
    for (const field of Object.keys(each)) {
      assert.ok(!isProfile(whole({ ...each, [field]: null })), field);
    }
  }
  const another = {
    registration: "AA", challenge: "AA", rp_id: "a", user_handle: "AA", algorithms: [{ kind: "es256" }], held: ["AA"], timeout_seconds: 300,
  };
  assert.ok(isAnotherPasskey(another));
  for (const field of Object.keys(another)) {
    assert.ok(!isAnotherPasskey({ ...another, [field]: null }), field);
  }
  assert.ok(!isAnotherPasskey({ ...another, held: [1] }));
  const prompt = { request_id: "AA", request: "AA", challenge: "AA", rp_id: "a", timeout_seconds: 300 };
  const shown = { secret: "R0000-11111", groups: [2] };
  assert.ok(isPassphraseNext({ kind: "confirmed", value: prompt }) && isPassphraseNext({ kind: "recovery_secret", value: shown }));
  for (const other of [null, {}, { kind: "confirmed", value: shown }, { kind: "recovery_secret", value: prompt }, { kind: "newer", value: prompt }]) {
    assert.ok(!isPassphraseNext(other), JSON.stringify(other));
  }
  const state = { member: "AAAA", account: MEMBER, proof_minutes: 240 };
  for (const kind of ["one_passkey", "no_destination"]) {
    assert.ok(isSessionState({ ...state, notices: [{ kind }] }), kind);
    assert.deepEqual(sessionView({ kind: "answered", answer: { ...state, notices: [{ kind }] } }).notices, [{ kind }]);
  }
  assert.ok(!isSessionState({ ...state, notices: [{ kind: "newer" }] }));
});

test("a member list is taken for one only when each member is whole", () => {
  const whole = { name: "a", is_unlocked: true, is_suspended: false, is_waiting: false };
  for (const field of Object.keys(whole)) {
    assert.ok(!isMemberList({ members: [whole, { ...whole, [field]: undefined }] }), field);
  }
});

test("a device list is taken for one only when each device is whole, and one may never have been used", () => {
  const whole = { id: "a", paired_at: "a", signed_in_at: "a", is_signed_in: true, is_this: false };
  for (const field of Object.keys(whole)) {
    const isTaken = isDeviceList({ devices: [whole, { ...whole, [field]: undefined }] });
    assert.equal(isTaken, field === "signed_in_at", field);
  }
  assert.ok(!isDeviceList({ devices: [{ ...whole, signed_in_at: null }] }));
});

test("the additions are taken for ones only when each is whole, in a state that is known", () => {
  const whole = { member: "a", name: "a", is_own: false, may_refuse: true, enrolled_at: "a", is_checked: true, state: { kind: "due" } };
  const areTaken = (one) => isPendingAdditions({ additions: [whole, { ...whole, ...one }] });
  for (const field of Object.keys(whole)) {
    assert.ok(!areTaken({ [field]: undefined }), field);
  }
  for (const [kind, hasEnd] of Object.entries(ADDITION_ENDS)) {
    assert.ok(areTaken({ state: { kind, value: { ends_at: "a" } } }), kind);
    assert.equal(areTaken({ state: { kind } }), !hasEnd, kind);
    assert.equal(areTaken({ state: { kind, value: {} } }), !hasEnd, kind);
  }
  assert.ok(!areTaken({ state: { kind: "newer" } }));
});

test("a change is sent once, as a call in JSON, and its id is another each time", async (context) => {
  const sent = [];
  context.mock.method(globalThis, "fetch", async (path, given) => {
    sent.push({ path, ...given });
    throw new TypeError("no network");
  });
  const route = { method: "POST", path: "/api/here", changesState: true, inSession: false };
  for (let time = 0; time < 2; time += 1) {
    assert.deepEqual(await change(route, { a: 1 }, isSessionState), { kind: "no_answer" });
  }
  assert.equal(sent.length, 2);
  const [first, second] = sent.map(({ body }) => JSON.parse(body));
  assert.deepEqual(first, { call_id: first.call_id, body: { a: 1 } });
  assert.equal(first.call_id.length, samples.change.call_id.length);
  assert.notEqual(first.call_id, second.call_id);
  assert.equal(sent[0].path, route.path);
  assert.equal(sent[0].method, "POST");
  assert.equal(sent[0].redirect, "error");
  assert.deepEqual(sent[0].headers, [["content-type", "application/json"]]);
});

const ended = { kind: "refused", error: { code: "session.ended", message_key: "error.session.ended", retry_class: "not_retryable" } };

test("who is signed in is told, and what a member can do about it", () => {
  assert.equal(sessionView({ kind: "answered", answer: { member: "a", account: MEMBER, proof_minutes: 15, notices: [] } }).offer, "unlock");
  assert.equal(sessionView(ended), signedOut);
  assert.equal(signedOut.offer, "sign_in");
  // What does not say that the session is over is not taken for that.
  for (const other of [{ kind: "no_answer" }, refused("error.core.busy", "retryable"), refused("error.newer", "not_retryable")]) {
    assert.equal(sessionView(other).offer, undefined, JSON.stringify(other));
  }
});

const coded = (code) => ({
  kind: "refused",
  error: { code, message_key: `error.${code}`, retry_class: "not_retryable" },
});

test("a browser that has nothing to sign with, or whose session is of no use to it, is told what to do", () => {
  const cases = [
    [{ kind: "unsigned", why: "not_paired" }, "device.not_paired", undefined],
    [{ kind: "unsigned", why: "no_storage" }, "device.no_storage", undefined],
    [{ kind: "unsigned", why: "no_session" }, signedOut.title, "sign_in"],
    [coded("session.unproven"), "session.unproven", "prove"],
    [coded("request.replayed"), "session.lost", "sign_in"],
    [coded("request.refused"), "session.lost", "sign_in"],
    [coded("request.unsigned"), "session.lost", "sign_in"],
    [coded("session.renewed"), "session.lost", "sign_in"],
  ];
  for (const [outcome, title, offer] of cases) {
    const view = sessionView(outcome);
    assert.deepEqual([view.title, view.offer], [title, offer]);
    // Another tab may change it, so it is asked again when the page is seen.
    assert.equal(view.again, "when_seen", title);
  }
  assert.equal(sessionView(coded("request.replayed")).explanation, "error.request.replayed");
  // A tab that waited too long can try again, and nothing helps a browser without locks.
  assert.equal(sessionView({ kind: "unsigned", why: "busy" }).again, "on_demand");
  assert.equal(sessionView({ kind: "unsigned", why: "too_old" }).again, "never");
  // The Core removed the device, or never had it.
  assert.equal(signInView(coded("device.not_paired")).title, "device.not_paired");
  const refusedDevice = signInView(coded("device.refused"));
  assert.deepEqual([refusedDevice.explanation, refusedDevice.offer], ["error.device.refused", undefined]);
  assert.equal(signInView(coded("device.other_member")).explanation, "error.device.other_member");
});

test("a member who is asked whether it is still them may try again, until the session is over", () => {
  assert.equal(proofView({ kind: "answered", answer: { member: "a", account: MEMBER, proof_minutes: 15, notices: [] } }).proofMinutes, 15);
  for (const [outcome, explanation] of [
    [{ kind: "not_given" }, "passkey.not_given"],
    [coded("login.refused"), "error.login.refused"],
    [coded("login.expired"), "error.login.expired"],
    [coded("passkey.changed"), "error.passkey.changed"],
  ]) {
    assert.deepEqual(proofView(outcome), { ...unproven, explanation });
  }
  assert.equal(proofView(ended), signedOut);
  assert.equal(proofView(coded("request.replayed")).title, "session.lost");
});

test("without a store nothing of a session is sent", async (context) => {
  const fetched = context.mock.method(globalThis, "fetch", async () => assert.fail("sent"));
  const route = { method: "GET", path: "/api/here", takesId: false, changesState: false, inSession: true };
  assert.deepEqual(await read(route, isSessionState), { kind: "unsigned", why: "no_storage" });
  assert.equal(fetched.mock.callCount(), 0);
});

test("each end of a sign-in has its text, and another try where one can help", () => {
  const cases = [
    [{ kind: "answered", answer: { member: "a", account: MEMBER, proof_minutes: 15, notices: [] } }, "member.locked.explanation", "unlock"],
    [refused("error.login.refused", "not_retryable"), "error.login.refused", "sign_in"],
    [refused("error.login.expired", "not_retryable"), "error.login.expired", "sign_in"],
    [{ kind: "not_given" }, "passkey.not_given", "sign_in"],
    [{ kind: "other_address" }, "passkey.other_address", undefined],
    [{ kind: "no_passkeys" }, "passkey.none", undefined],
    [{ kind: "no_answer" }, "instance.unreachable.explanation", undefined],
  ];
  for (const [outcome, explanation, offer] of cases) {
    const view = signInView(outcome);
    assert.deepEqual([view.explanation, view.offer], [explanation, offer]);
  }
});

test("Story 8.2: how far the setup is, and nothing of it at another address", () => {
  const refusedWith = (code, retry_class) => ({ kind: "refused", error: { code, message_key: `error.${code}`, retry_class } });
  const chosen = { name: "home.example.org", certificate_source: "files", can_be_checked: false };
  const cases = [
    [{ kind: "answered", answer: { kind: "code_needed" } }, "setup.code_needed", "setup_code", "when_seen"],
    [{ kind: "answered", answer: { kind: "name_needed" } }, "setup.name_needed", "setup_name", "when_seen"],
    [{ kind: "answered", answer: { kind: "name_chosen", value: chosen } }, "setup.name_chosen", "setup_check", "when_seen"],
    [refusedWith("gateway.not_found", "not_retryable"), "instance.not_set_up", undefined, "by_itself"],
    [refusedWith("core.stopping", "retryable"), "instance.unavailable", undefined, "by_itself"],
    [{ kind: "no_answer" }, "instance.unreachable", undefined, "by_itself"],
  ];
  for (const [outcome, title, offer, again] of cases) {
    const view = setupView(outcome);
    assert.deepEqual([view.title, view.offer, view.again], [title, offer, again], JSON.stringify(outcome));
  }
  assert.ok(isSetupState({ kind: "name_needed", newer: 1 }));
  for (const other of [null, {}, { kind: "newer" }, { kind: "toString" }, { kind: null }]) {
    assert.ok(!isSetupState(other), JSON.stringify(other));
  }
});

test("Story 8.3: at the address the named instance sends the operator to its name, and there it goes on", () => {
  const outcome = { kind: "answered", answer: { kind: "named", value: { name: "home.example.org" } } };
  try {
    globalThis.location = { port: "8444" };
    const moved = setupView(outcome);
    assert.deepEqual([moved.title, moved.offer, moved.host, moved.again], ["setup.named", "setup_moved", "home.example.org", "never"]);
    globalThis.location = { port: "" };
    assert.equal(setupView(outcome).title, "setup.admin_needed");
    assert.equal(setupView(outcome).warning, undefined);
    // Story 11.4, AC4.
    outcome.answer.value.is_swap_accepted = true;
    assert.equal(setupView(outcome).warning, "setup.swap_accepted");
  } finally {
    delete globalThis.location;
  }
});

test("Story 8.4, AC10, AC11: the administrator sees the step that waits, and nothing else before it", () => {
  const cases = [
    [{ kind: "server", value: { has_code: false } }, "setup.server", "setup_server", "by_itself"],
    [{ kind: "server", value: { number: "004217", has_code: true } }, "setup.number", "setup_server", "by_itself"],
    [{ kind: "signed_in" }, "setup.server", "setup_server", "by_itself"],
    [{ kind: "destination" }, "setup.destination", "setup_destination", "never"],
    [{ kind: "backup_secret" }, "setup.secret", "setup_secret", "never"],
    [{ kind: "destination_again" }, "setup.destination_again", "destination_again", "never"],
    [{ kind: "first_member" }, "setup.finished", "finished", "when_seen"],
    [{ kind: "other_household" }, "setup.other_household", "administers", "when_seen"],
    [undefined, "session.signed_in", "administers", "when_seen"],
  ];
  for (const [setup, title, offer, again] of cases) {
    const answer = { member: "AAAA", account: { kind: "administrator" }, proof_minutes: 240, notices: [], ...(setup && { setup }) };
    assert.ok(isSessionState(answer), title);
    for (const view of [sessionView({ kind: "answered", answer }), signInView({ kind: "answered", answer })]) {
      assert.deepEqual([view.title, view.offer, view.again], [title, offer, again]);
      assert.equal(view.number, setup?.value?.number);
      assert.equal(view.advice, title === "setup.finished" ? "setup.second_passkey" : undefined);
    }
  }
  assert.ok(isInstanceState({ bootstrap_complete: false, is_proxy_silent: true }));
  assert.ok(!isInstanceState({ bootstrap_complete: false, is_proxy_silent: "yes" }));
  assert.ok(isInstanceState({ bootstrap_complete: true, is_unconfirmed: true }));
  assert.ok(!isInstanceState({ bootstrap_complete: true, is_unconfirmed: 1 }));
  for (const setup of [null, {}, { kind: "newer" }, { kind: "server" }, { kind: "server", value: { number: 4217, has_code: true } }]) {
    assert.ok(!isSessionState({ member: "AAAA", account: { kind: "administrator" }, proof_minutes: 240, notices: [], setup }), JSON.stringify(setup));
  }
  assert.ok(isShownSecret({ secret: "K0000-11111", groups: [2] }));
  for (const other of [null, {}, { secret: "K0000" }, { secret: "K0000", groups: ["2"] }, { secret: 1, groups: [] }]) {
    assert.ok(!isShownSecret(other), JSON.stringify(other));
  }
  const prompt = { request_id: "AA", request: "AA", challenge: "AA", rp_id: "home.example.org", timeout_seconds: 300 };
  for (const next of [{ kind: "typed" }, { kind: "confirmed", value: prompt }]) {
    assert.ok(isDestinationNext(next), next.kind);
  }
  for (const other of [null, {}, { kind: "sent" }, { kind: "confirmed" }, { kind: "confirmed", value: { ...prompt, request: 1 } }]) {
    assert.ok(!isDestinationNext(other), JSON.stringify(other));
  }
});

test("Story 9.1, AC6: a member is told in their language how far they are, and until when their data is open", () => {
  const account = (more) => ({
    kind: "member",
    value: { name: "Ella", language: "fr", window_minutes: 720, has_household: true, ...more },
  });
  const viewOfIt = (answer) => sessionView({ kind: "answered", answer: { member: "AAAA", proof_minutes: 240, notices: [], ...answer } });
  const server = { host: "push.example.org", port: 443 };
  for (const [enrollment, title, offer] of [
    [{ kind: "passphrase" }, "enroll.passphrase", "enroll_passphrase"],
    [{ kind: "recovery_secret" }, "enroll.secret", "enroll_secret"],
    [{ kind: "destination", value: { server } }, "enroll.destination", "enroll_destination"],
    [{ kind: "destination", value: {} }, "enroll.destination", "enroll_destination"],
  ]) {
    const answer = { member: "AAAA", account: account(), proof_minutes: 240, notices: [], enrollment };
    assert.ok(isSessionState(answer), title);
    const view = viewOfIt(answer);
    assert.deepEqual([view.title, view.offer, view.again, view.language], [title, offer, "never", "fr"]);
    assert.deepEqual(view.server, enrollment.value?.server);
    assert.equal(view.member.name, "Ella");
  }
  const before = Date.now();
  const open = viewOfIt({ account: account({ unlocked_minutes: 720 }) });
  assert.deepEqual([open.offer, open.explanation], ["unlocked", "member.unlocked"]);
  assert.ok(open.unlockedUntil.getTime() >= before + 720 * 60_000 && open.unlockedUntil.getTime() <= Date.now() + 720 * 60_000);
  const locked = viewOfIt({ account: account() });
  assert.deepEqual([locked.offer, locked.title, locked.unlockedUntil], ["unlock", "member.locked", undefined]);
  // Story 9.5: whoever is added is told by when they have to be done, and after it that the household is not open to them.
  const enrollment = { kind: "passphrase" };
  assert.equal(viewOfIt({ account: account(), enrollment }).overAt, undefined);
  const { overAt } = viewOfIt({ account: account(), enrollment, enrollment_seconds_left: 600 });
  assert.ok(overAt >= before + 600_000 && overAt <= Date.now() + 600_000);
  for (const [has_household, advice] of [[true, undefined], [false, "member.no_household"]]) {
    for (const unlocked_minutes of [undefined, 720]) {
      assert.equal(viewOfIt({ account: account({ has_household, unlocked_minutes }) }).advice, advice);
    }
  }
  // One that this page does not have, the administrator, and nobody: the browser's own.
  assert.equal(viewOfIt({ account: account({ language: "de" }) }).language, "of_browser");
  assert.equal(viewOfIt({ account: { kind: "administrator" } }).language, "of_browser");
  assert.equal(signedOut.language, "of_browser");
  // Nor does a browser that was removed go on in the language of its member.
  assert.equal(unsignedView({ kind: "unsigned", why: "not_paired" }).language, "of_browser");
  for (const code of ["device.not_paired", "device.refused"]) {
    const error = { code, message_key: `error.${code}`, retry_class: "not_retryable" };
    assert.equal(signInView({ kind: "refused", error }).language, "of_browser");
  }
  for (const other of [
    { account: undefined },
    { account: { kind: "newer" } },
    { account: { kind: "member" } },
    { account: account({ unlocked_minutes: "1" }) },
    { account: account({ window_minutes: undefined }) },
    { account: account({ has_household: undefined }) },
    { enrollment_seconds_left: "60" },
    { enrollment: { kind: "newer" } },
    { enrollment: { kind: "destination" } },
    { enrollment: { kind: "destination", value: { server: { host: "push.example.org" } } } },
  ]) {
    assert.ok(!isSessionState({ member: "AAAA", account: account(), proof_minutes: 240, notices: [], ...other }), JSON.stringify(other));
  }
});

test("Story 9.1: whoever picked the passkey of their other account is told which one it is", () => {
  const cases = [["member", "passkey.of_member"], ["administrator", "passkey.of_administration"]];
  for (const [given, explanation] of cases) {
    for (const view of [signInView, firstSignInView]) {
      const shown = view({ kind: "other_account", given });
      assert.deepEqual([shown.explanation, shown.offer], [explanation, "sign_in"]);
    }
    assert.deepEqual(proofView({ kind: "other_account", given }), { ...unproven, explanation });
    const confirmed = confirmationView({ kind: "other_account", given });
    assert.deepEqual(confirmed, { title: "confirm.not_done", explanation, isOpen: true });
  }
});

test("Story 8.4, AC3: nobody guesses the topic, and it can be typed on a phone", () => {
  const drawn = new Set(Array.from({ length: 100 }, newTopic));
  assert.equal(drawn.size, 100);
  for (const topic of drawn) {
    // 25 of 32 symbols are 125 random bits, and none of them is read as another.
    assert.match(topic, /^[a-km-np-z2-9]{5}(-[a-km-np-z2-9]{5}){4}$/);
  }
  assert.equal(new Set([...drawn].join("")).size, 33, "each symbol, and the hyphen");
});

test("Story 8.5: whoever has a code is told that it works until the server has made the next one", () => {
  const explained = (has_code) =>
    sessionView({ kind: "answered", answer: { member: "AAAA", account: { kind: "administrator" }, proof_minutes: 240, notices: [], setup: { kind: "server", value: { has_code } } } }).explanation;
  assert.equal(explained(true), "recovery.server.explanation");
  assert.equal(explained(false), "setup.server.explanation");
});

test("Story 8.4, AC11: before root confirmed the administrator, a passkey that is not accepted may be somebody else's", () => {
  const refusedWith = (code) => ({ kind: "refused", error: { code, message_key: `error.${code}`, retry_class: "not_retryable" } });
  for (const code of ["login.refused", "device.not_paired", "device.refused"]) {
    assert.equal(firstSignInView(refusedWith(code)).title, "setup.made.refused");
  }
  assert.equal(firstSignInView(refusedWith("login.expired")).title, "sign_in.failed");
  assert.equal(firstSignInView({ kind: "not_given" }).offer, "sign_in");
});

test("Story 8.4, AC10: each way in which no administrator is made is told apart", () => {
  const cases = [
    [{ kind: "not_given" }, "setup.admin.not_given"],
    [{ kind: "no_passkeys" }, "passkey.none"],
    [{ kind: "other_address" }, "passkey.other_address"],
    [{ kind: "unsigned", why: "no_storage" }, "setup.admin.no_storage"],
    [{ kind: "no_answer" }, "setup.admin.in_doubt"],
    [refused("error.gateway.outcome_unknown", "unknown_outcome"), "setup.admin.in_doubt"],
    [refused("error.registration.refused", "not_retryable"), "error.registration.refused"],
  ];
  for (const [failure, key] of cases) {
    assert.equal(administratorErrorKey(failure), key);
  }
});

test("D196: each way in which a check gives no number is told apart, and none names a way around it", () => {
  const refusedWith = (code) => ({ kind: "refused", error: { code, message_key: `error.${code}`, retry_class: "not_retryable" } });
  const cases = [
    [{ kind: "known_browser" }, "check.known_browser"],
    [{ kind: "not_given" }, "check.not_given"],
    [{ kind: "no_passkeys" }, "passkey.none"],
    [{ kind: "other_address" }, "passkey.other_address"],
    [{ kind: "no_answer" }, "error.gateway.core_unavailable"],
    [refusedWith("login.refused"), "check.refused"],
    [refusedWith("check.not_awaited"), "error.check.not_awaited"],
    [refusedWith("check.of_member"), "error.check.of_member"],
    [refusedWith("check.passkey_copied"), "error.check.passkey_copied"],
    [refusedWith("login.expired"), "error.login.expired"],
  ];
  for (const [failure, key] of cases) {
    assert.equal(checkErrorKey(failure), key);
  }
  // A page that names it is a false one, says the command. So no text of the client may.
  for (const language of ["en", "fr"]) {
    const catalog = Object.values({ en, fr }[language]).join("\n");
    assert.doesNotMatch(catalog, /nobody checked|without the check|sans (la )?vérification|press enter|appuie sur entrée/i);
  }
});

test("Story 8.5: the admin recovery code is known as such, and nothing but a token is sent", () => {
  const code = "A0000-11111-22222-33333-44444-55555-66666";
  for (const typed of [code, code.toLowerCase(), code.replaceAll("-", ""), ` ${code.replaceAll("-", " ")}\n`, code.slice(0, -1)]) {
    assert.ok(isRecoveryCode(typed), typed);
    assert.ok(!isToken(typed), typed);
  }
  // A token may begin with that letter too.
  for (const typed of ["A40G-40R4-0M30-E209-185G-R38E-1ZTN", "a4og4or4om3oe2o9i85gr38elztn", " 000G 40R4 0M30 E209 185G R38E 1XHC "]) {
    assert.ok(isToken(typed), typed);
    assert.ok(!isRecoveryCode(typed), typed);
  }
  // Nor is what is as long as one: its check digits say so. This is what the code begins with.
  const cut = code.replaceAll("-", "").slice(0, 28);
  for (const typed of [cut, "A40G-40R4-0M30-E209-185G-R38E-1ZTM", "4A0G-40R4-0M30-E209-185G-R38E-1ZTN", "U00G-40R4-0M30-E209-185G-R38E-1XHC"]) {
    assert.ok(!isToken(typed), typed);
    assert.ok(!isTooLong(typed), typed);
  }
  // A code whose first letter is wrong does not stay on the screen either.
  assert.ok(isTooLong(code.replace("A", "K")));
  for (const typed of ["", "A", "000G-40R4", code.replace("A", "K"), code.slice(0, 12)]) {
    assert.ok(!isToken(typed), typed);
    assert.ok(!isRecoveryCode(typed), typed);
  }
});

test("Story 8.5: what fails on the way back leads to the command that helps, and never to the setup", () => {
  const refusedWith = (code, retry_class = "not_retryable") => ({ kind: "refused", error: { code, message_key: `error.${code}`, retry_class } });
  const cases = [
    [refusedWith("setup.code_mistyped"), "recovery.token.mistyped"],
    [refusedWith("setup.code_refused"), "recovery.token.refused"],
    [refusedWith("setup.code_expired"), "recovery.token.expired"],
    [refusedWith("setup.code_used"), "recovery.token.used"],
    [refusedWith("setup.session_ended"), "recovery.ended"],
    [refusedWith("setup.too_many_tries", "retryable"), "recovery.too_many_tries"],
    [refusedWith("gateway.outcome_unknown", "unknown_outcome"), "recovery.in_doubt"],
    [{ kind: "no_answer" }, "recovery.in_doubt"],
    [{ kind: "not_given" }, "setup.admin.not_given"],
    [{ kind: "unsigned", why: "no_storage" }, "setup.admin.no_storage"],
    [refusedWith("core.busy", "retryable"), "error.core.busy"],
  ];
  for (const [failure, key] of cases) {
    assert.equal(recoveryErrorKey(failure), key);
    for (const catalog of [en, fr]) {
      assert.ok(!catalog[key].includes("bootstrap token"), key);
    }
  }
  assert.ok(isRecoveryStep({ kind: "recovered", newer: 1 }));
  for (const other of [null, {}, { kind: "newer" }, { kind: "toString" }, { kind: null }]) {
    assert.ok(!isRecoveryStep(other), JSON.stringify(other));
  }
});

test("Story 9.5: whoever is enrolled is not sent to sign in, nor to the command of a setup", () => {
  const failed = (code) => ({ kind: "refused", error: { code, message_key: `error.${code}`, retry_class: "not_retryable" } });
  for (const [outcome, key] of [
    [failed("setup.code_expired"), "enroll.too_late"],
    [failed("session.ended"), "enroll.elsewhere"],
    [{ kind: "unsigned", why: "no_session" }, "enroll.elsewhere"],
    [{ kind: "unsigned", why: "busy" }, "device.busy.explanation"],
    [failed("passphrase.too_short"), errorTextKey(failed("passphrase.too_short").error)],
  ]) {
    assert.equal(enrollStepErrorKey(outcome), key);
  }
  for (const catalog of [en, fr]) {
    // The clock of a device does not know what Vilicus stored.
    for (const key of ["enroll.time_over", "enroll_host.time_over", "enroll.elsewhere"]) {
      assert.notEqual(catalog[key], catalog["enroll.too_late"]);
      assert.doesNotMatch(catalog[key], /stored|gardé/, key);
    }
  }
});

test("Story 8.3: after too many tries the page says what works where it is, and at the name that is not the address", () => {
  const outcome = { kind: "refused", error: { code: "setup.too_many_tries", message_key: "error.setup.too_many_tries", retry_class: "retryable" } };
  try {
    for (const [port, key] of [["8444", "error.setup.too_many_tries"], ["", "setup.too_many_tries.at_name"]]) {
      globalThis.location = { port };
      assert.equal(codeErrorKey(outcome), key);
      for (const catalog of [en, fr]) {
        assert.equal(catalog[key].includes("127.0.0.1:8444"), port === "8444");
      }
    }
  } finally {
    delete globalThis.location;
  }
});

/** Does `work` with a network that gives `answer`, and returns what was asked of it. */
async function withNetwork(answer, work) {
  const { fetch } = globalThis;
  const asked = [];
  globalThis.fetch = async (url, options) => {
    asked.push({ url, ...options });
    return answer(asked.length);
  };
  try {
    await work();
  } finally {
    globalThis.fetch = fetch;
  }
  return asked;
}

test("Story 8.3, AC2: the mark is asked at the name without a cookie, and goes nowhere else", async () => {
  const mark = () => new Response(JSON.stringify({ mark: "AAAA" }));
  const [asked, ...more] = await withNetwork(mark, async () => {
    const outcome = await readAtName("home.example.org", routes.setupMark, isSetupMark);
    assert.deepEqual(outcome, { kind: "answered", answer: { mark: "AAAA" } });
  });
  assert.equal(more.length, 0);
  assert.equal(asked.url, "https://home.example.org/api/v1/setup/mark");
  assert.deepEqual([asked.credentials, asked.redirect], ["omit", "error"]);
});

test("Story 8.3: the page may ask the name once the policy has it whole", async () => {
  const policies = ["https://home.example.org.attacker.example", "https://www.home.example.org", "https://home.example.org"];
  const page = (time) =>
    new Response("", { headers: { "content-security-policy": `connect-src 'self' ${policies[time - 1]}; frame-src 'none'` } });
  const asked = await withNetwork(page, async () => {
    assert.equal(await isAskingAllowed("home.example.org"), true);
  });
  assert.equal(asked.length, policies.length);
});

test("Story 8.3, AC7: a name is taken as a browser has it, and an address or a part of one is refused", () => {
  for (const typed of [
    "home.example.org",
    "  Home.Example.ORG. ",
    "https://home.example.org",
    "https://home.example.org/",
    "home.example.org:443",
  ]) {
    assert.deepEqual(understood(typed), { kind: "name", host: "home.example.org" }, typed);
  }
  assert.deepEqual(understood("m\u00fcller.example"), { kind: "name", host: "xn--mller-kva.example" });
  for (const typed of ["10.0.0.10", "10.0.0.10.", "0x0a00000a", "167772170", "[::1]", "[2001:db8::1]"]) {
    assert.deepEqual(understood(typed), { kind: "refused", why: "error.setup.name_is_address" }, typed);
  }
  for (const typed of [
    "",
    ".",
    "home",
    "home.example.org:8444",
    "home.example.org/vilicus",
    "home.example.org?a",
    "home.example.org#a",
    "a@home.example.org",
    "http://home.example.org",
    "home example.org",
    "2001:db8::1",
    "*.example.org/;",
  ]) {
    assert.deepEqual(understood(typed), { kind: "refused", why: "error.setup.name_refused" }, typed);
  }
});

test("Story 8.2: a code that may have been taken is not said to be wrong", () => {
  for (const outcome of [{ kind: "no_answer" }, refused("error.gateway.outcome_unknown", "unknown_outcome")]) {
    assert.equal(codeErrorKey(outcome), "setup.code_in_doubt");
    assert.ok(mayHaveOpened(outcome));
  }
  const used = { code: "setup.code_used", message_key: "error.setup.code_used", retry_class: "not_retryable" };
  assert.equal(codeErrorKey({ kind: "refused", error: used }), "error.setup.code_used");
  assert.ok(mayHaveOpened({ kind: "refused", error: used }));
  const wrong = { ...used, code: "setup.code_refused" };
  assert.ok(!mayHaveOpened({ kind: "refused", error: wrong }));
  const unsent = { kind: "unsigned", why: "too_old" };
  assert.equal(codeErrorKey(unsent), unsignedTextKey(unsent));
  assert.ok(!mayHaveOpened(unsent));
});

test("a confirmation is told done only when it was, and is open only while it can be confirmed", () => {
  const stepUp = (name, retry_class) => {
    const { error } = refused(`error.step_up.${name}`, retry_class);
    return { kind: "refused", error: { ...error, code: `step_up.${name}` } };
  };
  const cases = [
    [{ kind: "answered", answer: { kind: "done" } }, "confirm.done", false],
    [stepUp("unrecorded", "not_retryable"), "confirm.done", false],
    [stepUp("expired", "not_retryable"), "confirm.not_done", false],
    [refused("error.core.not_recorded", "retryable"), "confirm.not_done", true],
    [stepUp("in_doubt", "unknown_outcome"), "confirm.in_doubt", false],
    [{ kind: "no_answer" }, "confirm.in_doubt", false],
    [{ kind: "unsigned", why: "no_session" }, "confirm.not_done", false],
    [{ kind: "unsigned", why: "busy" }, "confirm.not_done", true],
    [{ kind: "not_given" }, "confirm.not_done", true],
    [{ kind: "other_address" }, "confirm.not_done", false],
    [{ kind: "no_passkeys" }, "confirm.not_done", false],
  ];
  for (const [outcome, title, isOpen] of cases) {
    const view = confirmationView(outcome);
    assert.deepEqual([view.title, view.isOpen], [title, isOpen], JSON.stringify(outcome));
  }
});

test("Story 9.3: the windows to choose from have the one that is proposed", () => {
  assert.deepEqual(windowsBeside(720), [60, 240, 720, 1440]);
  assert.deepEqual(windowsBeside(30), [30, 60, 240, 720, 1440]);
  assert.deepEqual(windowsBeside(600), [60, 240, 600, 720, 1440]);
});

test("Story 9.3: whoever typed a wrong passphrase is told how long the next try may have to wait", () => {
  for (const key of ["error.unlock.passphrase", "error.unlock.too_soon"]) {
    assert.match(en[key], /up to five minutes/);
    assert.match(fr[key], /jusqu’à cinq minutes/);
  }
});

test("Story 9.3: what is left is said in minutes that have begun, and again as soon as it is another", () => {
  const minute = 60_000;
  for (const [left, said, next] of [
    [720 * minute, { hours: 12, minutes: 0 }, minute],
    [720 * minute - 1, { hours: 12, minutes: 0 }, minute - 1],
    [719 * minute + 1, { hours: 12, minutes: 0 }, 1],
    [719 * minute, { hours: 11, minutes: 59 }, minute],
    [1, { hours: 0, minutes: 1 }, 1],
  ]) {
    assert.deepEqual(leftUntil(left, 0), said, `${left}`);
    assert.equal(nextChange(left, 0), next);
    // It is another then, and not before.
    assert.deepEqual(leftUntil(left, next - 1), said);
    assert.notDeepEqual(leftUntil(left, next), said);
  }
  assert.equal(leftUntil(0, 0), null);
  assert.equal(leftUntil(0, 1), null);
});

test("Story 11.10: a view of the audit log is one with all that the page shows of it", () => {
  const entry = { at: "2026-12-31T10:00:00.000Z", principal: "Cli", whose: { kind: "nobody" }, name: "bootstrap.token", tier: "H", outcome: { kind: "done" } };
  const view = { entries: [entry], head_hash: "AAAA", sink: { kind: "absent" } };
  const withEntry = (changes) => ({ ...view, entries: [{ ...entry, ...changes }] });
  const at = "2026-12-31T10:00:00.000Z";
  for (const whole of [
    view,
    { ...view, entries: [], before: "017f22e2-79b0-7cc3-98c4-dc0c0c07398f", sink: { kind: "takes_nothing", value: at } },
    withEntry({ outcome: { kind: "refused", value: "policy.denied" }, parameters_hash: "AAAA" }),
    withEntry({ server: { host: "push.home.arpa", port: 8443, range: "10.0.0.0/24" } }),
  ]) {
    assert.ok(isAuditView(whole), JSON.stringify(whole));
  }
  for (const other of [
    null,
    { ...view, entries: undefined },
    { ...view, head_hash: undefined },
    { ...view, before: 7 },
    { ...view, sink: { kind: "newer" } },
    { ...view, sink: { kind: "takes" } },
    withEntry({ at: undefined }),
    withEntry({ whose: "own" }),
    withEntry({ whose: { kind: "newer" } }),
    withEntry({ outcome: { kind: "refused" } }),
    withEntry({ outcome: { kind: "toString" } }),
    withEntry({ parameters_hash: 7 }),
    withEntry({ server: { host: "push.home.arpa" } }),
  ]) {
    assert.ok(!isAuditView(other), JSON.stringify(other));
  }
});

test("Story 11.10: an entry is said to be the doing of its reader only where it was", () => {
  const who = (principal, kind) => whoOf({ principal, whose: { kind } });
  assert.equal(who("Member", "own"), "audit.by.you");
  assert.equal(who("Member", "itself"), "audit.by.itself");
  for (const principal of ["Member", "Cli"]) {
    assert.equal(who(principal, "at_host"), "audit.by.at_host");
  }
  assert.equal(who("Member", "administrator"), "audit.by.administrator");
  assert.equal(who("Member", "somebody_else"), "audit.by.somebody_else");
  // A suspension, for the one it was about, and a command of root about the one who reads.
  for (const kind of ["nobody", "own"]) {
    assert.equal(who("Cli", kind), "audit.by.Cli");
  }
  assert.equal(who("Member", "nobody"), "audit.by.Member");
  assert.equal(who("newer", "nobody"), "audit.by.Member");
});

test("a path that no page has is that of none", () => {
  for (const path of Object.keys(pages)) {
    assert.notEqual(pageAt(path), "not_found");
  }
  for (const path of ["/nothing", "", "//", "toString", "/index.html"]) {
    assert.equal(pageAt(path), "not_found", path);
  }
});

test("Story 10.13: no page is of plugins", () => {
  for (const [path, page] of Object.entries(pages)) {
    assert.doesNotMatch(`${path} ${page}`, /plugin|install/i);
  }
});

test("Story 9.2: a browser that has the token is told what is in the way, and not that the token was used", () => {
  const refused = (code) => ({ kind: "refused", error: { code, message_key: `error.${code}` } });
  const used = refused("setup.code_used");
  assert.equal(hostErrorKey(keptShut(used, refused("setup.session_ended"))), "enroll_host.token.used");
  assert.equal(recoveryErrorKey(keptShut(used, refused("setup.session_ended"))), "recovery.token.used");
  for (const [code, key] of [["gateway.not_found", "enroll_host.not_due"], ["setup.other_household", null], ["core.stopping", null]]) {
    const told = hostErrorKey(keptShut(used, refused(code)));
    assert.equal(told, key ?? hostErrorKey(refused(code)));
    assert.notEqual(told, "enroll_host.token.used");
  }
});

test("Story 9.2: whoever cannot go on is told what became of the passkey and of the token", () => {
  assert.match(en["enroll_host.ended"], /its last answer was lost.*delete it/);
  assert.match(fr["enroll_host.ended"], /sa dernière réponse s’est perdue.*supprime-la/);
  assert.match(en["recovery.token.hint"], /already typed it in this browser, type it again/);
  assert.match(fr["recovery.token.hint"], /déjà tapé dans ce navigateur, tape-le encore/);
});
