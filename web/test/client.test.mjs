// Story 7.3: what the client makes of an answer and of an address.
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  change,
  isInstanceState,
  isLoginChallenge,
  isLogoutScope,
  isSessionState,
  isSetupState,
  isStepUpResult,
} from "../src/api/request.ts";
import { confirmationView } from "../src/confirmation.ts";
import { viewOf } from "../src/instance.ts";
import { pageAt, pages } from "../src/pages.ts";
import { sessionView, signedOut, signInView } from "../src/session.ts";
import { codeErrorKey, mayHaveOpened, setupView } from "../src/setup.ts";
import { errorTextKey } from "../src/text.ts";
import * as samples from "./samples.generated.ts";

const refused = (message_key, retry_class) => ({
  kind: "refused",
  error: { code: "newer.code", message_key, retry_class },
});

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
    [isSessionState, { member: "a" }],
    [isLogoutScope, { kind: "this_session" }],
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

test("a change is sent once, as a call in JSON, and its id is another each time", async (context) => {
  const sent = [];
  context.mock.method(globalThis, "fetch", async (path, given) => {
    sent.push({ path, ...given });
    throw new TypeError("no network");
  });
  const route = { method: "POST", path: "/api/here", changesState: true };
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
  assert.deepEqual(sent[0].headers, { "content-type": "application/json" });
});

const ended = { kind: "refused", error: { code: "session.ended", message_key: "error.session.ended", retry_class: "not_retryable" } };

test("who is signed in is told, and what a member can do about it", () => {
  assert.equal(sessionView({ kind: "answered", answer: { member: "a" } }).offer, "sign_out");
  assert.equal(sessionView(ended), signedOut);
  assert.equal(signedOut.offer, "sign_in");
  // What does not say that the session is over is not taken for that.
  for (const other of [{ kind: "no_answer" }, refused("error.core.busy", "retryable"), refused("error.newer", "not_retryable")]) {
    assert.equal(sessionView(other).offer, undefined, JSON.stringify(other));
  }
});

test("each end of a sign-in has its text, and another try where one can help", () => {
  const cases = [
    [{ kind: "answered", answer: { member: "a" } }, "session.signed_in.explanation", "sign_out"],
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
  const cases = [
    [{ kind: "answered", answer: { kind: "code_needed" } }, "setup.code_needed", "setup_code", "when_seen"],
    [{ kind: "answered", answer: { kind: "open" } }, "setup.open", undefined, "when_seen"],
    [refusedWith("gateway.not_found", "not_retryable"), "instance.not_set_up", undefined, "by_itself"],
    [refusedWith("core.stopping", "retryable"), "instance.unavailable", undefined, "by_itself"],
    [{ kind: "no_answer" }, "instance.unreachable", undefined, "by_itself"],
  ];
  for (const [outcome, title, offer, again] of cases) {
    const view = setupView(outcome);
    assert.deepEqual([view.title, view.offer, view.again], [title, offer, again], JSON.stringify(outcome));
  }
  assert.ok(isSetupState({ kind: "open", newer: 1 }));
  for (const other of [null, {}, { kind: "newer" }, { kind: null }]) {
    assert.ok(!isSetupState(other), JSON.stringify(other));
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
    [{ kind: "not_given" }, "confirm.not_done", true],
    [{ kind: "other_address" }, "confirm.not_done", false],
    [{ kind: "no_passkeys" }, "confirm.not_done", false],
  ];
  for (const [outcome, title, isOpen] of cases) {
    const view = confirmationView(outcome);
    assert.deepEqual([view.title, view.isOpen], [title, isOpen], JSON.stringify(outcome));
  }
});

test("a path that no page has is that of none", () => {
  for (const path of Object.keys(pages)) {
    assert.notEqual(pageAt(path), "not_found");
  }
  for (const path of ["/nothing", "", "//", "toString", "/index.html"]) {
    assert.equal(pageAt(path), "not_found", path);
  }
});
