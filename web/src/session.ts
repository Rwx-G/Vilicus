import type { EnrollmentStep, MemberAccount, SessionState, SetupStep } from "./api/client-api.generated.ts";
import type { Outcome } from "./api/request.ts";
import type { Unsigned } from "./device.ts";
import { type InstanceView, unavailable } from "./instance.ts";
import { isLanguage } from "./language.ts";
import type { NoAssertion, OtherAccount } from "./passkey.ts";
import { errorTextKey, otherAccountKey } from "./text.ts";

export const signedOut: InstanceView = {
  title: "session.signed_out",
  explanation: "session.signed_out.explanation",
  again: "when_seen",
  offer: "sign_in",
  language: "of_browser",
};

/** Whoever is signed in, in their language. */
function signedIn(state: SessionState): InstanceView {
  const { member: own, account, proof_minutes, setup, enrollment, enrollment_seconds_left: left, notices } = state;
  if (account.kind === "member") {
    const member = account.value;
    // A newer Vilicus may have a language that this page has not.
    const spoken = isLanguage(member.language) ? member.language : "of_browser";
    const view = enrollment ? enrollmentView(enrollment) : memberView(member, proof_minutes);
    return { ...view, member, own, notices, language: spoken, ...(left !== undefined && { overAt: Date.now() + left * 1000 }) };
  }
  const view: InstanceView = setup
    ? stepView(setup, proof_minutes)
    : { title: "session.signed_in", explanation: "session.signed_in.explanation", again: "when_seen", offer: "administers", proofMinutes: proof_minutes };
  return { ...view, own, notices, language: "of_browser" };
}

/** A member who is signed in, whether their data is unlocked, and whether they have that of the household. */
function memberView({ unlocked_minutes, has_household }: MemberAccount, proofMinutes: number): InstanceView {
  const advice = has_household ? {} : ({ advice: "member.no_household" } as const);
  const view = { again: "when_seen", proofMinutes, ...advice } as const;
  return unlocked_minutes === undefined
    ? { ...view, title: "member.locked", explanation: "member.locked.explanation", offer: "unlock" }
    : {
        ...view,
        title: "session.signed_in",
        explanation: "member.unlocked",
        offer: "unlocked",
        unlockedUntil: new Date(Date.now() + unlocked_minutes * 60_000),
      };
}

/** What the enrollment waits for. What is typed, or on paper by halves, does not go when the page is seen again. */
function enrollmentView(step: EnrollmentStep): InstanceView {
  switch (step.kind) {
    case "passphrase":
      return { title: "enroll.passphrase", explanation: "enroll.passphrase.explanation", again: "never", offer: "enroll_passphrase" };
    case "recovery_secret":
      return { title: "enroll.secret", explanation: "enroll.secret.explanation", again: "never", offer: "enroll_secret" };
    case "destination": {
      const { server } = step.value;
      return {
        title: "enroll.destination",
        explanation: "enroll.destination.explanation",
        again: "never",
        offer: "enroll_destination",
        ...(server && { server }),
      };
    }
  }
}

/** The administrator enrolls the first member. */
export const newMember: InstanceView = {
  title: "enroll.begin",
  explanation: "enroll.begin.explanation",
  again: "never",
  offer: "enroll",
};

/** What the setup waits for, for the administrator: nothing else comes before it. */
function stepView(step: SetupStep, proofMinutes: number): InstanceView {
  switch (step.kind) {
    case "server": {
      const { number, has_code } = step.value;
      return number === undefined
        ? { title: "setup.server", explanation: has_code ? "recovery.server.explanation" : "setup.server.explanation", again: "by_itself", offer: "setup_server" }
        : { title: "setup.number", explanation: "setup.number.explanation", again: "by_itself", offer: "setup_server", number };
    }
    case "signed_in":
      return { title: "setup.server", explanation: "setup.signed_in.explanation", again: "by_itself", offer: "setup_server" };
    case "destination":
      return {
        title: "setup.destination",
        explanation: "setup.destination.explanation",
        // What is typed does not go when the member comes back from the app.
        again: "never",
        offer: "setup_destination",
      };
    case "backup_secret":
      // What is on paper by halves does not go when the page is seen again.
      return { title: "setup.secret", explanation: "setup.secret.explanation", again: "never", offer: "setup_secret" };
    case "destination_again":
      return {
        title: "setup.destination_again",
        explanation: "setup.destination_again.explanation",
        again: "never",
        offer: "destination_again",
      };
    case "first_member":
      return {
        title: "setup.finished",
        explanation: "setup.finished.explanation",
        again: "when_seen",
        offer: "finished",
        proofMinutes,
        advice: "setup.second_passkey",
      };
    case "other_household":
      // Whoever puts the files back starts Vilicus again, which ends this session.
      return {
        title: "setup.other_household",
        explanation: "setup.other_household.explanation",
        again: "when_seen",
        offer: "administers",
        proofMinutes,
      };
  }
}

/** The administrator wants to be alerted elsewhere. Until the test arrived there, nothing changes. */
export const otherDestination: InstanceView = {
  title: "setup.destination",
  explanation: "alerts.change.explanation",
  again: "never",
  offer: "change_destination",
};

/** The administrator has their recovery code replaced. */
export const replaceCode: InstanceView = {
  title: "replace.title",
  explanation: "replace.explanation",
  again: "never",
  offer: "replace_code",
};

/** The member has to show that it is still them. */
export const unproven: InstanceView = {
  title: "session.unproven",
  explanation: "session.unproven.explanation",
  again: "when_seen",
  offer: "prove",
};

/** The same after the last wrong passphrase that a passkey is good for. */
export const triesUsed: InstanceView = { ...unproven, explanation: "error.unlock.tries_used" };

/** What a member can do where this browser has nothing to sign with. Another tab may change that. */
export function unsignedView({ why }: Unsigned): InstanceView {
  switch (why) {
    case "not_paired":
      return { title: "device.not_paired", explanation: "device.not_paired.explanation", again: "when_seen", language: "of_browser" };
    case "no_storage":
      return { title: "device.no_storage", explanation: "device.no_storage.explanation", again: "when_seen" };
    case "no_session":
      return signedOut;
    case "other_session":
      return { title: "device.other_session", explanation: "device.other_session.explanation", again: "on_demand" };
    case "busy":
      return { title: "device.busy", explanation: "device.busy.explanation", again: "on_demand" };
    case "too_old":
      return { title: "device.too_old", explanation: "device.too_old.explanation", again: "never" };
  }
}

/** The session is of no use to this browser, for the reason that the text says: a new one is. */
const LOST: ReadonlyArray<string> = ["request.unsigned", "request.refused", "request.replayed", "session.renewed"];

/** Whether somebody is signed in, from the answer that says who. */
export function sessionView(outcome: Outcome<SessionState>): InstanceView {
  switch (outcome.kind) {
    case "answered":
      return signedIn(outcome.answer);
    case "unsigned":
      return unsignedView(outcome);
    case "no_answer":
      return unavailable(outcome);
    case "refused": {
      const { code } = outcome.error;
      if (code === "session.ended") {
        return signedOut;
      }
      if (code === "session.unproven") {
        return unproven;
      }
      return LOST.includes(code)
        ? { title: "session.lost", explanation: errorTextKey(outcome.error), again: "when_seen", offer: "sign_in" }
        : unavailable(outcome);
    }
  }
}

/** What came of a sign-in. Each that failed can be tried again, but where the browser cannot do it. */
export function signInView(outcome: Outcome<SessionState> | NoAssertion | OtherAccount): InstanceView {
  const failed = { title: "sign_in.failed", again: "never" } as const;
  switch (outcome.kind) {
    case "answered":
      return signedIn(outcome.answer);
    case "refused":
      switch (outcome.error.code) {
        // The Core removed this device, or knows another key of it. A second try would change nothing.
        case "device.not_paired":
          return unsignedView({ kind: "unsigned", why: "not_paired" });
        case "device.refused":
          return { title: "device.not_paired", explanation: "error.device.refused", again: "when_seen", language: "of_browser" };
        default:
          return { ...failed, explanation: errorTextKey(outcome.error), offer: "sign_in" };
      }
    case "other_account":
      return {
        ...failed,
        explanation: otherAccountKey(outcome),
        offer: "sign_in",
      };
    case "not_given":
      return { ...failed, explanation: "passkey.not_given", offer: "sign_in" };
    case "other_address":
      return { ...failed, explanation: "passkey.other_address" };
    case "no_passkeys":
      return { ...failed, explanation: "passkey.none" };
    case "unsigned":
      return unsignedView(outcome);
    case "no_answer":
      return unavailable(outcome);
  }
}

/** What came of a proof that it is still the member. The session waits for one that is good. */
export function proofView(outcome: Outcome<SessionState> | NoAssertion | OtherAccount): InstanceView {
  switch (outcome.kind) {
    case "other_account":
      return { ...unproven, explanation: otherAccountKey(outcome) };
    case "not_given":
      return { ...unproven, explanation: "passkey.not_given" };
    case "other_address":
      return { ...unproven, explanation: "passkey.other_address" };
    case "no_passkeys":
      return { ...unproven, explanation: "passkey.none" };
    case "refused":
      return outcome.error.code.startsWith("login.") || outcome.error.code === "passkey.changed"
        ? { ...unproven, explanation: errorTextKey(outcome.error) }
        : sessionView(outcome);
    default:
      return sessionView(outcome);
  }
}
