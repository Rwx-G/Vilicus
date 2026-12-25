import type { SessionState } from "./api/client-api.generated.ts";
import type { Outcome } from "./api/request.ts";
import { type InstanceView, unavailable } from "./instance.ts";
import type { NoAssertion } from "./passkey.ts";
import { errorTextKey } from "./text.ts";

export const signedOut: InstanceView = {
  title: "session.signed_out",
  explanation: "session.signed_out.explanation",
  again: "when_seen",
  offer: "sign_in",
};

const signedIn: InstanceView = {
  title: "session.signed_in",
  explanation: "session.signed_in.explanation",
  again: "when_seen",
  offer: "sign_out",
};

/** Whether somebody is signed in, from the answer that says who. */
export function sessionView(outcome: Outcome<SessionState>): InstanceView {
  if (outcome.kind === "answered") {
    return signedIn;
  }
  const isOver = outcome.kind === "refused" && outcome.error.code === "session.ended";
  return isOver ? signedOut : unavailable(outcome);
}

/** What came of a sign-in. Each that failed can be tried again, but where the browser cannot do it. */
export function signInView(outcome: Outcome<SessionState> | NoAssertion): InstanceView {
  const failed = { title: "sign_in.failed", again: "never" } as const;
  switch (outcome.kind) {
    case "answered":
      return signedIn;
    case "refused":
      return { ...failed, explanation: errorTextKey(outcome.error), offer: "sign_in" };
    case "not_given":
      return { ...failed, explanation: "passkey.not_given", offer: "sign_in" };
    case "other_address":
      return { ...failed, explanation: "passkey.other_address" };
    case "no_passkeys":
      return { ...failed, explanation: "passkey.none" };
    case "no_answer":
      return unavailable(outcome);
  }
}
