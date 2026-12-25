import type { SetupState } from "./api/client-api.generated.ts";
import type { Outcome } from "./api/request.ts";
import { type InstanceView, notSetUp, unavailable } from "./instance.ts";
import { errorTextKey, type TextKey } from "./text.ts";

const codeNeeded: InstanceView = {
  title: "setup.code_needed",
  explanation: "setup.code_needed.explanation",
  again: "when_seen",
  offer: "setup_code",
};

/** The next step, the name of the instance, is Story 8.3's. */
export const setupOpen: InstanceView = {
  title: "setup.open",
  explanation: "setup.open.explanation",
  again: "when_seen",
};

/** How far the setup is for this browser. The Gateway has it at the address of the setup alone. */
export function setupView(outcome: Outcome<SetupState>): InstanceView {
  if (outcome.kind === "answered") {
    return outcome.answer.kind === "open" ? setupOpen : codeNeeded;
  }
  const isElsewhere = outcome.kind === "refused" && outcome.error.code === "gateway.not_found";
  return isElsewhere ? notSetUp : unavailable(outcome);
}

/** What the person is told of a code that did not open the setup. */
export function codeErrorKey(outcome: Exclude<Outcome<never>, { kind: "answered" }>): TextKey {
  const isInDoubt = outcome.kind === "no_answer" || outcome.error.retry_class === "unknown_outcome";
  return isInDoubt ? "setup.code_in_doubt" : errorTextKey(outcome.error);
}
