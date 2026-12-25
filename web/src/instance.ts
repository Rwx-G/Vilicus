import type { InstanceState } from "./api/client-api.generated.ts";
import type { Outcome } from "./api/request.ts";
import { errorTextKey, type TextKey } from "./text.ts";

/** What the shell shows of the instance. */
export interface InstanceView {
  readonly title: TextKey;
  readonly explanation: TextKey;
  /** Whether it is asked again: by itself after a while, when the member says so, or not at all. */
  readonly again: "by_itself" | "on_demand" | "never";
}

export const asking: InstanceView = {
  title: "instance.asking",
  explanation: "instance.asking.explanation",
  again: "never",
};

/** Time between two questions. `[ASSUMPTION]`: no document fixes it. */
export const AGAIN_MS = 10_000;

/** How long a page that asked says nothing before its first answer. `[ASSUMPTION]`; web/src/client.css has it too. */
export const SILENCE_MS = 500;

/** The state of the instance, for whoever has no session. */
export function viewOf(outcome: Outcome<InstanceState>): InstanceView {
  switch (outcome.kind) {
    case "answered":
      return outcome.answer.bootstrap_complete
        ? {
            title: "instance.signed_out",
            explanation: "instance.signed_out.explanation",
            again: "never",
          }
        : {
            title: "instance.not_set_up",
            explanation: "instance.not_set_up.explanation",
            again: "by_itself",
          };
    case "refused": {
      const { retry_class } = outcome.error;
      const explanation = errorTextKey(outcome.error);
      switch (retry_class) {
        case "retryable":
          return { title: "instance.unavailable", explanation, again: "by_itself" };
        case "not_retryable":
          return { title: "instance.failed", explanation, again: "never" };
        default:
          // The request only read: nothing could be done twice, and there is nothing to check first.
          return { title: "instance.failed", explanation: "error.retryable", again: "on_demand" };
      }
    }
    case "no_answer":
      return {
        title: "instance.unreachable",
        explanation: "instance.unreachable.explanation",
        again: "by_itself",
      };
  }
}
