import type { InstanceState } from "./api/client-api.generated.ts";
import type { Outcome } from "./api/request.ts";
import { errorTextKey, type TextKey } from "./text.ts";

/** What the shell shows of the instance. */
export interface InstanceView {
  readonly title: TextKey;
  readonly explanation: TextKey;
  /**
   * Whether it is asked again: by itself after a while, when the page is seen again, when the member says so, or not
   * at all.
   */
  readonly again: "by_itself" | "when_seen" | "on_demand" | "never";
  /** What the member can do here, beside asking again. */
  readonly offer?: "sign_in" | "sign_out";
}

export const asking: InstanceView = {
  title: "instance.asking",
  explanation: "instance.asking.explanation",
  again: "never",
};

/** Time between two questions. `[ASSUMPTION]`: no document fixes it. */
export const AGAIN_MS = 10_000;

/** The state of an instance that has no administrator, or `null` for one where a member can sign in. */
export function viewOf(outcome: Outcome<InstanceState>): InstanceView | null {
  if (outcome.kind !== "answered") {
    return unavailable(outcome);
  }
  return outcome.answer.bootstrap_complete
    ? null
    : {
        title: "instance.not_set_up",
        explanation: "instance.not_set_up.explanation",
        again: "by_itself",
      };
}

/** What a member is told when an answer they need did not come. */
export function unavailable(outcome: Exclude<Outcome<never>, { kind: "answered" }>): InstanceView {
  if (outcome.kind === "no_answer") {
    return {
      title: "instance.unreachable",
      explanation: "instance.unreachable.explanation",
      again: "by_itself",
    };
  }
  const { retry_class } = outcome.error;
  const explanation = errorTextKey(outcome.error);
  if (retry_class === "retryable") {
    return { title: "instance.unavailable", explanation, again: "by_itself" };
  }
  const again = retry_class === "not_retryable" ? "never" : "on_demand";
  return { title: "instance.failed", explanation, again };
}
