import type { StepUpResult } from "./api/client-api.generated.ts";
import type { Outcome } from "./api/request.ts";
import type { NoAssertion, OtherAccount } from "./passkey.ts";
import { errorTextKey, otherAccountKey, type TextKey, unsignedTextKey } from "./text.ts";

/** What a member is told of a confirmation. */
export interface ConfirmationView {
  readonly title: TextKey;
  readonly explanation: TextKey;
  /** Whether the same request can still be confirmed. The Core takes one attempt for each. */
  readonly isOpen: boolean;
}

export const waiting: ConfirmationView = {
  title: "confirm.waiting",
  explanation: "confirm.waiting.explanation",
  isOpen: true,
};

/** For a request that this client cannot read, or that is not the action it was to show. */
export const unreadable: ConfirmationView = {
  title: "confirm.unreadable",
  explanation: "confirm.unreadable.explanation",
  isOpen: false,
};

export function confirmationView(outcome: Outcome<StepUpResult> | NoAssertion | OtherAccount): ConfirmationView {
  switch (outcome.kind) {
    case "answered":
      return { title: "confirm.done", explanation: "confirm.done.explanation", isOpen: false };
    case "refused": {
      const explanation = errorTextKey(outcome.error);
      switch (outcome.error.retry_class) {
        case "retryable":
          return { title: "confirm.not_done", explanation, isOpen: true };
        case "not_retryable":
          // The one refusal of what was done all the same.
          return outcome.error.code === "step_up.unrecorded"
            ? { title: "confirm.done", explanation, isOpen: false }
            : { title: "confirm.not_done", explanation, isOpen: false };
        default:
          return { title: "confirm.in_doubt", explanation, isOpen: false };
      }
    }
    case "no_answer":
      return { title: "confirm.in_doubt", explanation: "error.unknown_outcome", isOpen: false };
    case "unsigned":
      return { title: "confirm.not_done", explanation: unsignedTextKey(outcome), isOpen: outcome.why === "busy" };
    case "other_account":
      return { title: "confirm.not_done", explanation: otherAccountKey(outcome), isOpen: true };
    case "not_given":
      return { title: "confirm.not_done", explanation: "passkey.not_given", isOpen: true };
    case "other_address":
      return { title: "confirm.not_done", explanation: "passkey.other_address", isOpen: false };
    case "no_passkeys":
      return { title: "confirm.not_done", explanation: "passkey.none", isOpen: false };
  }
}
