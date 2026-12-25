import { oneTimeTokenLength } from "./api/client-api.generated.ts";
import { type AdministratorFailure, administratorErrorKey, isInDoubt } from "./setup.ts";
import type { TextKey } from "./text.ts";

/** The characters of `typed` that count. */
const counted = (typed: string): string => typed.replaceAll(/[\s-]/g, "");

/** Whether `typed` may be an admin token. Nothing else is sent: it could be a secret that is typed nowhere here. */
export const isToken = (typed: string): boolean => counted(typed).length === oneTimeTokenLength;

/** Whether `typed` looks like the admin recovery code, which begins with this letter and is longer than a token. */
export const isRecoveryCode = (typed: string): boolean =>
  /^A/i.test(counted(typed)) && counted(typed).length > oneTimeTokenLength;

/** What the administrator is told of a step that failed. The Core has the same refusals as for the setup code. */
export function recoveryErrorKey(failure: AdministratorFailure): TextKey {
  if (failure.kind === "refused") {
    switch (failure.error.code) {
      case "setup.code_mistyped":
        return "recovery.token.mistyped";
      case "setup.code_refused":
        return "recovery.token.refused";
      case "setup.code_expired":
        return "recovery.token.expired";
      case "setup.code_used":
        return "recovery.token.used";
      case "setup.session_ended":
        return "recovery.ended";
      case "setup.too_many_tries":
        return "recovery.too_many_tries";
    }
  }
  const mayBeDone = (failure.kind === "no_answer" || failure.kind === "refused") && isInDoubt(failure);
  return mayBeDone ? "recovery.in_doubt" : administratorErrorKey(failure);
}
