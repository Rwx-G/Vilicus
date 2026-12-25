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
const REFUSED: ReadonlyMap<string, TextKey> = new Map<string, TextKey>([
  ["setup.code_mistyped", "recovery.token.mistyped"],
  ["setup.code_refused", "recovery.token.refused"],
  ["setup.code_expired", "recovery.token.expired"],
  ["setup.code_used", "recovery.token.used"],
  ["setup.session_ended", "recovery.ended"],
  ["setup.too_many_tries", "recovery.too_many_tries"],
]);

export function recoveryErrorKey(failure: AdministratorFailure): TextKey {
  if (failure.kind === "refused") {
    const own = REFUSED.get(failure.error.code);
    if (own !== undefined) {
      return own;
    }
  }
  const mayBeDone = (failure.kind === "no_answer" || failure.kind === "refused") && isInDoubt(failure);
  return mayBeDone ? "recovery.in_doubt" : administratorErrorKey(failure);
}
