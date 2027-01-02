import { oneTimeTokenLength } from "./api/client-api.generated.ts";
import { type AdministratorFailure, administratorErrorKey, enrollErrorKey, isInDoubt } from "./setup.ts";
import type { Unsettled } from "./passkey.ts";
import type { TextKey } from "./text.ts";

/** The characters of `typed` that count. */
const counted = (typed: string): string => typed.replaceAll(/[\s-]/g, "");

/** The digits of a token, by their value. Who reads one may take a figure for the letter that looks like it. */
const DIGITS = new Map([..."0123456789ABCDEFGHJKMNPQRSTVWXYZ"].map((digit, value) => [digit, BigInt(value)]));
const READ_AS: Readonly<Record<string, string>> = { I: "1", L: "1", O: "0" };

/** What a token leaves when it is divided by `CHECK` is the last `CHECK_BITS` bits of its text. */
const CHECK = 4093n;
const CHECK_BITS = 12n;

/**
 * Whether `typed` is the text of a token (`vilicus-proto`, `one_time_token.rs`). Nothing else is sent, since it could be
 * a secret that is typed nowhere here: of 4096 texts of that length, one passes by chance.
 */
export function isToken(typed: string): boolean {
  const digits = counted(typed).toUpperCase();
  if (digits.length !== oneTimeTokenLength) {
    return false;
  }
  let number = 0n;
  for (const digit of digits) {
    const value = DIGITS.get(READ_AS[digit] ?? digit);
    if (value === undefined) {
      return false;
    }
    number = number * BigInt(DIGITS.size) + value;
  }
  return (number >> CHECK_BITS) % CHECK === number % (1n << CHECK_BITS);
}

/** Whether `typed` is longer than a token. It may be a secret of which a character is wrong, so it is not left there. */
export const isTooLong = (typed: string): boolean => counted(typed).length > oneTimeTokenLength;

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

/**
 * Why a browser that brought a token may do nothing for it: `first` is what became of the token, `second` of asking
 * whether this browser has it all the same. Only when it has not, the first one says why.
 */
export function keptShut<First extends AdministratorFailure, Second extends AdministratorFailure>(
  first: First,
  second: Second,
): First | Second {
  return second.kind === "refused" && second.error.code === "setup.session_ended" ? first : second;
}

/** What a new member is told of a step that failed, whom the token of the server enrolls. */
export function hostErrorKey(failure: AdministratorFailure): TextKey {
  if (failure.kind === "refused") {
    switch (failure.error.code) {
      case "setup.code_mistyped":
        return "enroll_host.token.mistyped";
      case "setup.code_refused":
        return "enroll_host.token.refused";
      case "setup.code_expired":
        return "enroll_host.token.expired";
      case "setup.code_used":
        return "enroll_host.token.used";
      case "setup.session_ended":
        return "enroll_host.ended";
      case "setup.too_many_tries":
        return "recovery.too_many_tries";
      case "gateway.not_found":
        return "enroll_host.not_due";
    }
  }
  const mayBeDone = (failure.kind === "no_answer" || failure.kind === "refused") && isInDoubt(failure);
  return mayBeDone ? "recovery.in_doubt" : enrollErrorKey(failure);
}

/** What a member who comes back is told of a step that failed (Story 9.12). */
export function reenrollErrorKey(failure: AdministratorFailure): TextKey {
  if (failure.kind === "refused") {
    switch (failure.error.code) {
      case "setup.code_mistyped":
        return "reenroll.token.mistyped";
      case "setup.code_refused":
        return "reenroll.token.refused";
      case "setup.code_expired":
        return "reenroll.token.expired";
      case "setup.code_used":
        return "reenroll.token.used";
      case "setup.session_ended":
        return "reenroll.ended";
      case "setup.too_many_tries":
        return "recovery.too_many_tries";
      case "unlock.passphrase":
        return "reenroll.passphrase.wrong";
      case "unlock.tries_used":
        return "reenroll.passphrase.tries_used";
    }
  }
  const mayBeDone = (failure.kind === "no_answer" || failure.kind === "refused") && isInDoubt(failure);
  return mayBeDone ? "recovery.in_doubt" : enrollErrorKey(failure);
}

/** What the administrator is told of a passkey of which it is not known whether it is stored. */
export const unsettledKey = ({ why }: Unsettled): TextKey =>
  why === "over" ? "recovery.passkey.not_known" : "recovery.passkey.in_doubt";
