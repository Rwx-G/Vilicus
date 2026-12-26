import type { Checked } from "./passkey.ts";
import { errorTextKey, type TextKey } from "./text.ts";

/** What the operator is told of a check that gave no number. */
export function checkErrorKey(failure: Exclude<Checked, { kind: "answered" }>): TextKey {
  switch (failure.kind) {
    case "known_browser":
      return "check.known_browser";
    case "not_given":
      return "check.not_given";
    case "other_address":
      return "passkey.other_address";
    case "no_passkeys":
      return "passkey.none";
    // None of these is a request of a session.
    case "unsigned":
    case "no_answer":
      return "error.gateway.core_unavailable";
    case "refused":
      return failure.error.code === "login.refused" ? "check.refused" : errorTextKey(failure.error);
  }
}
