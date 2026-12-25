import type { ErrorMessageKey } from "../api/client-api.generated.ts";
import type { Message } from "./message.ts";

/** The texts in English, which say what keys and places there are. web/README.md says how they are written. */
export const en = {
  "name": "Vilicus",
  "page.title": "{page:text} - Vilicus",
  "page.loading":
    "Vilicus is loading. If nothing else appears, reload the page. Vilicus needs JavaScript and an up-to-date browser.",
  "page.not_found": "Page not found",
  "not_found.explanation": "There is nothing at this address.",
  "not_found.home": "Go to the home page",
  "instance.asking": "One moment",
  "instance.asking.explanation": "Waiting for Vilicus to answer.",
  "instance.not_set_up": "Setup is not finished",
  "instance.not_set_up.explanation":
    "This Vilicus instance has no administrator yet. The person who installed it has to finish the setup.",
  "instance.signed_out": "You are not signed in",
  "instance.signed_out.explanation": "Vilicus is running. Signing in is not possible in this version yet.",
  "instance.unreachable": "Vilicus is not answering",
  "instance.unreachable.explanation":
    "Check that this device is on the household network and that the server is on.",
  "instance.unavailable": "Vilicus is not available",
  "instance.failed": "Something went wrong",
  "instance.asks_again": {
    by: "seconds",
    cases: {
      one: "This page tries again by itself after {seconds:number} second.",
      other: "This page tries again by itself after {seconds:number} seconds.",
    },
  },
  "action.again": "Try again",
  "action.again.busy": "Trying again",
  "error.retryable": "Vilicus could not do this just now. Try again in a moment.",
  "error.not_retryable": "Vilicus refused this request. Trying again will not help.",
  "error.unknown_outcome": "Vilicus cannot tell whether this was done. Check before you try again.",
  "error.gateway.bad_host": "Vilicus does not accept the address of this page.",
  "error.gateway.not_found": "Vilicus did not find what this page asked for. Reload the page.",
  "error.gateway.method_not_allowed": "Vilicus does not accept this request. Reload the page.",
  "error.gateway.query_refused": "Vilicus does not accept this request. Reload the page.",
  "error.gateway.body_refused": "Vilicus does not accept this request. Reload the page.",
  "error.gateway.body_invalid": "Vilicus could not read what this page sent. Reload the page.",
  "error.gateway.body_too_large": "This is too large for Vilicus.",
  "error.gateway.core_unavailable": "It is starting, or it has stopped.",
  "error.gateway.outcome_unknown": "Vilicus cannot tell whether this was done. Check before you try again.",
  "error.gateway.unexpected_reply": "A fault keeps Vilicus from answering. The server's journal has the details.",
  "error.core.stopping": "It is stopping or restarting.",
  "error.core.busy": "It has too many requests to handle. Try again in a moment.",
  "error.core.no_answer": "Vilicus cannot tell whether this was done. Check before you try again.",
  "error.core.unsendable": "Vilicus cannot send its answer. The server's journal has the details.",
  "error.core.unsupported": "This version of Vilicus cannot do this.",
  "error.passphrase.too_long": "This passphrase is too long.",
  "error.passphrase.character":
    "This passphrase contains a character that might be impossible to type again. Remove it.",
  "error.passphrase.combining_marks": "This passphrase has too many accents on one letter. Remove some.",
  "error.passphrase.too_short": "This passphrase is too short.",
  "error.passphrase.too_guessable":
    "This passphrase is too easy to guess. Use five words picked at random, or 16 random characters.",
} as const satisfies Record<string, Message<"en">> & Record<ErrorMessageKey, string>;
