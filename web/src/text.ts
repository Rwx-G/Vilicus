import type { ApiError, ErrorMessageKey } from "./api/client-api.generated.ts";

/**
 * Every text of the client, by its key: nothing else in `web/src` holds one. Story 7.4 puts the catalogs of both
 * languages in the place of this one.
 */
const texts = {
  "name": "Vilicus",
  "page.loading":
    "Vilicus is loading. If nothing else appears, load the page again. It needs JavaScript and a current browser.",
  "page.home": "Home",
  "page.not_found": "Page not found",
  "not_found.explanation": "Nothing is at this address.",
  "not_found.home": "Go to the home page",
  "instance.asking": "Connecting",
  "instance.asking.explanation": "Waiting for an answer from Vilicus.",
  "instance.not_set_up": "Not set up yet",
  "instance.not_set_up.explanation":
    "This Vilicus has no administrator yet. The person who installed it finishes the setup.",
  "session.signed_out": "You are not signed in",
  "session.signed_out.explanation": "Sign in with the passkey you have for Vilicus.",
  "session.signed_in": "You are signed in",
  "session.signed_in.explanation": "This version has nothing more to show yet.",
  "sign_in.failed": "You are not signed in",
  "passkey.asking": "Waiting for your device.",
  "passkey.not_given":
    "Your device gave no passkey: it was cancelled, it took too long, or this device has none for Vilicus.",
  "passkey.other_address": "Passkeys work only at the name of this Vilicus. Open it by its name.",
  "passkey.none": "This browser has no passkeys. Use a current one.",
  "confirm.waiting": "Confirm with your passkey",
  "confirm.waiting.explanation": "Nothing is done before you confirm it.",
  "confirm.done": "Done",
  "confirm.done.explanation": "You confirmed it, and it is done.",
  "confirm.not_done": "This was not done",
  "confirm.in_doubt": "It is not known whether this was done",
  "action.sign_in": "Sign in with a passkey",
  "action.sign_out": "Sign out",
  "action.confirm": "Confirm with a passkey",
  "instance.unreachable": "No answer from Vilicus",
  "instance.unreachable.explanation":
    "Check that this device is on the household network, and that the server is on.",
  "instance.unavailable": "Vilicus is not available",
  "instance.failed": "Something went wrong",
  "instance.asks_again": "This page tries again by itself.",
  "action.again": "Try again",
  "action.again.busy": "Trying",
  "error.retryable": "Vilicus could not do this now. Try again in a moment.",
  "error.not_retryable": "Vilicus refused this. Trying again will not help.",
  "error.unknown_outcome": "It is not known whether this was done. Check before you try again.",
  "error.gateway.bad_host": "The address of this page is not one Vilicus accepts.",
  "error.gateway.other_host": "The address of this page is not the name of this Vilicus. Open it by its name.",
  "error.gateway.cross_site": "Vilicus takes this only from its own page. Load the page again.",
  "error.gateway.body_not_json": "Vilicus does not take this request. Load the page again.",
  "error.gateway.body_too_slow": "The connection is too slow. Try again in a moment.",
  "error.gateway.not_found": "Vilicus does not have what this page asked for. Load the page again.",
  "error.gateway.method_not_allowed": "Vilicus does not take this request. Load the page again.",
  "error.gateway.query_refused": "Vilicus does not take this request. Load the page again.",
  "error.gateway.body_refused": "Vilicus does not take this request. Load the page again.",
  "error.gateway.body_invalid": "Vilicus could not read what this page sent. Load the page again.",
  "error.gateway.body_too_large": "This is too large for Vilicus.",
  "error.gateway.core_unavailable": "It is starting, or it has stopped.",
  "error.gateway.outcome_unknown": "It is not known whether this was done. Check before you try again.",
  "error.gateway.unexpected_reply": "Vilicus has a fault. Its operator finds more in the journal of the server.",
  "error.core.stopping": "It is stopping, or starting again.",
  "error.core.busy": "It has too much to do. Try again in a moment.",
  "error.core.no_answer": "It is not known whether this was done. Check before you try again.",
  "error.core.unsendable": "Vilicus has an answer it cannot send. Its operator finds more in the journal of the server.",
  "error.core.unsupported": "This version of Vilicus cannot do this.",
  "error.core.storage_unavailable": "It cannot read its data now. Its operator finds more in the journal of the server.",
  "error.core.not_recorded": "It cannot record this in its audit log now, so it did not do it.",
  "error.instance.no_name": "This Vilicus has no name yet, and passkeys need one. The person who installed it finishes the setup.",
  "error.login.refused": "Vilicus does not accept this passkey. Try another one, or ask an administrator of the household.",
  "error.passkey.changed": "This passkey has changed since it was registered, so Vilicus does not accept it any more. Sign in with another one and register this one again, or ask an administrator of the household.",
  "error.login.expired": "This took too long, or was used already. Sign in again.",
  "error.registration.expired": "This took too long, or was used already. Begin again.",
  "error.registration.refused": "Vilicus cannot take this passkey. Try another device.",
  "error.session.ended": "You are signed out. Sign in again.",
  "error.step_up.unknown": "Vilicus has nothing to confirm here any more. Begin again.",
  "error.step_up.altered": "What was confirmed is not what Vilicus was asked. Load the page again.",
  "error.step_up.used": "This was confirmed or tried already. Begin again.",
  "error.step_up.expired": "This took too long. Begin again.",
  "error.step_up.refused": "Vilicus does not accept this passkey here. Begin again with one of yours.",
  "error.step_up.failed": "You confirmed it, and Vilicus could not do it. Nothing changed.",
  "error.step_up.unrecorded": "It was done, but it may be missing in the audit log. Tell an administrator of the household.",
  "error.step_up.in_doubt": "It is not known whether this was done. Check before you try again.",
} as const satisfies Record<string, string> & Record<ErrorMessageKey, string>;

export type TextKey = keyof typeof texts;

export function text(key: TextKey): string {
  return texts[key];
}

/** The key of what a member is told of `error`. One this version does not know goes by its retry class. */
export function errorTextKey(error: ApiError): TextKey {
  if (isErrorKey(error.message_key)) {
    return error.message_key;
  }
  switch (error.retry_class) {
    case "retryable":
      return "error.retryable";
    case "not_retryable":
      return "error.not_retryable";
    default:
      return "error.unknown_outcome";
  }
}

function isErrorKey(key: string): key is TextKey {
  return key.startsWith("error.") && Object.hasOwn(texts, key);
}
