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
  "instance.signed_out": "You are not signed in",
  "instance.signed_out.explanation": "Vilicus is running. This version has no sign-in yet.",
  "instance.unreachable": "No answer from Vilicus",
  "instance.unreachable.explanation":
    "Check that this device is on the household network, and that the server is on.",
  "instance.unavailable": "Vilicus is not available",
  "instance.failed": "Something went wrong",
  "instance.asks_again": "This page tries again by itself.",
  "content.asking": "Waiting for the content.",
  "content.frame": "Content from outside the household",
  "content.cut": "This content is too long. Its beginning is shown.",
  "content.links": "Links in this content",
  "content.links.explanation": "They cannot be opened here. Beneath the text of each is where it really leads.",
  "content.link.no_text": "A link without text",
  "content.link.web": "Website",
  "content.link.mail": "Email address",
  "content.link.phone": "Phone number",
  "content.link.script": "Not a website: something that runs or opens in the page itself",
  "content.link.app": "Not a website: something another app opens",
  "content.link.incomplete": "Not a complete address",
  "content.link.too_long": "An address too long to show",
  "content.link.user": "What is before the @ does not say whose website this is.",
  "content.link.lookalike": "This name has letters of another alphabet, which can look like others.",
  "action.again": "Try again",
  "action.again.busy": "Trying",
  "error.retryable": "Vilicus could not do this now. Try again in a moment.",
  "error.not_retryable": "Vilicus refused this. Trying again will not help.",
  "error.unknown_outcome": "It is not known whether this was done. Check before you try again.",
  "error.gateway.bad_host": "The address of this page is not one Vilicus accepts.",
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
