import type { ErrorMessageKey } from "../api/client-api.generated.ts";
import type { Message } from "./message.ts";

/** The texts in English, which say what keys and places there are. web/README.md says how they are written. */
export const en = {
  "name": "Vilicus",
  "page.title": "{page:text} - Vilicus",
  "page.loading":
    "Vilicus is loading. If this page does not change, reload it. It needs JavaScript and an up-to-date browser.",
  "page.not_found": "Page not found",
  "not_found.explanation": "There is nothing at this address.",
  "not_found.home": "Go to the home page",
  "instance.asking": "One moment",
  "instance.asking.explanation": "Waiting for Vilicus to answer.",
  "instance.not_set_up": "Setup is not finished",
  "instance.not_set_up.explanation":
    "Vilicus has no administrator yet. The person who installed it has to finish the setup.",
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
  "content.asking": "Waiting for the content.",
  "content.frame": "Content from outside the household",
  "content.stranger":
    "Somebody outside the household wrote what is in this box. Nothing in it comes from Vilicus.",
  "content.no_frame":
    "Vilicus cannot show this content: a part of the server is not running. The person who installed Vilicus can start it.",
  "content.cut": "Part of this content cannot be shown.",
  "content.links": "Where the links in this content lead",
  "content.links.explanation":
    "Vilicus made this list. The links cannot be opened here. To open one, read its address, then copy it and paste it at the top of a new browser tab.",
  "content.links.missing": "This content has more links than this list shows.",
  "content.link.says": "The content says:",
  "content.link.words": "{words:text}",
  "content.link.no_text": "A link without text",
  "content.link.web": "Website",
  "content.link.mail": "Email address",
  "content.link.phone": "Phone number",
  "content.link.script": "Not a website",
  "content.link.app": "For another app, not a website",
  "content.link.incomplete": "Not a complete address",
  "content.link.too_long": "An address too long to show",
  "content.link.runs": "Do not use this address: it can start a program, or run something in your browser.",
  "content.link.user": "What is before the @ does not say where this leads. The website is the one named above.",
  "content.link.long_name": "Look at the end of this name, in dark letters: only the end says whose website it is.",
  "content.link.lookalike":
    "This name is written in code because it has accents or letters of another alphabet. It can imitate a name you know.",
  "content.link.copy": "Copy the address",
  "content.link.copied": "Address copied",
  "content.link.not_copied": "The address was not copied. Select it, then copy it yourself.",
  "action.again": "Try again",
  "action.again.busy": "Trying again",
  "error.retryable": "Vilicus could not answer your request. Try again in a moment.",
  "error.not_retryable": "Vilicus refused this request. Trying again will not help.",
  "error.unknown_outcome":
    "Vilicus cannot tell whether your request went through. Check first whether it is done: trying again could do it twice.",
  "error.gateway.bad_host":
    "Vilicus does not answer at this address. Use the one you got from the person who installed it.",
  "error.gateway.not_found": "Vilicus did not find what this page needs. Reload it.",
  "error.gateway.method_not_allowed": "Vilicus refused this request. Reload the page.",
  "error.gateway.query_refused": "Vilicus refused this request. Reload the page.",
  "error.gateway.body_refused": "Vilicus refused this request. Reload the page.",
  "error.gateway.body_invalid":
    "Vilicus could not read what this page sent. Copy what you typed, then reload the page.",
  "error.gateway.body_too_large": "This is too large for Vilicus. Try with less content.",
  "error.gateway.core_unavailable": "Vilicus is starting, or it has stopped.",
  "error.gateway.outcome_unknown":
    "Vilicus cannot tell whether your request went through. Check first whether it is done: trying again could do it twice.",
  "error.gateway.unexpected_reply":
    "A fault keeps Vilicus from answering. Tell the person who looks after the server: its journal has the details.",
  "error.core.stopping": "Vilicus is stopping or restarting.",
  "error.core.busy": "Vilicus is handling too many requests. Try again in a moment.",
  "error.core.no_answer":
    "Vilicus cannot tell whether your request went through. Check first whether it is done: trying again could do it twice.",
  "error.core.unsendable":
    "A fault keeps Vilicus from answering. Tell the person who looks after the server: its journal has the details.",
  "error.core.unsupported": "This version of Vilicus cannot do this.",
  "error.passphrase.too_long": "This passphrase is too long.",
  "error.passphrase.character": "This passphrase contains a character that is hard to type again. Remove it.",
  "error.passphrase.combining_marks": "One letter of this passphrase has too many accents. Remove some of them.",
  "error.passphrase.too_short":
    "This passphrase is too short. Let chance choose: five words drawn from a list, or 16 characters.",
  "error.passphrase.too_guessable":
    "This passphrase is too easy to guess. Let chance choose: five words drawn from a list, or 16 characters.",
} as const satisfies Record<string, Message<"en">> & Record<ErrorMessageKey, string>;
