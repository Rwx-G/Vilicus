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
    "Vilicus has no administrator yet. The person who installed it has to finish the setup: on the server, “sudo vilicus status” says how.",
  "setup.code_needed": "Set up Vilicus",
  "setup.code_needed.explanation":
    "Vilicus is installed and nobody administers it yet. A code that only the server shows proves that it is yours. If you did not install Vilicus, close this page.",
  "setup.step.command": "In a terminal on the server, run this command:",
  "setup.command.status": "sudo vilicus status",
  "setup.step.fingerprint":
    "It shows a SHA-256 fingerprint. The warning beside the address of this page leads to its certificate, which has one too. Compare all of it: colons and capitals do not matter. If the browser shows two, take the one of the certificate, not of the public key. If it is cut short, click it. If they differ, stop here: this page is not your server’s.",
  "setup.step.code": "It also shows a setup code. Type it below.",
  "setup.code": "Setup code",
  "setup.code.hint": "Capitals, spaces and hyphens do not matter. The code works once, and the server says for how long.",
  "setup.open_it": "Start the setup",
  "setup.trying": "Checking the code.",
  "setup.code_in_doubt":
    "Vilicus did not answer. Try again. If it then says that the code was already used, ask the server for a new one: sudo vilicus bootstrap token",
  "setup.open": "The setup is open",
  "setup.open.explanation":
    "From now on, this browser alone can set up Vilicus. The next step is to give Vilicus its name, and this version cannot do that yet.",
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
  "session.signed_out": "You are not signed in",
  "session.signed_out.explanation": "Sign in with the passkey you have for Vilicus.",
  "session.signed_in": "You are signed in",
  "session.signed_in.explanation": "This version of Vilicus has nothing more to show yet.",
  "session.proof_every": {
    by: "minutes",
    cases: {
      one: "Vilicus asks for your passkey again every {minutes:number} minute.",
      other: "Vilicus asks for your passkey again every {minutes:number} minutes.",
    },
  },
  "session.proof_every.hours": {
    by: "hours",
    cases: {
      one: "Vilicus asks for your passkey again every {hours:number} hour.",
      other: "Vilicus asks for your passkey again every {hours:number} hours.",
    },
  },
  "session.unproven": "Is it still you?",
  "session.unproven.explanation":
    "Vilicus asks for your passkey again from time to time, so that nobody else goes on in your place.",
  "session.lost": "You have to sign in again",
  "device.not_paired": "Vilicus does not know this browser",
  "device.not_paired.explanation":
    "Vilicus opens only in a browser that is paired with it. If you have paired one, use it in its usual window, not a private one. If its data was cleared, it has to be paired again. This version of Vilicus cannot do that yet.",
  "device.no_storage": "This browser keeps nothing for Vilicus",
  "device.no_storage.explanation":
    "Vilicus needs to keep a key in this browser. Allow this site to store data in the settings of the browser, then reload the page.",
  "device.busy": "Vilicus is waiting for another tab",
  "device.busy.explanation":
    "Another tab of Vilicus in this browser is still waiting for an answer. Close the tabs you do not need, then try again.",
  "device.too_old": "This browser is too old for Vilicus",
  "device.too_old.explanation": "Update this browser, or use another one that is paired with Vilicus.",
  "sign_in.failed": "Signing in did not work",
  "passkey.asking": "Follow what your device asks.",
  "passkey.not_given":
    "Your device gave no passkey. You cancelled, it took too long, or this device has no passkey for Vilicus.",
  "passkey.other_address":
    "Passkeys do not work at this address. Use the one you got from the person who installed Vilicus.",
  "passkey.none": "This browser does not support passkeys. Use an up-to-date browser.",
  "confirm.waiting": "Confirm with your passkey",
  "confirm.waiting.explanation": "Nothing is done until you confirm.",
  "confirm.unreadable": "Vilicus cannot show this action",
  "confirm.unreadable.explanation":
    "This page cannot tell what there is to confirm, so nothing was done. Reload the page and start again.",
  "confirm.done": "Done",
  "confirm.done.explanation": "You confirmed, and Vilicus did it.",
  "confirm.not_done": "This was not done",
  "confirm.in_doubt": "Check whether this was done",
  "action.sign_in": "Sign in with a passkey",
  "action.sign_out": "Sign out",
  "action.prove": "Continue with a passkey",
  "action.confirm": "Confirm with a passkey",
  "action.show_again": "Show again",
  "action.next": "Show the next action",
  "private.title": "Servers on the household network",
  "private.explanation":
    "Vilicus reaches nothing on your own network, except the servers you name here. You need this if your notifications go to a server at home.",
  "private.none": "You have named none yet.",
  "private.since": "Named on {when:instant}.",
  "private.host": "Name of the server",
  "private.host.hint": "A name such as push.home.arpa, not an address. Vilicus asks your network where it is.",
  "private.port": "Port",
  "private.port.hint": "443 for most servers. The address of the server says if it is another one.",
  "private.port.is": "Port {port:text}",
  "private.range": "Range of addresses",
  "private.range.hint":
    "The smallest one the address of the server is in, such as 192.168.1.0/24, or 192.168.1.20/32 for that address alone. If the name leads anywhere else, Vilicus does not connect.",
  "private.name_it": "Name this server",
  "private.remove": "Remove this server",
  "private.back": "Back to the list",
  "private.confirm.name":
    "Vilicus will be able to reach this server, at an address of this range and on this port alone. The assistant and the plugins will not.",
  "private.confirm.remove":
    "Vilicus will no longer reach this server. If notifications go there, nobody gets them any more.",
  "private.confirm.told": "Every adult of the household is told, and the audit log keeps it.",
  "text.foreign": "{words:text}",
  "text.empty": "This text is empty.",
  "content.asking": "Waiting for the content.",
  "content.frame": "Content from outside the household",
  "content.stranger":
    "Somebody outside the household wrote what is in this box. Nothing in it comes from Vilicus.",
  "content.frame_empty": "If the frame stays empty, show the content again.",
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
  "error.gateway.other_host":
    "Vilicus does not answer at this address. Use the one you got from the person who installed it.",
  "error.gateway.cross_site": "Vilicus takes this request from its own pages only. Reload the page.",
  "error.gateway.not_found": "Vilicus did not find what this page needs. Reload it.",
  "error.gateway.method_not_allowed": "Vilicus refused this request. Reload the page.",
  "error.gateway.query_refused": "Vilicus refused this request. Reload the page.",
  "error.gateway.body_refused": "Vilicus refused this request. Reload the page.",
  "error.gateway.body_invalid":
    "Vilicus could not read what this page sent. Copy what you typed, then reload the page.",
  "error.gateway.body_too_large": "This is too large for Vilicus. Try with less content.",
  "error.gateway.body_not_json": "Vilicus refused this request. Reload the page.",
  "error.gateway.body_too_slow": "Your request took too long to arrive. Try again in a moment.",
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
  "error.core.storage_unavailable":
    "Vilicus cannot read its data. Tell the person who looks after the server: its journal has the details.",
  "error.core.not_recorded":
    "Vilicus did not do this, because it cannot write it in its audit log. Tell the person who looks after the server.",
  "error.instance.no_name":
    "Vilicus has no name yet, and passkeys need one. The person who installed it has to finish the setup.",
  "error.setup.code_mistyped":
    "This is not a setup code: a character is wrong, missing or too many. Compare it with the one the server shows.",
  "error.setup.code_refused":
    "This is not the code Vilicus is waiting for. On the server, “sudo vilicus status” shows the right one.",
  "error.setup.code_expired":
    "This code no longer works. On the server, “sudo vilicus bootstrap token” gives you a new one.",
  "error.setup.code_used":
    "This code was already used, and each works only once. On the server, “sudo vilicus bootstrap token” gives you a new one. If somebody else used this one, that also ends the setup they opened.",
  "error.setup.too_many_tries":
    "Too many codes came from the address of this device. Wait half a minute, then try again. If you did not type them, open this page on a device that is on the same network as the server, or on the server itself, at https://127.0.0.1:8444",
  "error.login.refused":
    "Vilicus does not accept this passkey. Try another one, or ask the person who administers Vilicus.",
  "error.passkey.changed":
    "This passkey has changed since it was registered, so Vilicus no longer accepts it. Sign in with another one and register this one again. If you have no other, ask the person who administers Vilicus.",
  "error.login.expired": "This took too long, or this attempt was already used. Sign in again.",
  "error.registration.expired": "This took too long, or this attempt was already used. Start again.",
  "error.registration.refused": "Vilicus cannot take this passkey. Try with another device.",
  "error.session.ended": "Your session is over. Sign in again.",
  "error.session.unproven": 
    "Vilicus asks for your passkey again. Open Vilicus in another tab to show it, then come back and try again. What is on this page stays.",
  "error.request.unsigned": "This browser did not sign what it sent. Sign in again.",
  "error.request.refused": "Vilicus did not recognise this browser. Sign in again.",
  "error.request.replayed":
    "This browser and Vilicus no longer agree on where your session was. This happens when the data of the browser comes from a backup. Sign in again.",
  "error.session.renewed": "Your session has changed since. Nothing was done. Try again.",
  "error.device.not_paired": "Vilicus does not know this browser. It has to be paired again.",
  "error.device.other_member":
    "This browser is paired with another member of the household. Sign in on your own device, or in a browser profile of your own.",
  "error.device.refused": "Vilicus did not recognise the key of this browser. It has to be paired again.",
  "error.step_up.unknown": "There is nothing left to confirm here. Start again from the action you wanted.",
  "error.step_up.altered": "What you confirmed is not what Vilicus was asked to do. Reload the page and start again.",
  "error.step_up.used":
    "This request was already confirmed or tried. Check whether it is done before you start again.",
  "error.step_up.expired": "This took too long. Start again.",
  "error.step_up.refused": "Vilicus does not accept this passkey for this request. Start again, with one of your own.",
  "error.step_up.failed": "You confirmed, but Vilicus could not do it. Nothing has changed.",
  "error.step_up.unrecorded":
    "Vilicus did it, but its audit log may not have it. Tell the person who looks after the server.",
  "error.step_up.in_doubt":
    "Vilicus cannot tell whether your request went through. Check first whether it is done: trying again could do it twice.",
  "error.instance.admin_only": "Only the person who administers Vilicus can do this.",
  "error.private_destination.host":
    "This is not the name of a server. Write a name such as push.home.arpa, without https:// and not an address.",
  "error.private_destination.port": "This is not a port. It is a number from 1 to 65535.",
  "error.private_destination.range":
    "This is not a range of a home network. Write its first address and its length, such as 192.168.1.0/24. It is within 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or fc00::/7.",
  "error.private_destination.too_many": "There are too many servers in the list. Remove one that you no longer need.",
  "error.private_destination.unknown": "This server is not in the list any more. Reload the page.",
  "error.passphrase.too_long": "This passphrase is too long.",
  "error.passphrase.character": "This passphrase contains a character that is hard to type again. Remove it.",
  "error.passphrase.combining_marks": "One letter of this passphrase has too many accents. Remove some of them.",
  "error.passphrase.too_short":
    "This passphrase is too short. Let chance choose: five words drawn from a list, or 16 characters.",
  "error.passphrase.too_guessable":
    "This passphrase is too easy to guess. Let chance choose: five words drawn from a list, or 16 characters.",
} as const satisfies Record<string, Message<"en">> & Record<ErrorMessageKey, string>;
