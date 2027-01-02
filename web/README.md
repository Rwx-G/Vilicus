---
author: Rwx-G
---

# Web client

The front end of Vilicus (`doc/architecture-spine.md`, AD-14 and AD-19): Lit components in TypeScript, bundled with esbuild. The Gateway embeds the bundle and serves it under a strict content security policy (`crates/vilicus-gateway/src/pages.rs`).

| Path | What it is |
|---|---|
| `src/main.ts`, `src/shell.ts` | What the page loads, and the frame around each page |
| `src/pages.ts` | The pages by their address. The build gives the table to the Gateway |
| `src/instance.ts` | What a member is told of the state of the instance |
| `src/setup.ts` | How far the setup is, and what a name is understood as |
| `src/setup-code.ts`, `src/setup-name.ts`, `src/setup-check.ts` | The elements of its steps: the setup code, the name of the instance, and the check that this browser reaches it there |
| `src/setup-admin.ts`, `src/setup-destination.ts`, `src/setup-secret.ts` | What comes after the name: the passkey of the first administrator, where they are alerted, and the backup secret. What the server asks for in between is in `src/session.ts` |
| `src/enroll.ts`, `src/enroll-passphrase.ts` | The enrollment of a member: the name, the language and the passkey, then the passphrase. Its recovery secret and its destination are the elements of the setup, `src/setup-secret.ts` and `src/setup-destination.ts` |
| `src/by-token.ts` | A page that takes a token of the server and makes a passkey for it: `src/admin-recovery.ts` for the administrator who comes back, `src/enroll-from-host.ts` for the first member |
| `src/reenroll.ts` | The page of a member who lost every passkey and kept their passphrase. It takes a token too, then goes from step to step as the Core says |
| `src/pair.ts`, `src/pair-number.ts` | The page of a further browser: it brings the code of the server and shows the number of the key it made |
| `src/setup-policy.ts`, `src/setup-style.ts` | Whether the page may ask the name yet, and what the steps look like |
| `src/session.ts`, `src/passkey.ts` | What a member is told of their session, and the ceremonies of the browser |
| `src/device.ts` | The keys of this browser, one for the administrator and one for a member (D193), the id and the counter of its one session, in IndexedDB, and the turn of a tab: it signs the requests of a session one at a time across all tabs. Nothing else touches them, which the lint holds |
| `src/signed.ts` | The bytes that a device signs |
| `src/confirm.ts`, `src/confirmation.ts` | The element that has a member confirm an action with their passkey. Each action has one of its own, made from it, such as those of `src/private-destinations.ts` and `src/setup-destination.ts` |
| `src/additions.ts` | The adults who were added and wait, how an adult refuses one or takes an addition over, and the notice of them on every page of an adult. It reads them again with each notice, and once a time that the Core told is over |
| `src/member-list.ts` | The members and how their accounts stand, for the instance admin. It reads the list again with each notice |
| `src/stop-everything.ts`, `src/stopping.ts`, `src/kill-switch.ts` | The kill switch: the button at the top of the first page, and the notice above the page of whoever is signed in while it holds, from which an adult lifts it |
| `src/devices.ts` | The browsers a member is paired with, any of which they remove |
| `src/foreign.ts` | A text that somebody else wrote, for a member who decides by it |
| `src/audit-log.ts` | What the audit log says of a member, page by page, with the words for each action. An action that is added to the Core gets its words here, which a test of `vilicus-core` asks for |
| `src/asked.ts` | What a member confirms, read of the bytes that are signed |
| `src/component.ts` | What each component is made from: it follows the language of the page |
| `src/language.ts` | The languages there are, and the one the page is in |
| `src/set-language.ts` | Sets it, for the setting of a member. The shell calls it with each answer that says who the member is, before it shows anything of that answer |
| `src/text.ts` | `text`, which gives a text by its key, in the language of the page |
| `src/alerts.ts`, `src/alert-words.ts` | The alerts of whoever is signed in, how many are new, and what each kind says |
| `src/text/en.ts`, `src/text/fr.ts` | The catalogs: every text, in English and in French |
| `src/text/message.ts` | What the compiler asks of a catalog |
| `src/client.css`, `src/index.html` | The colours and the document |
| `src/api/cbor.ts` | Reads the canonical encoding of the Core, for these bytes alone |
| `src/api/request.ts` | A request, and the check of its answer |
| `src/api/events.ts` | Reads the events of a stream |
| `src/changes.ts` | What changed: the one stream of a browser, shared by its tabs, and the readings while there is none |
| `src/api/client-api.generated.ts` | The requests, answers and errors, printed by `vilicus-proto`. Never edited or formatted by hand |
| `src/api/external-content.generated.ts` | The origin of external content, printed in the same way |
| `src/api/values.ts` | The forms of the API, made of any other value here alone: ids, instants, 64-bit integers and bytes |
| `build.mjs` | Writes the bundle, `crates/vilicus-gateway/client/`, which is committed as it is built and never edited. It is in that crate because a shipped crate compiles its own files alone (D102) |
| `lint.mjs` | What the client may use of the platform and of Lit. The rest is refused, above all the ways from a string to HTML |
| `catalogs.mjs` | Says what a catalog lacks: a text, a place in it, a form of a number, a mark of French, a translation |
| `words.mjs` | What a script is made of, to hold the bundle to its sources without the word of esbuild |
| `LICENSE-LIT.txt` | The licence of Lit, which the package ships |
| `test/` | The tests that need no browser |
| `test/samples.generated.ts` | Vectors printed by the tests of `vilicus-proto`, which replay them too |
| `test/older-client.ts` | How a client handles an error it does not know, and what the compiler refuses when it does not |
| `browser/` | The tests in Chrome and Firefox, against the executable itself. Those of passkeys have a Core of the testbed, which enrols members as no route of the product does, and an authenticator that each browser plays itself; `browser/firefox.mjs` reaches that of Firefox |
| `browser/pairing.ts` | Pairs a browser for the tests, with the client's own module |
| `browser/changing.ts` | What a page of a module will do with a change, beside the client |
| `browser/external/` | Those of external content: hostile records, their attacker, the reverse proxies, and what browsers are known to do |
| `browser/external-content/` | The hostile content, which the tests of `vilicus-gateway` read too |
| `check.sh` | The packages, the catalogs, the types, the lint, the tests and the bundle, in the pinned Node image |

After a change of the client, the bundle is written again and committed with it. No Rust build runs Node.

```bash
bash web/check.sh --write
bash web/browser/run.sh <path of vilicus> <path of vilicus-testbed>
bash web/browser/external.sh <path of vilicus> <path of vilicus-testbed>
```

Both are built for Debian 13. `run.sh` takes a directory for the screenshots, and then one file of tests and one browser, to run a part of them: `passkeys.test.mjs chrome-current`. What the browsers sign in the tests of passkeys is left in `browsers.json`, beside the screenshots, by a run of all of them. The Core and its oracle replay a copy of it, `crates/vilicus-proto/tests/data/webauthn/browsers.json`, which is written again when a browser changes what it sends.

## Texts

Whatever a person reads or hears comes from `text("a.key")`. The lint refuses it otherwise, in what `render` and the methods of type `TemplateResult` return, in templates and in what is shown of an element. It catches mistakes and is no proof: what a text is given is followed through the variables of the module, and not into a parameter, a field, what a function returns or another module. A style sheet has a string only for the areas of a grid and the names of fonts, and a value of the script only where a whole rule stands: another style sheet.

A new text goes into both catalogs, under the same key; English is written first, and says what places the text has:

```ts
"list.shared": "{who:text} shared this list on {when:instant}.",
"list.lines": { by: "count", cases: { one: "{count:number} line", other: "{count:number} lines" } },
```

A place is a `text`, a `number` or an `instant`, and the browser's `Intl` writes the last two as the language does. The forms of a number are those of the language: French has a third, `many`, for whole millions. `text("list.lines", { count: 3 })` picks one. A place that is forgotten, in a catalog or in a call, does not compile, and `catalogs.mjs` names it.

An error of the API has its text under its message key. `web/check.sh`, which CI runs, fails as soon as `vilicus-proto` declares one that a catalog does not have.

A kind of alert has two texts in each language: what happened, under `alert.<audience>.<kind>`, and what the reader can do, under the same key with `.do`. Neither has a place, since a name stands apart as `Foreign`, and neither speaks of a password or a code. The types and `catalogs.mjs` name each kind of `vilicus-proto` that lacks one.

A component extends `Component`, which writes it again when the language changes. `setLanguage` alone sets the language: `setLanguage("fr")` for the setting of a member, once `isLanguage` holds for what the API gave and before anything of the same answer is shown, and `setLanguage()` for the browser's, once the member signs out. The page says nothing from the moment it asks until its first answer, or for half a second when that takes longer, so that a member whose setting is not the browser's language does not see the other one flash. Whichever answer brings the language ends that silence, with `endSilence` of the shell, and the answers before it do not.

How they are written:

- Plain words, short sentences, no exclamation. Say what happened, then what the person can do. Each text is read alone: it names Vilicus, and not *it*. A request that may have been done says what a second one could do. The same words for the same thing, those of the glossary (`doc/README.md`).
- French says *tu*, to everybody, and `catalogs.mjs` refuses *vous*. It is warm, and stays sober where something is wrong or at risk. It does not make a word agree with the reader, whose gender it does not know: *Aucune session ouverte*, and not *Tu n'es pas connecté*.
- French terms: household, *foyer*, but *le réseau de la maison*; member, *membre*; instance, *instance*; passphrase, *phrase secrète*; to sign in, *se connecter*; passkey, *clé d’accès*; session, *session*; audit log, *journal d’audit*; setup, *configuration*; server, *serveur*.
- Titles and buttons have a capital on their first word alone, in both languages, and no full stop. A button is a verb, in French in the infinitive.
- French has a narrow no-break space (`\u202f`) before `;`, `:`, `!` and `?` and inside « », the apostrophe ’, and a no-break space (`\u00a0`) between a number and its noun. `catalogs.mjs` asks for them, and leaves alone a time (10:30), an address and "de 10 à 20". The two spaces are written as escapes, so that they are seen in a review.

## Requests of a session

The Core takes a request of a session only with a signature of this browser's key and a counter above the last one (D184). `request.ts` signs whatever the table of routes says needs a session, so a page has nothing to do for it. What a page has to know:

- The requests of a session go one after the other, in all the tabs of a browser, because the counter would refuse one that is overtaken. Each waits until the headers of the answer before it are there, not its body, so a stream that stays open holds nobody up. A page that needs several things at once asks for them in one route rather than in several.
- A tab does not wait for its turn for ever: after a time it is told that another tab is busy, and can try again. `ANSWER_MS` stays longer than the Gateway waits for the Core, or the next request could overtake the one that was given up. An element that no longer needs an answer takes its question back with `readUntil`.
- A browser sends a request again by itself when its connection is cut before the answer, and the Core refuses the second. A read is then asked once more. A change is `no_answer`: it may have been done, and a page never says that it was not. A route whose answer the Core remembers by the id of the call, as that of a step-up, is asked again with the same `call_id`.
- Each passkey that is used in a session gives it another id to sign. `request.ts` asks for it when the Core says so, and sends the same request again, which the Core had not begun.
- A passkey falls due while a member types (`session.unproven`), and nothing of that request was done. A page with a form keeps what was typed, asks for the passkey in its place with `proveSession`, and then sends the same change again with the same `call_id`. It does not send the member to the home page.
- A frame cannot sign. Its address has a ticket that is good once, so an element that shows external content asks for a new one each time.
- A browser without a key, without a session it can sign for, or that keeps no data gets a page that says so (`session.ts`).

## What changed

A page that shows data keeps them up to date with `whenChanged` (`src/changes.ts`, D187), from the time it is connected until it is not:

```ts
this.stopListening = whenChanged(({ everything, records }) => {
  if (everything || records.some(({ id }) => id === this.shown)) {
    void this.readShown(); // with readAgain
  }
});
```

- A notice says which records changed, and nothing of what is in them. With `everything`, the page reads all that it shows: so it is after each opening of a stream, when the page is seen again, and about every 30 seconds while there is no stream, or none that lasts. Its `version` counts the changes of that stream; it is not the version of the record.
- What a page reads by itself, after a notice or at a time of its own, it asks for with `readAgain`. That does not make the session last. What a member asks for is asked with `read`. A change never goes by itself.
- A page that nobody sees hears nothing and need not ask: it is told `everything` once it is seen.
- When a reading fails, the page leaves on the screen what is there, and reads again after a while, with `readAgain`: nothing tells it a second time before the next change, or the next stream, which may be 10 minutes away. The shell says when the session is over.
- A list that a member is typing in is not replaced under their hands: the page keeps what was typed.

On the side of the Core, whoever commits a change calls `Access::announce` with the id and with who may read it, and whoever changes the rights of a member calls `Access::rights_changed`.

## An action to confirm

An action that needs a passkey has an element made from `Confirm`: the name the Core has for it, what reads its parameters, and what says them. The page gives the element the prompt that the route answered, and nothing else. What a member reads comes from the bytes they sign, which are those the Core executes, and it stays on the screen until the dialog of the browser has ended: a page that gives another prompt meanwhile, or takes the element away, ends the dialog, and nothing is sent. If it was sent already, the element says what became of it before it shows the other. So a mistake of a page does not show one thing and have another confirmed. Bytes that the element does not know to the last field offer nothing to confirm. `browser/confirming.ts` has an example.

`describe` says all that the action decides, in texts of the catalogs. What somebody else wrote, such as the name of a file, is of the type `Foreign`, which no text of the catalogs takes. It goes to a `<vilicus-foreign-text>` (`src/foreign.ts`): it is in a block of its own, all of it, with a mark in the place of each character that nobody sees or that turns the text around. It is still not relied on alone, since letters of two alphabets can look the same.

## Tests in browsers, types and packages

The browsers are pinned in `browser/Dockerfile`, by version and hash. The tests name the versions too, and fail when the two differ.

A type of the API is declared in `crates/vilicus-proto/src/client.rs`, a route in `client/route.rs` and an error in `client/error.rs`. The tests of that crate then fail until the generated files are printed again:

```bash
VILICUS_WRITE_GENERATED=1 cargo test -p vilicus-proto --frozen --config ci/cargo-vendored.toml generated
```

A new npm package needs the owner's approval, an entry in `ci/web_packages.toml` and an exact version in `package.json`. The lockfile is written in the image `check.sh` names, with `npm install --package-lock-only --ignore-scripts`.
