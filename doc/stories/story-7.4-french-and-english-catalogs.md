---
title: 'French and English catalogs'
epic: 7
story: 4
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-110, UX-DR6, NFR-8, D181]
---

# Story 7.4: French and English catalogs

As a member,
I want the web client in French or English following my setting,
So that every adult of the household can use the primary channel in their language.

**Acceptance Criteria:**

**AC1 (FR-110, UX-DR6)**
**Given** any user-facing string of the web client
**When** it is rendered
**Then** it comes from a message key with an entry in both the French and the English catalog

**AC2 (FR-110, NFR-8)**
**Given** a member with no language setting
**When** the client loads
**Then** it uses the browser's language when it is French or English, and English otherwise
**And** once the member sets a language, that setting wins on every device

**AC3 (UX-DR6)**
**Given** a message key present in one catalog and missing in the other
**When** CI runs the catalog check
**Then** the merge is blocked

**AC4 (FR-110)**
**Given** the CLI
**When** any command prints output
**Then** it is in English only

**Dependencies:**
- Story 7.3 (web client shell)

**References:**
- `doc/prd.md` FR-110
- `doc/architecture-spine.md` Consistency Conventions (Text and language)
- `doc/decisions.md` D113

## Implementation Notes

**The catalogs** are `web/src/text/en.ts` and `fr.ts`, typed by `web/src/text/message.ts`. English says what keys and places there are. The compiler refuses a French text that is missing, a place or a form of a number that was forgotten, and a call without its value; `web/catalogs.mjs` says it in plain words, first in `web/check.sh`. It takes the errors of the API from the types that `vilicus-proto` prints. An error the client does not know still goes by its retry class.

**The language** is the `lang` of the document and nothing else. The Gateway embeds a document for each language and serves the one that `Accept-Language` prefers. The client reads `lang`, and each component writes itself again when it changes (`web/src/component.ts`). `setLanguage` writes the setting of a member there, and wins; it is alone to do so, and gives the browser's language back at a sign-out. The page says nothing before its first answer, or for 500 ms, so that a member whose setting is another language does not see the browser's flash.

**The lint** takes what is shown only from `text()` or a template: what `render` returns, the content of a template, `alt`, `title`, the labels that are read out, `document.title`. A style sheet has no string and no value. It also refuses a sentence outside the catalogs, but in an error that is thrown. Other literals pass. It finds mistakes and is no proof (`web/README.md` says what it does not follow).

**How French is written** is in `web/README.md`: *vous*, no word that agrees with the reader, the terms of the glossary.

**Large letters.** At 320 pixels and 200 %, "Configuration" was cut without a hyphen in Firefox, and "Réessayer" had its last letter alone. The margins, the titles and the button are now bounded by the width of the screen.

## Deviations

- *AC2, "the browser's language".* A browser that prefers a third language first, such as Breton and then French, gets the one of the two it ranks higher, and not English. English stays for a browser that names neither.
- *AC2, "once the member sets a language".* There is no member, no session and no setting yet. The place where it wins is built and tested; storing it and sending it are left (Open points).
- *AC4.* The CLI printed English already. The tests hold it to that.

## Choices made without the owner

They are recorded as D181, Proposed: *vous*; the Gateway chooses the language of the page; regions count for nothing, so English writes dates as in the United States; no words before the first answer, rather than a cookie; the texts are TypeScript; the English texts of 7.3 were reworded where they read like a machine.

## Open points

- **For the owner:** D181 and the French texts.
- **The setting has no story.** No story of Epic 9 stores a language. Proposed: 9.1 stores the one the first member enrols in, 9.9 lets a member change it, and the first answer that tells a session who the member is carries it. The client then gives it to `setLanguage` before it shows anything of that answer. Nothing calls `setLanguage` yet, so the bundle is without it, and the browser tests bundle it with the client.
- **7.6 and later:** a new error of the API needs its two texts. The five of the passphrase (Story 4.4) are there, and a test of `vilicus-core` holds them. The first story that shows data of the household, such as a name, adds to the lint how.
- **7.6:** `instance.signed_out` becomes "Vous devez vous connecter" once one can.
- **A page that the browser translates** may have its `lang` changed by the browser. Not tried.
- **8.1:** the notification templates are rendered by the Core and have catalogs of their own.
- **Instants:** no text has one yet. They are written with the day in letters and the time.

## Review

An independent review found the design sound and asked for changes, all made:

1. *Text of no catalog passed the lint.* It now judges what `render` and the methods of type `TemplateResult` return, every assignment, the variables given to a text, and any string or value of a style sheet; `nothing` and `html` count only as Lit's. Each hole has a case in `lint.test.mjs` that failed before.
2. *The CLI test missed short French and other languages.* It also refuses a letter outside ASCII in the texts of the shipped crates. The three messages of the review are refused.
3. *The setting would flash the browser's language.* No words before the first answer or 500 ms, and `setLanguage`.
4. *French texts, and the English ones with the same fault.* Rewritten. An unknown outcome now says what a second request could do, and the page of the instance, which only reads, does not speak of it.
5. *A text left in English in the French catalog* is named.
6. *A time or an address* is no fault of French any more, and a number without its no-break space is one.
7. *`Accept-Language`:* `Vary` on the document, `Q=`, and `*` for the languages that are not named. A weight with a sign or an exponent is not read.
8. *Components:* `Component` follows the language, and the lint refuses `LitElement` elsewhere.

## Result

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** | `web/lint.mjs`; `lint.test.mjs`, a case for each way to show words of no catalog |
| AC2, the browser's language | **Pass** | `a_page_is_in_the_language_the_browser_prefers`; in browsers, "a browser in ... gets the client in ...", with the page as it is served and without its script |
| AC2, the member's setting | **Partly**: the place where it wins, without a setting to store | In browsers, "the setting of a member wins over the browser's language, until the member signs out" and "a member whose setting is another language never sees that of the browser" |
| AC3 | **Pass** | `web/catalogs.mjs` in `web/check.sh`, with `catalogs.test.mjs`; the compiler, with `catalogs.types.ts` |
| AC4 | **Pass** | `the_cli_prints_english_alone`, `a_program_gets_no_variable_of_the_session` |

**Gates,** on `938b3773`, from an LF export in the pinned Rust image, all exit 0: `cargo fmt`, `clippy -D warnings`, `cargo build`, `cargo test --workspace` (1899 passed, 8 ignored), the CI unit tests, `check_workspace.py`, `check_supply_chain.py` with and without `--vendor`, `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, `release_gates.py check`, `check_web.py`, and `web/check.sh`. `deb40870` passed the same, but for `web/check.sh`, which was not run on it.

**Browsers:** 168 tests in the four browsers of Story 7.3, each as a desktop and as a phone, all pass. Each state is shown in both languages at 320 pixels with letters twice as large.

**In the Debian 13 VM,** `package-gateway` passed with the package of `938b3773`.

**Mutations,** all refused: a French text, a place and a plural form taken out; a word written in the shell; an error of the API without a text; a value not given; a line of French in the CLI; a Gateway that serves the first document, and one that does not compare the weights; a text of the passphrase taken out; a shell that does not follow `lang`.

**Not run:** the mutation that gives the programs of systemd the variables of the session, which a hook of the workspace refused; the other release gates; the oracles and `ci/key_memory.py`, since no code of theirs changed; `cargo deny`, `vet` and `audit`, since no manifest changed; the jobs on GitHub's runners.
