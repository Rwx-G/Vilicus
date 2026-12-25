/** What the compiler refuses of a catalog and of a call (Story 7.4). It fails where a line below is no error. */
import { textOf } from "../src/api/cbor.ts";
import { type TextKey, text } from "../src/text.ts";
import type { Message, Translation } from "../src/text/message.ts";

const source = {
  "name": "Vilicus",
  "greeting": "Hello {who:text}, it is {when:instant}",
  "lines": { by: "count", cases: { one: "{count:number} line", other: "{count:number} lines" } },
} as const satisfies Record<string, Message<"en">>;
type French = Translation<"fr", typeof source>;

const name = "Vilicus";
const greeting = "{when:instant}, {who:text}";
const lines = {
  by: "count",
  cases: { one: "{count:number} ligne", many: "{count:number} de lignes", other: "{count:number} lignes" },
} as const;

export const whole = { name, greeting, lines } satisfies French;

// @ts-expect-error: a key is missing
export const withoutKey = { name, greeting } satisfies French;
// @ts-expect-error: a key that English has not
export const withAnother = { name, greeting, lines, other: "" } satisfies French;
// @ts-expect-error: one of the places is missing
export const withoutPlace = { name, greeting: "Bonjour {who:text}", lines } satisfies French;
// @ts-expect-error: a place is of another kind
export const withOtherKind = { name, greeting: "{who:number} {when:instant}", lines } satisfies French;
// @ts-expect-error: a text that counts became one that does not
export const withoutCount = { name, greeting, lines: "{count:number} lignes" } satisfies French;

const { one, many, other } = lines.cases;
// @ts-expect-error: French has a form for millions
export const withoutForm = { name, greeting, lines: { by: "count", cases: { one, other } } } satisfies French;
// @ts-expect-error: it follows from another place
export const byAnother = { name, greeting, lines: { by: "who", cases: lines.cases } } satisfies French;
// @ts-expect-error: a form without the number
export const formWithoutPlace = { name, greeting, lines: { by: "count", cases: { one: "une", many, other } } } satisfies French;
// @ts-expect-error: English has no such form
export const withoutSuchForm = { by: "count", cases: { one, many, other } } satisfies Message<"en">;

export const shown = [text("name"), text("page.title", { page: "x" }), text("instance.asks_again", { seconds: 1 })];

// @ts-expect-error: nothing is given for the place
export const givenNothing = text("instance.asks_again");
// @ts-expect-error: no text has this key
export const ofNoKey = text("nothing.has.it");
// @ts-expect-error: a place that the text has not
export const givenTooMuch = text("name", { page: "x" });
// @ts-expect-error: a word for a number
export const givenAnother = text("instance.asks_again", { seconds: "1" });
// @ts-expect-error: a text that somebody else wrote, which `<vilicus-foreign-text>` shows (Story 7.7)
export const givenForeign = text("page.title", { page: textOf("x") });
// @ts-expect-error: a key whose text needs a value is not shown as it is
export const asItIs: TextKey = "page.title";
