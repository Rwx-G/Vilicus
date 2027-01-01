// Story 7.4: the catalogs, the check that CI makes of them (AC3), and how a text is written.
import assert from "node:assert/strict";
import { test } from "node:test";

import { alertFaults, alertsOf, alertsOfApi, catalogs, errorsOf, errorsOfApi, faults, faultsOfClient, unused } from "../catalogs.mjs";
import { languages } from "../src/language.ts";
import { textIn } from "../src/text.ts";

const ERRORS = errorsOfApi();

test("the catalogs are whole, and each language has one", () => {
  assert.deepEqual(faultsOfClient(), []);
  assert.deepEqual(Object.keys(catalogs), [...languages]);
  assert.ok(ERRORS.length > 1);
});

/** The faults of the catalogs with `changes` made to those of French. An `undefined` takes a text out. */
function withFrench(changes, errors = ERRORS) {
  const fr = Object.fromEntries(
    Object.entries({ ...catalogs.fr, ...changes }).filter(([, message]) => message !== undefined),
  );
  return faults({ ...catalogs, fr }, errors);
}
const counted = "instance.asks_again";
const { by, cases } = catalogs.fr[counted];

test("AC3: a text that one language alone has is named", () => {
  assert.deepEqual(withFrench({ "action.again": undefined }), ['fr: "action.again" has no text; it is in en']);
  assert.deepEqual(withFrench({ "action.other": "Autre" }), ['en: "action.other" has no text; it is in fr']);
});

test("each error that vilicus-proto declares has a text in each language", () => {
  for (const key of ERRORS) {
    assert.deepEqual(withFrench({ [key]: undefined }), [`fr: "${key}" has no text; it is in en`]);
  }
  const added = [...ERRORS, "error.newer"];
  assert.deepEqual(
    withFrench({}, added),
    languages.map((language) => `${language}: "error.newer" has no text; it is an error of the API`),
  );
  assert.match(withFrench({ [ERRORS[0]]: "Non {page:text}" }).join(), /an error gives nothing to put there/);
  assert.throws(() => errorsOf("export type ErrorMessageKey = string;"), /no ErrorMessageKey/);
});

test("Story 9.16, AC3: each kind of alert that vilicus-proto declares says what happened and what to do in each language", () => {
  const keys = alertsOfApi();
  assert.deepEqual(alertFaults(catalogs, keys), []);
  for (const key of keys) {
    for (const language of languages) {
      const { [key]: _, ...others } = catalogs[language];
      assert.deepEqual(alertFaults({ ...catalogs, [language]: others }, keys), [`${language}: "${key}" has no text; it is a kind of alert`]);
    }
  }
  const audience = (name, kind) => `export type ${name} =\n  /** One. */\n  | { readonly kind: "${kind}" }\n  /** Two. */\n  | { readonly kind: "other"; readonly value: About };\n\n`;
  const generated = audience("AlertToAdults", "newer") + audience("AlertToAdministrator", "newest");
  assert.deepEqual(alertsOf(generated), [
    "alert.adults.newer", "alert.adults.newer.do", "alert.adults.other", "alert.adults.other.do",
    "alert.administrator.newest", "alert.administrator.newest.do", "alert.administrator.other", "alert.administrator.other.do",
  ]);
  const added = [...keys, "alert.adults.newer"];
  assert.deepEqual(alertFaults(catalogs, added), languages.map((language) => `${language}: "alert.adults.newer" has no text; it is a kind of alert`));
  assert.match(alertFaults(catalogs, keys.slice(1)).join(), /is the text of no kind of alert/);
  assert.throws(() => alertsOf("export type AlertToAdults = string;"), /no AlertToAdults/);
});

test("Story 9.16: no alert speaks of a password or a code, so that none has somebody type one, and none has a place for a value", () => {
  const SECRET = /password|passphrase|\bcodes?\b|\bPIN\b|mot de passe|phrase secr/i;
  for (const catalog of Object.values(catalogs)) {
    for (const key of alertsOfApi()) {
      assert.doesNotMatch(catalog[key], SECRET, key);
      assert.doesNotMatch(catalog[key], /[{<]|https?:/, key);
    }
  }
});

test("AC3: a place that is forgotten, or that one language alone has, is named", () => {
  assert.deepEqual(withFrench({ "page.title": "Vilicus" }), [
    'fr: "page.title" has no place {page:text}, and another of its texts has',
  ]);
  assert.deepEqual(withFrench({ "name": "{page:text}" }), [
    'en: "name" has no place {page:text}, and another of its texts has',
  ]);
  assert.deepEqual(withFrench({ [counted]: { by, cases: { ...cases, one: "bientôt" } } }), [
    `fr: "${counted}" has no place {seconds:number} for the numbers of "one", and another of its texts has`,
  ]);
});

test("AC3: the forms of a number are those of the language", () => {
  for (const form of Object.keys(cases)) {
    const { [form]: _, ...others } = cases;
    assert.deepEqual(withFrench({ [counted]: { by, cases: others } }), [
      `fr: "${counted}" has no form for the numbers of "${form}"`,
    ]);
  }
  assert.match(withFrench({ [counted]: { by, cases: { ...cases, few: cases.other } } }).join(), /which the language has not/);
  assert.match(withFrench({ [counted]: { by: "minutes", cases } }).join(), /no place for a number/);
  assert.match(withFrench({ [counted]: cases.other }).join(), /in one language and not in another/);
});

test("French is written with the marks of French", () => {
  const isFine = (text) => withFrench({ "name": text }).length === 0;
  const marks = ["Oui\u202f: non\u202f; quoi\u202f? Ah\u202f!", "«\u202fd’accord\u202f»", "Quoi\u202f?!", "«\u202fQuoi\u202f?\u202f»"];
  const noMarks = ["Il est 10:30", "https://example.com/?a=1", "à 10,5\u00a0%…", "16\u00a0caractères", "de 10 à 20", "10:30 et 11:30"];
  for (const text of [...marks, ...noMarks]) {
    assert.ok(isFine(text), text);
  }
  const slips = ["Oui : non", "Quoi?", "Quoi\u00a0?", "Ah!", "« oui\u202f»", "«\u202foui»", "l'eau", '"oui"', "“oui”", "oui...", " oui", "a  b", "{page", ""];
  slips.push("Voir\u00a0:", "Quoi?\u202f»", "Oui»", "16 caractères", "16 octets", "10 %");
  for (const text of slips) {
    assert.ok(!isFine(text), text);
  }
});

test("French says tu", () => {
  const isFine = (text) => withFrench({ "name": text }).length === 0;
  for (const text of ["Réessaie chez toi, c’est assez", "Au rez de chaussée"]) {
    assert.ok(isFine(text), text);
  }
  for (const text of ["Réessayez", "Rechargez-la", "Vous voilà", "À votre avis", "Vos listes"]) {
    assert.ok(!isFine(text), text);
  }
});

test("a text left in another language is named", () => {
  const { other } = catalogs.en[counted].cases;
  for (const [key, left] of [["action.again", catalogs.en["action.again"]], [counted, { by, cases: { ...cases, many: other } }]]) {
    assert.ok(withFrench({ [key]: left }).some((fault) => fault.startsWith(`fr: "${key}" is the text of another language`)), key);
    assert.match(withFrench({ [key]: left }).join(), /SAME \(web\/catalogs\.mjs\)/);
  }
});

test("a text that nothing shows is named", () => {
  const catalog = { "name": "", "page.old": "", "error.newer": "" };
  assert.deepEqual(unused(catalog, ['text("name")']), ['"page.old" is a text that nothing shows']);
});

test("a number is written, and takes the form, as the language has it", () => {
  const after = (language, seconds) => textIn(language, counted, { seconds });
  assert.match(after("en", 1), /after 1 second\.$/);
  assert.match(after("en", 0), /after 0 seconds\.$/);
  assert.match(after("en", 12_000), /after 12,000 seconds\.$/);
  assert.match(after("fr", 0), /après 0\u00a0seconde\.$/);
  assert.match(after("fr", 1.5), /après 1,5\u00a0seconde\.$/);
  assert.match(after("fr", 2), /après 2\u00a0secondes\.$/);
  assert.match(after("fr", 12_000), /après 12\u202f000\u00a0secondes\.$/);
  assert.match(after("fr", 1_000_000), /après 1\u202f000\u202f000\u00a0de secondes\.$/);
});

test("an instant is written as the language has it, where the browser is", () => {
  const instant = new Date(2026, 1, 3, 15, 4);
  // No text has such a place yet, so one is lent to it. The kind of a space differs between versions of ICU.
  const written = (language) => textIn(language, "page.title", { page: instant }).replaceAll(/\s/g, " ");
  assert.equal(written("en"), "February 3, 2026 at 3:04 PM - Vilicus");
  assert.equal(written("fr"), "3 février 2026 à 15:04 - Vilicus");
});

test("what stands at a place is taken as it is", () => {
  for (const page of ["{page:text}", "$&", "<b>"]) {
    assert.equal(textIn("fr", "page.title", { page }), `${page} - Vilicus`);
  }
});
