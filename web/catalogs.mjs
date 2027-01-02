// Says in plain words what is wrong with the catalogs of the client (Story 7.4, AC3; D181): a text that one language
// has and another has not, a place or a form of a number that was forgotten, an error of the API without a text, a
// text that nothing shows, a text left in another language, and writing that is not that of its own. The compiler refuses the first of these too,
// from the types of web/src/text/message.ts.
//
// Usage: node catalogs.mjs, in web/
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { en } from "./src/text/en.ts";
import { fr } from "./src/text/fr.ts";

export const catalogs = { en, fr };

const PLACE = /\{(\w+:(\w+))\}/g;
/** Narrow no-break space, which French has inside its marks. A catalog writes it as an escape, to be seen. */
const NARROW = "\u202f";

/** What no text has, whatever its language: a mark of a keyboard in the place of the one of a book, or a slip. */
const SLIPS = [
  [/[{}]/, "a brace that is part of no place"],
  [/"/, "straight quotation marks"],
  [/\.\.\./, "three full stops for an ellipsis"],
  [/^\s|\s$|\s{2}/, "a space too many"],
  [/\u2014/, "an em dash"],
];
/** The only texts that are the same in every language. Another that is was not translated. */
const SAME = [
  "name", "page.title", "content.link.words", "setup.address", "setup.command.certificate", "setup.command.finish",
  "setup.command.gateway", "setup.command.key", "setup.command.restart", "setup.command.status", "setup.command.token",
  "alerts.topic.words", "clock.command", "stop.command", "enroll.language.english", "enroll.language.french", "enroll.papers.admin.title",
  "enroll_host.command", "pair.command", "reenroll.command", "pair.number.words",
  "passkey.name.administration", "passkey.name.member", "recovery.command", "setup.number.words", "setup.secret.words", "text.foreign",
];
/** Between a number and its noun a line may not break. These words are no noun: "de 10 à 20". */
const PLAIN_AFTER_NUMBER = "à|a|au|de|du|en|est|et|ou|par|pour|sur";
/** French says *tu*. Its other words that end in `ez` are few. */
const VOUS = /(?<!\p{L})(?:vous|votre|vos|(?!(?:assez|chez|nez|rez)(?!\p{L}))\p{L}+ez)(?!\p{L})/iu;
/** What a language writes in its own way. */
const WRITING = {
  en: [[/\s[;:!?]/, "a space before a mark"]],
  fr: [
    [/'/, "a straight apostrophe"],
    // Within a time or an address they are no marks.
    [new RegExp(`(?:[^${NARROW}?!][;:!?](?=[\\s».,…)]|$)|[^${NARROW}]»)`), "a mark without its narrow no-break space"],
    [new RegExp(`\\d (?!(?:${PLAIN_AFTER_NUMBER})(?!\\p{L}))[\\p{L}%€]`, "u"), "a number without its no-break space"],
    [new RegExp(`«(?!${NARROW})`), "a quotation mark without its narrow no-break space"],
    [/[“”]/, "quotation marks of English"],
    [VOUS, "\"vous\", or a verb that goes with it"],
  ],
};

/** The forms of a message, by their names. A text that does not count has one. */
const casesOf = (message) => (typeof message === "string" ? { text: message } : message.cases);
const placesOf = (text) => new Set([...text.matchAll(PLACE)].map(([, place]) => place));
const everyPlace = (message) => new Set(Object.values(casesOf(message)).flatMap((text) => [...placesOf(text)]));

/** What is wrong with `given`, the catalogs by their languages, when the API has the messages `errors`. */
export function faults(given, errors) {
  const languages = Object.keys(given);
  const found = [];
  for (const key of new Set([...errors, ...languages.flatMap((language) => Object.keys(given[language]))])) {
    const having = languages.filter((language) => Object.hasOwn(given[language], key));
    for (const language of languages) {
      const say = (what) => found.push(`${language}: "${key}" ${what}`);
      if (!having.includes(language)) {
        say(`has no text; ${having.length > 0 ? `it is in ${having.join(", ")}` : "it is an error of the API"}`);
        continue;
      }
      const message = given[language][key];
      const places = new Set(having.flatMap((language) => [...everyPlace(given[language][key])]));
      if (key.startsWith("error.") && (typeof message !== "string" || places.size > 0)) {
        say("has a place, and an error gives nothing to put there");
      }
      if (having.some((other) => typeof given[other][key] !== typeof message)) {
        say("follows from a number in one language and not in another");
      }
      if (typeof message !== "string") {
        const { pluralCategories } = new Intl.PluralRules(language).resolvedOptions();
        for (const form of pluralCategories.filter((form) => !Object.hasOwn(message.cases, form))) {
          say(`has no form for the numbers of "${form}"`);
        }
        for (const form of Object.keys(message.cases).filter((form) => !pluralCategories.includes(form))) {
          say(`has the form "${form}", which the language has not`);
        }
        if (!places.has(`${message.by}:number`)) {
          say(`follows from "${message.by}", which is no place for a number`);
        }
      }
      const before = having.slice(0, having.indexOf(language));
      const others = before.flatMap((other) => Object.values(casesOf(given[other][key])));
      if (!SAME.includes(key) && Object.values(casesOf(message)).some((text) => others.includes(text))) {
        say("is the text of another language: translate it, or add its key to SAME (web/catalogs.mjs) if both say the same");
      }
      for (const [form, text] of Object.entries(casesOf(message))) {
        const where = typeof message === "string" ? "" : ` for the numbers of "${form}"`;
        for (const place of places.difference(placesOf(text))) {
          say(`has no place {${place}}${where}, and another of its texts has`);
        }
        const words = text.replaceAll(PLACE, (_, place, kind) => (kind === "number" ? "0" : "x"));
        for (const [slip, name] of [...SLIPS, ...WRITING[language]]) {
          if (slip.test(words)) {
            say(`has ${name}: ${text}`);
          }
        }
        if (!/\S/.test(words)) {
          say("is empty");
        }
      }
    }
  }
  return found;
}

/** The unions of the API that say what an alert is about, with the word for each in the key of its texts. */
const ALERTS = { AlertToAdults: "adults", AlertToAdministrator: "administrator" };

/** The keys of the texts of each kind of alert that vilicus-proto prints: what happened, and what to do. */
export function alertsOf(generated) {
  return Object.entries(ALERTS).flatMap(([name, audience]) => {
    const [, union] = new RegExp(`^export type ${name} =((?:\\n(?!\\n).*)+?);$`, "m").exec(generated) ?? [];
    const kinds = [...(union ?? "").matchAll(/^ {2}\| \{ readonly kind: "([^"]+)"/gm)].map(([, kind]) => kind);
    if (kinds.length === 0) {
      throw new Error(`the generated types have no ${name}`);
    }
    return kinds.flatMap((kind) => [`alert.${audience}.${kind}`, `alert.${audience}.${kind}.do`]);
  });
}

/** What the texts of the alerts lack or have too much: each kind is held to have both, in each of `given`. */
export function alertFaults(given, keys) {
  return Object.entries(given).flatMap(([language, catalog]) => [
    ...keys.filter((key) => !Object.hasOwn(catalog, key)).map((key) => `${language}: "${key}" has no text; it is a kind of alert`),
    ...Object.keys(catalog)
      .filter((key) => /^alert\.(adults|administrator)\./.test(key) && !keys.includes(key))
      .map((key) => `${language}: "${key}" is the text of no kind of alert`),
  ]);
}

/**
 * The keys of `catalog` that no module of `sources` names. An error is named by the API, and looked up, and so are the
 * texts `named` of the alerts.
 */
export function unused(catalog, sources, named = []) {
  return Object.keys(catalog)
    .filter((key) => !key.startsWith("error.") && !named.includes(key) && !sources.some((source) => source.includes(`"${key}"`)))
    .map((key) => `"${key}" is a text that nothing shows`);
}

/** The keys that vilicus-proto prints for the errors of the API. */
export function errorsOf(generated) {
  const [, union] = /^export type ErrorMessageKey =((?:\s*\| "[^"]+")+);/m.exec(generated) ?? [];
  if (union === undefined) {
    throw new Error("the generated types have no ErrorMessageKey");
  }
  return [...union.matchAll(/"([^"]+)"/g)].map(([, key]) => key);
}

const WEB = fileURLToPath(new URL(".", import.meta.url));

const api = () => readFileSync(join(WEB, "src/api/client-api.generated.ts"), "utf8");

export const errorsOfApi = () => errorsOf(api());

export const alertsOfApi = () => alertsOf(api());

/** What is wrong with the catalogs of the client. */
export function faultsOfClient() {
  const users = readdirSync(join(WEB, "src"), { recursive: true })
    .map((path) => path.replaceAll("\\", "/"))
    .filter((path) => path.endsWith(".ts") && !path.startsWith("text/"))
    .map((path) => join(WEB, "src", path));
  const sources = [...users, join(WEB, "build.mjs")].map((path) => readFileSync(path, "utf8"));
  const alerts = alertsOfApi();
  return [...faults(catalogs, errorsOfApi()), ...alertFaults(catalogs, alerts), ...unused(en, sources, alerts)];
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const found = faultsOfClient();
  for (const fault of found) {
    console.error(`web/src/text: ${fault}`);
  }
  process.exitCode = found.length > 0 ? 1 : 0;
}
