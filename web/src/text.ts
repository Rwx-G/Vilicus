import type { ApiError } from "./api/client-api.generated.ts";
import type { Unsigned } from "./device.ts";
import type { OtherAccount } from "./passkey.ts";
import { type Language, language } from "./language.ts";
import { en } from "./text/en.ts";
import { fr } from "./text/fr.ts";
import type { Message, PlacesOf, Translation, Value, ValuesFor } from "./text/message.ts";

/** English is held to its own rules here: each form of a text has all of its places. */
const catalogs = {
  en: byName<Message>(en satisfies Translation<"en", typeof en>),
  fr: byName<Message>(fr),
};

export type MessageKey = keyof typeof en;

/** The places of a text in any language, so that no catalog has one that nothing is given for. */
type PlacesAt<Key extends MessageKey> = PlacesOf<(typeof en | typeof fr)[Key]>;

/** The keys of the texts that are the same whenever they are shown. */
export type TextKey = { [Key in MessageKey]: [PlacesAt<Key>] extends [never] ? Key : never }[MessageKey];

type Given<Key extends MessageKey> = [PlacesAt<Key>] extends [never] ? [] : [values: ValuesFor<PlacesAt<Key>>];

/** The text of `key` in the language of the page. */
export function text<Key extends MessageKey>(key: Key, ...given: Given<Key>): string {
  return textIn(language(), key, ...given);
}

export function textIn<Key extends MessageKey>(language: Language, key: Key, ...given: Given<Key>): string {
  const message = catalogs[language].get(key) as Message;
  const values = byName<Value>(given[0] ?? {});
  let form: string;
  if (typeof message === "string") {
    form = message;
  } else {
    const category = new Intl.PluralRules(language).select(values.get(message.by) as number);
    form = byName<string>(message.cases).get(category) as string;
  }
  return form.replaceAll(/\{(\w+):\w+\}/g, (_, place: string) => written(language, values.get(place) as Value));
}

function byName<Each>(table: Readonly<Record<string, Each>>): Map<string, Each> {
  return new Map(Object.entries(table));
}

function written(language: Language, value: Value): string {
  switch (typeof value) {
    case "string":
      return value;
    case "number":
      return new Intl.NumberFormat(language).format(value);
    default:
      return new Intl.DateTimeFormat(language, { dateStyle: "long", timeStyle: "short" }).format(value);
  }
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

/** The key of what a member is told where this browser had nothing to sign a request with. */
export function unsignedTextKey({ why }: Unsigned): TextKey {
  switch (why) {
    case "not_paired":
      return "device.not_paired.explanation";
    case "no_storage":
      return "device.no_storage.explanation";
    case "no_session":
      return "error.session.ended";
    case "other_session":
      return "device.other_session.explanation";
    case "busy":
      return "device.busy.explanation";
    case "too_old":
      return "device.too_old.explanation";
  }
}

/** What is said of a passkey that is of the other account of this browser. */
export const otherAccountKey = ({ given }: OtherAccount): TextKey =>
  given === "member" ? "passkey.of_member" : "passkey.of_administration";

/** Whether this version has a text for `key`, which the compiler may take for granted of a server of the same version. */
export const isMessageKey = (key: string): boolean => Object.hasOwn(en, key);

/** Each is a `TextKey` too, or this does not compile: an error says nothing that could stand at a place. */
function isErrorKey(key: string): key is Extract<MessageKey, `error.${string}`> {
  return key.startsWith("error.") && isMessageKey(key);
}
