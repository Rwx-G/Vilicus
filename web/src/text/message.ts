/** What the compiler knows of a text, so that two catalogs cannot differ but in their words. */
import type { Language } from "../language.ts";

/** What a place in a text, `{name:kind}`, is given: each is written as the language writes it. */
interface Kinds {
  readonly text: string;
  readonly number: number;
  /** The day and the time, where the browser is. */
  readonly instant: Date;
}

export type Value = Kinds[keyof Kinds];

/** The forms a language has for a number (CLDR). French has one for whole millions: "un million de lignes". */
interface Forms {
  readonly en: "one" | "other";
  readonly fr: "one" | "many" | "other";
}

/** A text whose form follows from the number at the place `by`. */
interface Plural<Of extends Language, Form extends string = string> {
  readonly by: string;
  readonly cases: { readonly [Each in Forms[Of]]: Form };
}

export type Message<Of extends Language = Language> = string | { readonly [Each in Of]: Plural<Each> }[Of];

/** The places of a text, each as `name:kind`. */
type Places<Text> = Text extends `${string}{${infer Name}:${infer Kind}}${infer Rest}`
  ? `${Name}:${Kind}` | Places<Rest>
  : never;

/** The places of a message, in any of its forms. */
export type PlacesOf<Each> = Each extends { readonly cases: infer All } ? Places<All[keyof All]> : Places<Each>;

/** A text that has each of these places. */
type Holding<Place extends string> = [Place] extends [never]
  ? string
  : (Place extends string ? (text: `${string}{${Place}}${string}`) => void : never) extends (
        text: infer All extends string,
      ) => void
    ? All
    : never;

/** What the catalog of a language holds, for one that has the messages of `Source`. */
export type Translation<Of extends Language, Source> = {
  readonly [Key in keyof Source]: Source[Key] extends { readonly by: infer By }
    ? { readonly by: By } & Plural<Of, Holding<PlacesOf<Source[Key]>>>
    : Holding<PlacesOf<Source[Key]>>;
};

/** What is given for `Place`s, by their names. */
export type ValuesFor<Place extends string> = {
  readonly [Each in Place as Each extends `${infer Name}:${string}` ? Name : never]: Each extends `${string}:${infer Kind extends keyof Kinds}`
    ? Kinds[Kind]
    : never;
};
