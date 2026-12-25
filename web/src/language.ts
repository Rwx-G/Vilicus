/** The languages of the client. The first is for a browser that prefers neither. */
export const languages = ["en", "fr"] as const;

export type Language = (typeof languages)[number];

/**
 * The language of the document, which is the one place that says it: a screen reader reads by it, and every text is
 * written in it. The Gateway serves the document in the language the browser prefers.
 */
export function language(): Language {
  const { lang } = document.documentElement;
  return isLanguage(lang) ? lang : languages[0];
}

/** Whether `value`, such as what the API gives for the setting of a member, is a language the client has. */
export function isLanguage(value: unknown): value is Language {
  return languages.some((each) => each === value);
}
