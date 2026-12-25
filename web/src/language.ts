/** The languages of the client. The first is for a browser that prefers neither. */
export const languages = ["en", "fr"] as const;

export type Language = (typeof languages)[number];

/**
 * The language of the document, which is the one place that says it: a screen reader reads by it, and every text is
 * written in it. The Gateway serves the document in the language the browser prefers. The setting of a member, once a
 * session tells it, is written there too, and wins over the browser's; the page then shows itself again.
 */
export function language(): Language {
  return languages.find((each) => each === document.documentElement.lang) ?? languages[0];
}
