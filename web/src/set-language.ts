import { type Language, language } from "./language.ts";

/** The language the document was served in, once another was set. */
let served: Language | undefined;

/**
 * Sets the language of the page, which then writes itself again. The setting of a member goes here as soon as a
 * session tells it and `isLanguage` holds, and before anything else of that answer is shown. Without a language, as for a member who signs
 * out, the page is again in the one the browser prefers. No session tells one yet, so nothing calls this and the
 * bundle is without it.
 */
export function setLanguage(chosen?: Language): void {
  served ??= language();
  document.documentElement.lang = chosen ?? served;
}
