/** The client, and the setting of a member, which no session tells it yet: the tests give it one from outside. */
import "../src/main.ts";
import { setLanguage } from "../src/set-language.ts";

Object.assign(globalThis, { setLanguage });
