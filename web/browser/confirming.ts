/**
 * The client with what a story that has an action to confirm adds to it: no page of the product shows `Confirm` yet.
 * The tests serve this module in the place of the client's.
 */
import "../src/main.ts";

import type { StepUpPrompt } from "../src/api/client-api.generated.ts";
import { Confirm } from "../src/confirm.ts";

declare global {
  /** Shows what `asked` asks to confirm, in the place of the page. */
  var showPrompt: (asked: StepUpPrompt, what: string) => void;
  /** How many of them told that they were done. */
  var confirmed: number;
}

globalThis.confirmed = 0;
globalThis.showPrompt = (asked, what) => {
  const confirm = new Confirm();
  confirm.asked = asked;
  const text = document.createElement("p");
  text.textContent = what;
  confirm.append(text);
  confirm.addEventListener("confirmed", () => {
    globalThis.confirmed += 1;
  });
  document.body.replaceChildren(confirm);
};
