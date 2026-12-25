/**
 * The client with what a story that has an action to confirm adds to it: no page of the product has one yet. The
 * action is that of the testbed (testing/vilicus-testbed/src/access.rs), and what it shows is no text of the catalogs.
 * The tests serve this module in the place of the client's.
 */
import "../src/main.ts";

import { html, type TemplateResult } from "lit";

import { type Cbor, fieldsOf, type Foreign, textOf } from "../src/api/cbor.ts";
import type { StepUpPrompt } from "../src/api/client-api.generated.ts";
import { Confirm } from "../src/confirm.ts";

class ConfirmSay extends Confirm<Foreign> {
  protected override readonly actionName: string = "testbed.say";

  protected override understand(parameters: Cbor): Foreign {
    return textOf(fieldsOf(parameters, ["text"])("text"));
  }

  protected override describe(what: Foreign): TemplateResult {
    return html`<p>It says:</p>
      <vilicus-foreign-text .foreign=${what}></vilicus-foreign-text>`;
  }
}
customElements.define("testbed-confirm-say", ConfirmSay);

/** The same words for another action, which is not the one that is asked. */
class ConfirmOther extends ConfirmSay {
  protected override readonly actionName: string = "testbed.other";
}
customElements.define("testbed-confirm-other", ConfirmOther);

declare global {
  /** Shows what `asked` asks to confirm, in the place of the page. */
  var showPrompt: (asked: StepUpPrompt, isOther?: boolean) => void;
  /** Gives another prompt to the element that is there. */
  var givePrompt: (asked: StepUpPrompt) => void;
  /** How many of them told that they were done. */
  var confirmed: number;
}

globalThis.confirmed = 0;
globalThis.showPrompt = (asked, isOther = false) => {
  const confirm = isOther ? new ConfirmOther() : new ConfirmSay();
  confirm.asked = asked;
  confirm.addEventListener("confirmed", () => {
    globalThis.confirmed += 1;
  });
  document.body.replaceChildren(confirm);
};
globalThis.givePrompt = (asked) => {
  (document.body.firstElementChild as ConfirmSay).asked = asked;
};
