import { html, type TemplateResult } from "lit";

import { type Cbor, fieldsOf } from "./api/cbor.ts";
import { routes, type StepUpPrompt } from "./api/client-api.generated.ts";
import { isStepUpPrompt, read } from "./api/request.ts";
import { Component } from "./component.ts";
import { Confirm } from "./confirm.ts";
import { controls } from "./controls.ts";
import { secretErrorKey } from "./setup.ts";
import { steps } from "./setup-style.ts";
import { type TextKey, text } from "./text.ts";

/** Asks the administrator to confirm that their recovery code is replaced. */
class ConfirmReplacing extends Confirm<null> {
  protected override readonly actionName: string = "administrator.replace_code";

  protected override understand(parameters: Cbor): null {
    fieldsOf(parameters, []);
    return null;
  }

  protected override describe(): TemplateResult {
    return html`
      <p>${text("replace.confirm")}</p>
      <p>${text("replace.works_until")}</p>
      <p>${text("private.confirm.told")}</p>
    `;
  }
}
customElements.define("vilicus-confirm-replacing", ConfirmReplacing);

/**
 * Lets the administrator have a recovery code replaced that was lost or read by somebody else (Story 8.5). It sends
 * `kept` once they confirmed it, and the server finishes it.
 */
class ReplaceCode extends Component {
  static override properties = {
    asked: { state: true },
    error: { state: true },
    isTrying: { state: true },
  };

  static override styles = [controls, steps];

  declare private asked: StepUpPrompt | null;
  declare private error: TextKey | null;
  declare private isTrying: boolean;

  constructor() {
    super();
    this.asked = null;
    this.error = null;
    this.isTrying = false;
  }

  private readonly ask = async (): Promise<void> => {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    const outcome = await read(routes.replaceRecoveryCode, isStepUpPrompt);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      this.asked = outcome.answer;
    } else {
      this.error = secretErrorKey(outcome);
    }
  };

  private readonly done = (): void => {
    this.dispatchEvent(new Event("kept"));
  };

  protected override render(): TemplateResult {
    if (this.asked !== null) {
      return html`<vilicus-confirm-replacing .asked=${this.asked} @confirmed=${this.done}></vilicus-confirm-replacing>`;
    }
    return html`
      <ul>
        <li>${text("replace.works_until")}</li>
        <li>${text("replace.server")}</li>
        <li>${text("replace.hand")}</li>
      </ul>
      <div class="said" role="status">
        ${this.error === null ? html`` : html`<p class="wrong">${text(this.error)}</p>`}
      </div>
      <button type="button" ?disabled=${this.isTrying} @click=${this.ask}>${text("replace.ask")}</button>
    `;
  }
}
customElements.define("vilicus-replace-code", ReplaceCode);
