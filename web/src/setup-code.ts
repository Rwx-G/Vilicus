import { html, type TemplateResult } from "lit";

import { routes } from "./api/client-api.generated.ts";
import { change, isSetupState, read } from "./api/request.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { codeErrorKey, isAtName, mayHaveOpened } from "./setup.ts";
import { steps } from "./setup-style.ts";
import { type TextKey, text } from "./text.ts";

/** Asks for the setup code, and says how to get it. It sends `opened` once Vilicus took it. */
class SetupCode extends Component {
  static override properties = {
    error: { state: true },
    isTrying: { state: true },
  };

  static override styles = [controls, steps];

  /** What was wrong with the last code. */
  declare private error: TextKey | null;
  declare private isTrying: boolean;

  constructor() {
    super();
    this.error = null;
    this.isTrying = false;
  }

  private readonly giveCode = async (submit: Event): Promise<void> => {
    submit.preventDefault();
    const field = this.renderRoot.querySelector("input");
    if (this.isTrying || field === null) {
      return;
    }
    this.isTrying = true;
    const outcome = await change(routes.openSetup, { code: field.value }, isSetupState);
    const isOpened = outcome.kind === "answered" || (mayHaveOpened(outcome) && (await this.hasTheSetup()));
    this.isTrying = false;
    if (outcome.kind === "answered" || isOpened) {
      this.dispatchEvent(new Event("opened"));
      return;
    }
    this.error = codeErrorKey(outcome);
    await this.updateComplete;
    // Where the code is written, which is what has to be looked at again.
    field.focus();
  };

  private async hasTheSetup(): Promise<boolean> {
    const setup = await read(routes.setup, isSetupState);
    return setup.kind === "answered" && setup.answer.kind !== "code_needed";
  }

  protected override render(): TemplateResult {
    return html`
      ${isAtName() ? this.stepsAtName() : html`${this.atHand()}${this.stepsAtAddress()}`}
      <form @submit=${this.giveCode}>
        <label for="code">${text("setup.code")}</label>
        <input
          id="code"
          type="text"
          autocomplete="off"
          autocapitalize="characters"
          spellcheck="false"
          aria-describedby="said"
          aria-invalid=${this.error === null ? "false" : "true"}
        />
        <div id="said" class="said" role="status">${this.said()}</div>
        <button type="submit" ?disabled=${this.isTrying}>${text("setup.open_it")}</button>
      </form>
    `;
  }

  /** What the end of the setup asks for is said at its beginning. */
  private atHand(): TemplateResult {
    return html`
      <h2>${text("setup.hand")}</h2>
      <ul>
        <li>${text("setup.hand.name")}</li>
        <li>${text("setup.hand.device")}</li>
        <li>${text("setup.hand.phone")}</li>
        <li>${text("setup.hand.paper")}</li>
      </ul>
    `;
  }

  /** The browser took the certificate of the name, so there is nothing to compare. */
  private stepsAtName(): TemplateResult {
    return html`
      <ol>
        <li>${text("setup.step.command")} <code>${text("setup.command.token")}</code></li>
        <li>${text("setup.step.code")}</li>
      </ol>
    `;
  }

  private stepsAtAddress(): TemplateResult {
    return html`
      <ol>
        <li>${text("setup.step.command")} <code>${text("setup.command.status")}</code></li>
        <li>
          <span>${text("setup.step.fingerprint")}</span>
          <details>
            <summary>${text("setup.fingerprint.how")}</summary>
            <p>${text("setup.fingerprint.where")}</p>
            <p>${text("setup.fingerprint.compare")}</p>
            <p>${text("setup.fingerprint.chrome")}</p>
            <p>${text("setup.fingerprint.firefox")}</p>
          </details>
        </li>
        <li>${text("setup.step.code")}</li>
      </ol>
    `;
  }

  private said(): TemplateResult {
    if (this.isTrying) {
      return html`<p class="quiet">${text("setup.trying")}</p>`;
    }
    return this.error === null
      ? html`<p class="quiet">${text("setup.code.hint")}</p>`
      : html`<p class="wrong">${text(this.error)}</p>`;
  }
}

customElements.define("vilicus-setup-code", SetupCode);
