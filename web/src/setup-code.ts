import { css, html, type TemplateResult } from "lit";

import { routes } from "./api/client-api.generated.ts";
import { change, isSetupState, read } from "./api/request.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { codeErrorKey, mayHaveOpened } from "./setup.ts";
import { type TextKey, text } from "./text.ts";

/** Asks for the setup code, and says how to get it. It sends `opened` once Vilicus took it. */
class SetupCode extends Component {
  static override properties = {
    error: { state: true },
    isTrying: { state: true },
  };

  static override styles = [
    controls,
    css`
      :host {
        display: block;
      }
      ol {
        margin: 1.25rem 0;
        padding-inline-start: 1.5rem;
      }
      li {
        margin-bottom: 0.75rem;
      }
      code {
        display: block;
        margin-top: 0.25rem;
        font-size: 1rem;
        overflow-wrap: anywhere;
      }
      label {
        display: block;
        font-weight: 600;
      }
      input {
        box-sizing: border-box;
        width: 100%;
        min-height: 2.75rem;
        margin-top: 0.375rem;
        padding: 0.5rem 0.75rem;
        border: 1px solid var(--quiet);
        border-radius: 0.375rem;
        background: var(--surface);
        color: var(--ink);
        font: 1.0625rem / 1.5 ui-monospace, monospace;
      }
      input:focus-visible {
        outline: 0.1875rem solid var(--focus);
        outline-offset: 0.1875rem;
      }
      #said p {
        margin: 0.5rem 0 0;
      }
      .wrong {
        color: var(--accent-text);
      }
    `,
  ];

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
    return setup.kind === "answered" && setup.answer.kind === "open";
  }

  protected override render(): TemplateResult {
    return html`
      <ol>
        <li>${text("setup.step.command")} <code>${text("setup.command.status")}</code></li>
        <li>${text("setup.step.fingerprint")}</li>
        <li>${text("setup.step.code")}</li>
      </ol>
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
        <div id="said" role="status">${this.said()}</div>
        <button type="submit" ?disabled=${this.isTrying}>${text("setup.open_it")}</button>
      </form>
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
