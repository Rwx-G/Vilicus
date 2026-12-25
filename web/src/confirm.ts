import { css, html, nothing, type TemplateResult } from "lit";

import type { StepUpPrompt } from "./api/client-api.generated.ts";
import { Component } from "./component.ts";
import { type ConfirmationView, confirmationView, waiting } from "./confirmation.ts";
import { controls } from "./controls.ts";
import { confirmWithPasskey } from "./passkey.ts";
import { text } from "./text.ts";

/**
 * Asks a member to confirm an action with their passkey. Whoever shows it puts what the action does between its tags,
 * and gives it as `asked` the prompt that the route of the action answered. It sends `confirmed` once the action is done.
 */
export class Confirm extends Component {
  static override properties = {
    asked: { attribute: false },
    shown: { state: true },
    isTrying: { state: true },
  };

  static override styles = [
    controls,
    css`
      :host {
        display: block;
      }
    `,
  ];

  declare asked: StepUpPrompt | undefined;
  declare private shown: ConfirmationView;
  declare private isTrying: boolean;

  constructor() {
    super();
    this.shown = waiting;
    this.isTrying = false;
  }

  private readonly ask = async (): Promise<void> => {
    if (this.asked === undefined || this.isTrying) {
      return;
    }
    this.isTrying = true;
    const outcome = await confirmWithPasskey(this.asked);
    this.shown = confirmationView(outcome);
    this.isTrying = false;
    await this.updateComplete;
    this.renderRoot.querySelector("h1")?.focus();
    if (outcome.kind === "answered") {
      this.dispatchEvent(new Event("confirmed"));
    }
  };

  protected override render(): TemplateResult {
    const { title, explanation, isOpen } = this.shown;
    return html`
      <div role="status">
        <h1 tabindex="-1">${text(title)}</h1>
        <p>${text(this.isTrying ? "passkey.asking" : explanation)}</p>
      </div>
      <slot></slot>
      ${isOpen
        ? html`<button type="button" @click=${this.ask}>${text("action.confirm")}</button>`
        : nothing}
    `;
  }
}

customElements.define("vilicus-confirm", Confirm);
