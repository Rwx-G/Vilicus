import { css, html, nothing, type TemplateResult } from "lit";

import { checkErrorKey } from "./check.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { checkPasskey } from "./passkey.ts";
import { steps } from "./setup-style.ts";
import { type TextKey, text } from "./text.ts";

/**
 * Has the passkey of the administrator checked in a private window while `vilicus bootstrap finish` runs, and shows the
 * number that the command asks for (D196). Nobody signs in here.
 */
class PasskeyCheck extends Component {
  static override properties = {
    error: { state: true },
    isBusy: { state: true },
    number: { state: true },
  };

  static override styles = [
    controls,
    steps,
    css`
      .number {
        font: 600 2.5rem / 1.3 ui-monospace, monospace;
      }
    `,
  ];

  /** What went wrong the last time. */
  declare private error: TextKey | null;
  declare private isBusy: boolean;
  declare private number: string | null;

  constructor() {
    super();
    this.error = null;
    this.isBusy = false;
    this.number = null;
  }

  private readonly askForPasskey = async (): Promise<void> => {
    if (this.isBusy) {
      return;
    }
    this.isBusy = true;
    this.error = null;
    const checked = await checkPasskey();
    this.isBusy = false;
    if (checked.kind === "answered") {
      this.number = checked.answer.number;
    } else {
      this.error = checkErrorKey(checked);
    }
  };

  protected override render(): TemplateResult {
    return html`
      <div class="said" role="status">${this.said()}</div>
      ${this.number === null
        ? html`<button type="button" ?disabled=${this.isBusy} @click=${this.askForPasskey}>${text("check.use")}</button>`
        : nothing}
    `;
  }

  private said(): TemplateResult {
    if (this.isBusy) {
      return html`<p class="quiet">${text("passkey.asking")}</p>`;
    }
    if (this.number !== null) {
      return html`
        <p>${text("check.number")}</p>
        <p class="number">${text("setup.number.words", { number: this.number })}</p>
        <p>${text("check.number.for_whom")}</p>
      `;
    }
    return this.error === null ? html`` : html`<p class="wrong">${text(this.error)}</p>`;
  }
}

customElements.define("vilicus-passkey-check", PasskeyCheck);
