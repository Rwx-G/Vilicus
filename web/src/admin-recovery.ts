import { html, type TemplateResult } from "lit";

import { routes } from "./api/client-api.generated.ts";
import { change, isNewPasskey, isRecoveryStep, read } from "./api/request.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { comeBack, type Made } from "./passkey.ts";
import { isRecoveryCode, isToken, isTooLong, recoveryErrorKey, unsettledKey } from "./recovery.ts";
import { mayHaveOpened } from "./setup.ts";
import { steps } from "./setup-style.ts";
import { type TextKey, text } from "./text.ts";

/**
 * Lets an administrator who lost their passkeys make another one, with the admin token that root was given for the
 * recovery code (Story 8.5). It is the same whether anybody comes back or not. It sends `made` at its end.
 */
class AdminRecovery extends Component {
  static override properties = {
    error: { state: true },
    isBusy: { state: true },
    isOpen: { state: true },
  };

  static override styles = [controls, steps];

  /** What went wrong the last time. */
  declare private error: TextKey | null;
  declare private isBusy: boolean;
  /** This browser brought the token. */
  declare private isOpen: boolean;
  /** The passkey that was made and sent, of which it is not known whether it is stored. */
  private unsettled: Made | null = null;

  constructor() {
    super();
    this.error = null;
    this.isBusy = false;
    this.isOpen = false;
  }

  private readonly giveToken = async (submit: Event): Promise<void> => {
    submit.preventDefault();
    const field = this.renderRoot.querySelector("input");
    if (this.isBusy || field === null) {
      return;
    }
    const typed = field.value;
    if (isRecoveryCode(typed)) {
      // It does not stay on the screen either.
      field.value = "";
      this.error = "recovery.token.is_code";
    } else if (!isToken(typed)) {
      if (isTooLong(typed)) {
        field.value = "";
      }
      this.error = "recovery.token.mistyped";
    } else {
      this.isBusy = true;
      this.error = await this.whatKeptShut(typed);
      this.isBusy = false;
      this.isOpen = this.error === null;
    }
    await this.updateComplete;
    if (this.isOpen) {
      this.renderRoot.querySelector("h2")?.focus();
    } else {
      field.focus();
    }
  };

  private async whatKeptShut(code: string): Promise<TextKey | null> {
    const outcome = await change(routes.openRecovery, { code }, isRecoveryStep);
    if (outcome.kind === "answered") {
      return null;
    }
    // The answer was lost, or the page was loaded again: this browser may have it all the same.
    const isOpened = mayHaveOpened(outcome) && (await read(routes.beginRecovery, isNewPasskey)).kind === "answered";
    return isOpened ? null : recoveryErrorKey(outcome);
  }

  private readonly make = async (): Promise<void> => {
    if (this.isBusy) {
      return;
    }
    this.isBusy = true;
    this.error = null;
    const made = await comeBack(this.unsettled);
    this.isBusy = false;
    this.unsettled = null;
    if (made.kind === "unsettled") {
      this.error = unsettledKey(made);
      // Another try learns it, or the way starts at the server once more.
      this.isOpen = made.why === "no_answer";
      this.unsettled = this.isOpen ? made.made : null;
      return;
    }
    if (made.kind === "answered") {
      this.dispatchEvent(new Event("made"));
      return;
    }
    this.error = recoveryErrorKey(made);
    // The way starts at the server once more.
    this.isOpen = !(made.kind === "refused" && made.error.code === "setup.session_ended");
  };

  protected override render(): TemplateResult {
    return this.isOpen ? this.passkey() : this.token();
  }

  private token(): TemplateResult {
    return html`
      <p><strong>${text("recovery.code_never_here")}</strong></p>
      <ol>
        <li>${text("setup.step.command")} <code>${text("recovery.command")}</code></li>
        <li>${text("recovery.step.code")}</li>
        <li>${text("recovery.step.token")}</li>
      </ol>
      <form @submit=${this.giveToken}>
        <label for="token">${text("recovery.token")}</label>
        <input
          id="token"
          type="text"
          autocomplete="off"
          autocapitalize="characters"
          spellcheck="false"
          aria-describedby="said"
          aria-invalid=${this.error === null ? "false" : "true"}
        />
        <div id="said" class="said" role="status">${this.said("recovery.token.hint", "recovery.token.trying")}</div>
        <button type="submit" ?disabled=${this.isBusy}>${text("recovery.token.give")}</button>
      </form>
    `;
  }

  private passkey(): TemplateResult {
    return html`
      <h2 tabindex="-1">${text("recovery.passkey")}</h2>
      <ul>
        <li>${text("recovery.passkey.former")}</li>
        <li>${text("recovery.passkey.browser")}</li>
        <li>${text("recovery.passkey.member")}</li>
        <li>${text("setup.admin.device")}</li>
      </ul>
      <div class="said" role="status">${this.said(null, "passkey.asking")}</div>
      <button type="button" ?disabled=${this.isBusy} @click=${this.make}>${text("setup.admin.make")}</button>
    `;
  }

  /** What there is to say at a step: what it waits for, what went wrong, or else `hint`. */
  private said(hint: TextKey | null, waiting: TextKey): TemplateResult {
    if (this.isBusy) {
      return html`<p class="quiet">${text(waiting)}</p>`;
    }
    if (this.error !== null) {
      return html`<p class="wrong">${text(this.error)}</p>`;
    }
    return hint === null ? html`` : html`<p class="quiet">${text(hint)}</p>`;
  }
}

customElements.define("vilicus-admin-recovery", AdminRecovery);
