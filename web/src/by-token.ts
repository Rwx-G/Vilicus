import { html, type TemplateResult } from "lit";

import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { isRecoveryCode, isToken, isTooLong } from "./recovery.ts";
import { steps } from "./setup-style.ts";
import { type TextKey, text } from "./text.ts";

/** What a page says of the token it asks for. */
export interface TokenWords {
  /** The command that gives it. */
  readonly commandKey: TextKey;
  /** Who types a secret there. */
  readonly codeKey: TextKey;
  /** What there is to do with the token. */
  readonly stepKey: TextKey;
  readonly labelKey: TextKey;
  readonly mistypedKey: TextKey;
  /** The button that makes the passkey. */
  readonly makeKey: TextKey;
}

/**
 * A page that takes a token, which root was given at the server for a secret that somebody typed there, and makes a passkey
 * for it. It is the same whether a token waits or not. It sends `made` at its end.
 */
export abstract class ByToken extends Component {
  static override properties = {
    error: { state: true },
    isBusy: { state: true },
    isOpen: { state: true },
  };

  static override styles = [controls, steps];

  protected abstract readonly words: TokenWords;

  /** What went wrong the last time. */
  declare protected error: TextKey | null;
  declare protected isBusy: boolean;
  /** This browser brought the token. */
  declare protected isOpen: boolean;

  constructor() {
    super();
    this.error = null;
    this.isBusy = false;
    this.isOpen = false;
  }

  /** Brings `code`, which has the form of a token, and says why this browser may do nothing for it. */
  protected abstract whatKeptShut(code: string): Promise<TextKey | null>;

  /** What there is to know before the passkey is made. It begins with a heading that takes the focus. */
  protected abstract beforehand(): TemplateResult;

  /** What there is to know before the token is brought, besides how one gets it. */
  protected beforeToken(): TemplateResult {
    return html``;
  }

  /** Makes the passkey and brings it to the Core. */
  protected abstract readonly make: () => Promise<void>;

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
      this.error = this.words.mistypedKey;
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

  /** Whether the passkey is what comes next, once the token was brought. */
  protected isPasskeyNext(): boolean {
    return true;
  }

  /** What comes next when that is not the passkey. */
  protected otherStep(): TemplateResult {
    return html``;
  }

  protected override render(): TemplateResult {
    if (!this.isOpen) {
      return this.token();
    }
    return this.isPasskeyNext() ? this.passkey() : this.otherStep();
  }

  private readonly makeIt = async (): Promise<void> => {
    await this.make();
    await this.updateComplete;
    if (!this.isOpen) {
      // The button went away, and the way begins at the token again.
      this.renderRoot.querySelector("input")?.focus();
    }
  };

  private passkey(): TemplateResult {
    return html`
      ${this.beforehand()}
      <div class="said" role="status">${this.said(null, "passkey.asking")}</div>
      <button type="button" ?disabled=${this.isBusy} @click=${this.makeIt}>${text(this.words.makeKey)}</button>
    `;
  }

  private token(): TemplateResult {
    return html`
      ${this.beforeToken()}
      <p><strong>${text("recovery.code_never_here")}</strong></p>
      <ol>
        <li>${text("setup.step.command")} <code>${text(this.words.commandKey)}</code></li>
        <li>${text(this.words.codeKey)}</li>
        <li>${text(this.words.stepKey)}</li>
      </ol>
      <form @submit=${this.giveToken}>
        <label for="token">${text(this.words.labelKey)}</label>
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
