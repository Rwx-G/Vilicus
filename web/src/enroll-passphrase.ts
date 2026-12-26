import { css, html, type TemplateResult } from "lit";

import { routes } from "./api/client-api.generated.ts";
import { change, isSessionState } from "./api/request.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { isInDoubt, passphraseErrorKey } from "./setup.ts";
import { steps } from "./setup-style.ts";
import { type TextKey, text } from "./text.ts";

/**
 * Has a new member choose the passphrase that unlocks their data. Whether it is good is decided by the Core alone; the
 * page looks only whether both are the same. It sends `kept` once Vilicus took it, and keeps nothing of it.
 */
class EnrollPassphrase extends Component {
  static override properties = {
    isSeen: { state: true },
    error: { state: true },
    isTrying: { state: true },
  };

  static override styles = [
    controls,
    steps,
    css`
      input[type=password] {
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
    `,
  ];

  /** What is typed can be read. */
  declare private isSeen: boolean;
  declare private error: TextKey | null;
  declare private isTrying: boolean;

  constructor() {
    super();
    this.isSeen = false;
    this.error = null;
    this.isTrying = false;
  }

  private readonly turn = (): void => {
    this.isSeen = !this.isSeen;
  };

  private readonly give = async (submit: Event): Promise<void> => {
    submit.preventDefault();
    if (this.isTrying) {
      return;
    }
    const fields = Array.from(this.renderRoot.querySelectorAll("input"));
    const [passphrase = "", again = ""] = fields.map((field) => field.value);
    if (passphrase !== again) {
      this.error = "enroll.passphrase.differ";
      return;
    }
    this.isTrying = true;
    this.error = null;
    const outcome = await change(routes.setPassphrase, { passphrase }, isSessionState);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      for (const field of fields) {
        field.value = "";
      }
      this.dispatchEvent(new Event("kept"));
      return;
    }
    this.error = isInDoubt(outcome) ? "enroll.in_doubt" : passphraseErrorKey(outcome);
    await this.updateComplete;
    fields[0]?.focus();
  };

  protected override render(): TemplateResult {
    const type = this.isSeen ? "text" : "password";
    return html`
      <form @submit=${this.give}>
        <ul>
          <li>${text("enroll.passphrase.method")}</li>
          <li>${text("enroll.passphrase.own")}</li>
          <li>${text("enroll.passphrase.browser")}</li>
          <li>${text("enroll.passphrase.nobody")}</li>
        </ul>
        <p>
          <label for="passphrase">${text("enroll.passphrase.field")}</label>
          <input id="passphrase" type=${type} required autocomplete="new-password" autocapitalize="none" spellcheck="false" />
        </p>
        <p>
          <label for="again">${text("enroll.passphrase.again")}</label>
          <input id="again" type=${type} required autocomplete="new-password" autocapitalize="none" spellcheck="false" />
        </p>
        <div class="said" role="status">${this.said()}</div>
        <button ?disabled=${this.isTrying}>${text("enroll.passphrase.give")}</button>
        <button type="button" class="other" @click=${this.turn}>
          ${this.isSeen ? text("enroll.passphrase.hide") : text("enroll.passphrase.see")}
        </button>
      </form>
    `;
  }

  private said(): TemplateResult {
    if (this.isTrying) {
      return html`<p class="quiet">${text("setup.secret.trying")}</p>`;
    }
    return this.error === null ? html`` : html`<p class="wrong">${text(this.error)}</p>`;
  }
}

customElements.define("vilicus-enroll-passphrase", EnrollPassphrase);
