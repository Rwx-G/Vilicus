import { css, html, type TemplateResult } from "lit";

import { routes, type ShownSecret } from "./api/client-api.generated.ts";
import { change, isSessionState, isShownSecret, read } from "./api/request.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { isInDoubt, secretErrorKey } from "./setup.ts";
import { steps } from "./setup-style.ts";
import { type TextKey, text } from "./text.ts";

/**
 * Shows the backup secret once, and has the administrator type groups of it back from their paper. Nothing of it stays
 * in the page after that. It sends `kept` once Vilicus has what stands for the secret.
 */
class SetupSecret extends Component {
  static override properties = {
    shown: { state: true },
    isWritten: { state: true },
    error: { state: true },
    isTrying: { state: true },
  };

  static override styles = [
    controls,
    steps,
    css`
      .secret {
        margin: 1.25rem 0;
        padding: 0.75rem;
        border: 1px solid var(--quiet);
        border-radius: 0.375rem;
        background: var(--surface);
        font: 1.25rem / 1.7 ui-monospace, monospace;
        overflow-wrap: anywhere;
      }
    `,
  ];

  /** The secret, until it was written down and typed back. */
  declare private shown: ShownSecret | null;
  /** The administrator says that it is on paper: it is off the screen, so that what is typed comes from there. */
  declare private isWritten: boolean;
  declare private error: TextKey | null;
  declare private isTrying: boolean;

  constructor() {
    super();
    this.shown = null;
    this.isWritten = false;
    this.error = null;
    this.isTrying = false;
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    this.shown = null;
  }

  private readonly begin = async (): Promise<void> => {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.error = null;
    const outcome = await read(routes.beginBackupSecret, isShownSecret);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      this.shown = outcome.answer;
      this.isWritten = false;
      await this.showFrom("h2");
      return;
    }
    // One that was made and never seen is replaced by the next.
    this.error = isInDoubt(outcome) ? "error.retryable" : secretErrorKey(outcome);
  };

  private readonly putOnPaper = (): Promise<void> => this.turn(true);

  private readonly showAgain = (): Promise<void> => this.turn(false);

  private turn(isWritten: boolean): Promise<void> {
    this.isWritten = isWritten;
    this.error = null;
    return this.showFrom(isWritten ? "input" : "h2");
  }

  private async showFrom(selector: string): Promise<void> {
    await this.updateComplete;
    this.renderRoot.querySelector<HTMLElement>(selector)?.focus();
  }

  private readonly giveGroups = async (submit: Event): Promise<void> => {
    submit.preventDefault();
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.error = null;
    const groups = Array.from(this.renderRoot.querySelectorAll("input"), (field) => field.value);
    const outcome = await change(routes.confirmBackupSecret, { groups }, isSessionState);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      this.shown = null;
      this.dispatchEvent(new Event("kept"));
      return;
    }
    if (outcome.kind === "refused" && outcome.error.code === "setup.secret_over") {
      this.shown = null;
    }
    this.error = isInDoubt(outcome) ? "setup.secret.in_doubt" : secretErrorKey(outcome);
    await this.showFrom("input");
  };

  protected override render(): TemplateResult {
    return html`
      ${this.shownStep()}
      <div class="said" role="status">${this.said()}</div>
    `;
  }

  private shownStep(): TemplateResult {
    if (this.shown === null) {
      return html`
        <ul>
          <li>${text("setup.secret.paper")}</li>
          <li>${text("setup.secret.what_for")}</li>
          <li>${text("setup.secret.not_admin_code")}</li>
        </ul>
        <button type="button" ?disabled=${this.isTrying} @click=${this.begin}>${text("setup.secret.show")}</button>
      `;
    }
    return this.isWritten ? this.asked(this.shown) : this.secret(this.shown);
  }

  private secret({ secret }: ShownSecret): TemplateResult {
    return html`
      <h2 tabindex="-1">${text("setup.secret.write")}</h2>
      <p class="secret" translate="no">${text("setup.secret.words", { secret })}</p>
      <p>${text("setup.secret.once")}</p>
      <button type="button" @click=${this.putOnPaper}>${text("setup.secret.written")}</button>
    `;
  }

  private asked({ groups }: ShownSecret): TemplateResult {
    return html`
      <form @submit=${this.giveGroups}>
        <h2>${text("setup.secret.type")}</h2>
        ${groups.map(
          (group) => html`<p>
            <label>
              ${text("setup.secret.group", { group })}
              <input type="text" required autocomplete="off" autocapitalize="characters" spellcheck="false" />
            </label>
          </p>`,
        )}
        <button ?disabled=${this.isTrying}>${text("setup.secret.confirm")}</button>
        <button type="button" @click=${this.showAgain}>${text("setup.secret.see_again")}</button>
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

customElements.define("vilicus-setup-secret", SetupSecret);
