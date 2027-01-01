import { css, html, nothing, type TemplateResult } from "lit";

import { routes, type SessionState } from "./api/client-api.generated.ts";
import { change, isSessionState } from "./api/request.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { isInDoubt, unlockErrorKey } from "./setup.ts";
import { steps } from "./setup-style.ts";
import { type TextKey, text } from "./text.ts";
import { windowsBeside } from "./window.ts";

/** What it sends when the member has to show with their passkey that it is them, by what the answer says. */
const PASSKEY_DUE = new Map([
  ["unlock.tries_used", "exhausted"],
  ["session.unproven", "unproven"],
]);

/**
 * Has a member unlock their data with their passphrase, or set another end while it is unlocked. When a passkey is due
 * first it sends `exhausted` after too many wrong passphrases, and `unproven` when the time of the last one is over. A
 * wrong passphrase stays in its field, hidden, for a letter that is to be corrected. It sends `overtaken` when the member
 * was locked meanwhile, and says so for as long as it is told that they were.
 */
class Unlock extends Component {
  static override properties = {
    proposed: { attribute: false },
    isUnlocked: { attribute: false },
    isOvertaken: { attribute: false },
    whenUnlocked: { attribute: false },
    minutes: { state: true },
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

  /** The window that the household proposes, in minutes. */
  declare proposed: number;
  /** The data is unlocked, and gets another end. */
  declare isUnlocked: boolean;
  /** What the member asked for last was refused, since their data was locked meanwhile. */
  declare isOvertaken: boolean;
  /** Is given the answer once it is unlocked, or has its other end. */
  declare whenUnlocked: (answer: SessionState) => void;
  /** What the member chose, once they did. */
  declare private minutes: number | null;
  /** What is typed can be read. */
  declare private isSeen: boolean;
  declare private error: TextKey | null;
  declare private isTrying: boolean;

  constructor() {
    super();
    this.proposed = 0;
    this.isUnlocked = false;
    this.isOvertaken = false;
    this.whenUnlocked = () => undefined;
    this.minutes = null;
    this.isSeen = false;
    this.error = null;
    this.isTrying = false;
  }

  private readonly turn = (): void => {
    this.isSeen = !this.isSeen;
  };

  private readonly give = async (submit: Event): Promise<void> => {
    submit.preventDefault();
    const field = this.renderRoot.querySelector<HTMLInputElement>("#passphrase");
    if (this.isTrying || field === null) {
      return;
    }
    this.isTrying = true;
    this.isSeen = false;
    this.error = null;
    const asked = { passphrase: field.value, minutes: this.minutes ?? this.proposed };
    const outcome = await change(routes.unlock, asked, isSessionState);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      field.value = "";
      this.whenUnlocked(outcome.answer);
      return;
    }
    const due = outcome.kind === "refused" ? PASSKEY_DUE.get(outcome.error.code) : undefined;
    if (due !== undefined) {
      field.value = "";
      this.dispatchEvent(new Event(due));
      return;
    }
    if (outcome.kind === "refused" && outcome.error.code === "unlock.locked_meanwhile") {
      this.dispatchEvent(new Event("overtaken"));
    } else {
      this.error = isInDoubt(outcome) ? "unlock.in_doubt" : unlockErrorKey(outcome);
    }
    await this.updateComplete;
    field.focus();
  };

  protected override render(): TemplateResult {
    return html`
      <form @submit=${this.give}>
        <p>
          <label for="passphrase">${text("enroll.passphrase.field")}</label>
          <input
            id="passphrase"
            type=${this.isSeen ? "text" : "password"}
            required
            autocomplete="off"
            autocapitalize="none"
            spellcheck="false"
          />
        </p>
        <p class="quiet">${text("enroll.passphrase.browser")}</p>
        <fieldset>
          <legend>${text("unlock.how_long")}</legend>
          ${windowsBeside(this.proposed).map((minutes) => this.choice(minutes))}
        </fieldset>
        <div class="said" role="status">${this.said()}</div>
        <button ?disabled=${this.isTrying}>${this.isUnlocked ? text("unlock.change") : text("unlock.give")}</button>
        <button type="button" class="other" @click=${this.turn}>
          ${this.isSeen ? text("enroll.passphrase.hide") : text("enroll.passphrase.see")}
        </button>
      </form>
    `;
  }

  private choice(minutes: number): TemplateResult {
    const isChosen = minutes === (this.minutes ?? this.proposed);
    const take = (): void => {
      this.minutes = minutes;
    };
    return html`
      <label class="choice">
        <input type="radio" name="window" ?checked=${isChosen} @change=${take} />
        <span>
          ${minutes % 60 === 0 ? text("unlock.hours", { hours: minutes / 60 }) : text("unlock.minutes", { minutes })}
          ${minutes === this.proposed ? html`<span class="quiet">${text("unlock.proposed")}</span>` : nothing}
        </span>
      </label>
    `;
  }

  private said(): TemplateResult {
    if (this.isTrying) {
      return html`<p class="quiet">${text("unlock.trying")}</p>`;
    }
    const said = this.error ?? (this.isOvertaken ? "error.unlock.locked_meanwhile" : null);
    return said === null ? html`` : html`<p class="wrong">${text(said)}</p>`;
  }
}

customElements.define("vilicus-unlock", Unlock);
