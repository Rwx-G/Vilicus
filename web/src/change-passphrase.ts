import { css, html, nothing, type TemplateResult } from "lit";

import { bytesOf, type Cbor, fieldsOf } from "./api/cbor.ts";
import { routes, type ShownSecret, type StepUpPrompt } from "./api/client-api.generated.ts";
import { change, isPassphraseNext } from "./api/request.ts";
import { Component } from "./component.ts";
import { Confirm } from "./confirm.ts";
import { controls } from "./controls.ts";
import { passphraseErrorKey } from "./setup.ts";
import { steps } from "./setup-style.ts";
import "./setup-secret.ts";
import { type TextKey, text } from "./text.ts";

interface Changing {
  readonly withKeys: boolean;
}

/** Asks a member to confirm that another passphrase opens their data. */
class ConfirmPassphrase extends Confirm<Changing> {
  protected override readonly actionName: string = "member.change_passphrase";

  protected override understand(parameters: Cbor): Changing {
    const field = fieldsOf(parameters, ["wrapper", "with_keys"]);
    bytesOf(field("wrapper"));
    const withKeys = field("with_keys");
    if (typeof withKeys !== "boolean") {
      throw new RangeError("it does not say whether the keys change");
    }
    return { withKeys };
  }

  protected override describe({ withKeys }: Changing): TemplateResult {
    return html`
      <p>${text("passphrase.confirm")}</p>
      ${withKeys
        ? html`<p>${text("passphrase.confirm.keys")}</p>
            <p>${text("passphrase.confirm.locks")}</p>`
        : nothing}
      <p>${text("private.confirm.told")}</p>
    `;
  }
}
customElements.define("vilicus-confirm-passphrase", ConfirmPassphrase);

/** What it sends when the member has to do something else first, by what the answer says. */
const DUE = new Map([
  ["unlock.tries_used", "exhausted"],
  ["session.unproven", "unproven"],
  ["unlock.needed", "over"],
  ["unlock.locked_meanwhile", "over"],
]);

/**
 * Has a member who is unlocked choose another passphrase (Story 9.9). Whoever fears that somebody knows the one there is has
 * their keys changed too, and writes the next recovery secret down. It sends `changed` once it is done, `exhausted` or
 * `unproven` when a passkey is due first, and `over` when their data is locked.
 */
class ChangePassphrase extends Component {
  static override properties = {
    member: { attribute: false },
    isKnown: { state: true },
    isSeen: { state: true },
    secret: { state: true },
    asked: { state: true },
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

  /** The name of the member, for their paper. */
  declare member: string;
  /** Whether somebody else may know the passphrase there is. `null` until they said it. */
  declare private isKnown: boolean | null;
  /** What is typed can be read. */
  declare private isSeen: boolean;
  /** The next recovery secret, until it is on paper. */
  declare private secret: ShownSecret | null;
  declare private asked: StepUpPrompt | null;
  declare private error: TextKey | null;
  declare private isTrying: boolean;

  constructor() {
    super();
    this.member = "";
    this.isKnown = null;
    this.isSeen = false;
    this.secret = null;
    this.asked = null;
    this.error = null;
    this.isTrying = false;
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    this.secret = null;
  }

  private readonly turn = (): void => {
    this.isSeen = !this.isSeen;
  };

  private readonly takeUnknown = (): void => {
    this.isKnown = false;
  };

  private readonly takeKnown = (): void => {
    this.isKnown = true;
  };

  private readonly give = async (submit: Event): Promise<void> => {
    submit.preventDefault();
    if (this.isTrying) {
      return;
    }
    if (this.isKnown === null) {
      this.error = "passphrase.known.choose";
      return;
    }
    const fields = ["current", "chosen", "again"].map((id) => this.renderRoot.querySelector<HTMLInputElement>(`#${id}`));
    const [current = "", chosen = "", again = ""] = fields.map((field) => field?.value);
    if (chosen !== again) {
      this.error = "enroll.passphrase.differ";
      return;
    }
    this.isTrying = true;
    this.isSeen = false;
    this.error = null;
    const outcome = await change(routes.changePassphrase, { current, chosen, with_keys: this.isKnown }, isPassphraseNext);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      const { answer } = outcome;
      if (answer.kind === "confirmed") {
        this.asked = answer.value;
      } else {
        this.secret = answer.value;
      }
      return;
    }
    const due = outcome.kind === "refused" ? DUE.get(outcome.error.code) : undefined;
    if (due !== undefined) {
      this.dispatchEvent(new Event(due));
      return;
    }
    // Nothing is done before it is confirmed.
    this.error = outcome.kind === "no_answer" ? "error.retryable" : passphraseErrorKey(outcome);
    await this.updateComplete;
    fields[0]?.focus();
  };

  private readonly paperIsWritten = (asked: StepUpPrompt): void => {
    this.secret = null;
    this.asked = asked;
  };

  /** What was typed is gone, and nothing changed. */
  private readonly startAgain = async (): Promise<void> => {
    this.secret = null;
    this.asked = null;
    this.error = null;
    await this.updateComplete;
    this.renderRoot.querySelector("input")?.focus();
  };

  private readonly done = (): void => {
    this.dispatchEvent(new Event("changed"));
  };

  protected override render(): TemplateResult {
    if (this.asked !== null) {
      return html`<vilicus-confirm-passphrase
        .asked=${this.asked}
        @confirmed=${this.done}
      ></vilicus-confirm-passphrase>`;
    }
    if (this.secret !== null) {
      return html`<vilicus-setup-secret
        .member=${this.member}
        .next=${this.secret}
        .whenWritten=${this.paperIsWritten}
        @over=${this.startAgain}
      ></vilicus-setup-secret>`;
    }
    const type = this.isSeen ? "text" : "password";
    return html`
      <form @submit=${this.give}>
        <h1 tabindex="-1">${text("passphrase.title")}</h1>
        <fieldset>
          <legend>${text("passphrase.known")}</legend>
          <label class="choice">
            <input type="radio" name="known" ?checked=${this.isKnown === false} @change=${this.takeUnknown} />
            <span>${text("passphrase.known.no")}</span>
          </label>
          <label class="choice">
            <input type="radio" name="known" ?checked=${this.isKnown === true} @change=${this.takeKnown} />
            <span>${text("passphrase.known.yes")}</span>
          </label>
        </fieldset>
        ${this.isKnown === true
          ? html`<ul>
              <li>${text("passphrase.keys.why")}</li>
              <li>${text("passphrase.keys.paper")}</li>
              <li>${text("passphrase.keys.locks")}</li>
              <li>${text("passphrase.keys.copies")}</li>
            </ul>`
          : nothing}
        <p>
          <label for="current">${text("passphrase.current")}</label>
          <input id="current" type=${type} required autocomplete="off" autocapitalize="none" spellcheck="false" />
        </p>
        <h2>${text("passphrase.next")}</h2>
        <ul>
          <li>${text("enroll.passphrase.method")}</li>
          <li>${text("enroll.passphrase.own")}</li>
          <li>${text("enroll.passphrase.browser")}</li>
        </ul>
        <p>
          <label for="chosen">${text("passphrase.chosen")}</label>
          <input id="chosen" type=${type} required autocomplete="new-password" autocapitalize="none" spellcheck="false" />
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
customElements.define("vilicus-change-passphrase", ChangePassphrase);
