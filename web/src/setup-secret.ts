import { css, html, type TemplateResult } from "lit";

import { routes, type ShownSecret, type StepUpPrompt } from "./api/client-api.generated.ts";
import { change, isSessionState, isShownSecret, isStepUpPrompt, read } from "./api/request.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { enrollStepErrorKey, type Failure, isInDoubt, secretErrorKey } from "./setup.ts";
import { steps } from "./setup-style.ts";
import { type TextKey, text } from "./text.ts";

/** What is said of a secret that opens the backups, and of one that is of a member. */
const TEXTS = {
  backup: {
    showing: "setup.secret.show",
    warning: "setup.secret.once",
    typing: "setup.secret.type",
    in_doubt: "setup.secret.in_doubt",
  },
  member: {
    showing: "enroll.secret.show",
    warning: "enroll.secret.once",
    typing: "enroll.secret.type",
    in_doubt: "enroll.secret.in_doubt",
  },
  next: {
    showing: "enroll.secret.show",
    warning: "passphrase.paper.once",
    typing: "enroll.secret.type",
    in_doubt: "error.retryable",
  },
} as const satisfies Record<string, Record<string, TextKey>>;

/**
 * Shows a secret once, and has whoever it is for type groups of it back from their paper: the backup secret, or the
 * recovery secret of a new `member`. Nothing of it stays in the page after that. It sends `kept` once Vilicus has what
 * stands for the secret.
 *
 * The `next` recovery secret of a member, which comes with another passphrase, is given to it (Story 9.9): then
 * `whenWritten` gets what is to be confirmed, and it sends `over` when that secret is good for nothing.
 */
class SetupSecret extends Component {
  static override properties = {
    member: {},
    next: { attribute: false },
    whenWritten: { attribute: false },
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

  /** The name of the member whose secret it is; without one it is that of the backups. */
  declare member: string | undefined;
  /** The secret that takes the place of the one on their paper. */
  declare next: ShownSecret | undefined;
  declare whenWritten: (asked: StepUpPrompt) => void;
  /** The secret, until it was written down and typed back. */
  declare private shown: ShownSecret | null;
  /** The administrator says that it is on paper: it is off the screen, so that what is typed comes from there. */
  declare private isWritten: boolean;
  declare private error: TextKey | null;
  declare private isTrying: boolean;

  constructor() {
    super();
    this.next = undefined;
    this.whenWritten = () => undefined;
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
    if (this.next !== undefined) {
      this.shown = this.next;
      await this.showFrom("h2");
      return;
    }
    this.isTrying = true;
    this.error = null;
    const route = this.member === undefined ? routes.beginBackupSecret : routes.beginRecoverySecret;
    const outcome = await read(route, isShownSecret);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      this.shown = outcome.answer;
      this.isWritten = false;
      await this.showFrom("h2");
      return;
    }
    // One that was made and never seen is replaced by the next.
    this.error = isInDoubt(outcome) ? "error.retryable" : this.errorKey(outcome);
  };

  private errorKey(outcome: Failure): TextKey {
    return this.member === undefined ? secretErrorKey(outcome) : enrollStepErrorKey(outcome);
  }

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
    if (this.next !== undefined) {
      await this.giveOfNext(groups);
      return;
    }
    const route = this.member === undefined ? routes.confirmBackupSecret : routes.confirmRecoverySecret;
    const outcome = await change(route, { groups }, isSessionState);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      this.shown = null;
      this.dispatchEvent(new Event("kept"));
      return;
    }
    if (outcome.kind === "refused" && outcome.error.code === "setup.secret_over") {
      this.shown = null;
    }
    this.error = isInDoubt(outcome) ? this.texts().in_doubt : this.errorKey(outcome);
    await this.showFrom("input");
  };

  private async giveOfNext(groups: string[]): Promise<void> {
    const outcome = await change(routes.confirmNewRecoverySecret, { groups }, isStepUpPrompt);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      this.shown = null;
      this.whenWritten(outcome.answer);
      return;
    }
    if (outcome.kind === "refused" && outcome.error.code === "setup.secret_over") {
      this.shown = null;
      this.dispatchEvent(new Event("over"));
      return;
    }
    this.error = isInDoubt(outcome) ? this.texts().in_doubt : secretErrorKey(outcome);
    await this.showFrom("input");
  }

  private texts(): (typeof TEXTS)[keyof typeof TEXTS] {
    if (this.next !== undefined) {
      return TEXTS.next;
    }
    return this.member === undefined ? TEXTS.backup : TEXTS.member;
  }

  protected override render(): TemplateResult {
    return html`
      ${this.shownStep()}
      <div class="said" role="status">${this.said()}</div>
    `;
  }

  private shownStep(): TemplateResult {
    if (this.shown === null) {
      return html`
        ${this.member === undefined
          ? this.beforeBackup()
          : this.next === undefined
            ? this.beforeMember(this.member)
            : this.beforeNext(this.member)}
        <button type="button" ?disabled=${this.isTrying} @click=${this.begin}>${text(this.texts().showing)}</button>
      `;
    }
    return this.isWritten ? this.asked(this.shown) : this.secret(this.shown);
  }

  private beforeBackup(): TemplateResult {
    return html`
      <ul>
        <li>${text("setup.secret.paper")}</li>
        <li>${text("setup.secret.what_for")}</li>
        <li>${text("setup.secret.not_admin_code")}</li>
      </ul>
    `;
  }

  /**
   * Whoever set the instance up has two papers by now. Which one is which, what each opens and where it goes is said
   * before the third is written, since nobody finds that out from the papers later.
   */
  private beforeMember(ofWhom: string): TemplateResult {
    return html`
      <h2>${text("enroll.papers.new")}</h2>
      <ul>
        <li>${text("enroll.papers.new.head")} <strong>${text("enroll.papers.new.title", { name: ofWhom })}</strong></li>
        <li>${text("enroll.papers.new.opens")}</li>
        <li>${text("enroll.papers.new.place")}</li>
      </ul>
      <h2>${text("enroll.papers.before")}</h2>
      <p>${text("enroll.papers.before.explanation")}</p>
      <ul>
        <li>
          <strong>${text("enroll.papers.backup.title")}</strong>
          ${text("enroll.papers.backup")}
        </li>
        <li>
          <strong>${text("enroll.papers.admin.title")}</strong>
          ${text("enroll.papers.admin")}
        </li>
      </ul>
    `;
  }

  /** The paper there is is good until the change is confirmed, and for nothing after that. */
  private beforeNext(ofWhom: string): TemplateResult {
    return html`
      <h1 tabindex="-1">${text("passphrase.paper")}</h1>
      <p>${text("passphrase.paper.why")}</p>
      <ul>
        <li>${text("enroll.papers.new.head")} <strong>${text("enroll.papers.new.title", { name: ofWhom })}</strong></li>
        <li>${text("enroll.papers.new.opens")}</li>
        <li>${text("enroll.papers.new.place")}</li>
        <li>${text("passphrase.paper.former")}</li>
      </ul>
    `;
  }

  private secret({ secret }: ShownSecret): TemplateResult {
    return html`
      <h2 tabindex="-1">${this.member === undefined ? text("setup.secret.write") : text("enroll.papers.new.title", { name: this.member })}</h2>
      <p class="secret" translate="no">${text("setup.secret.words", { secret })}</p>
      <p>${text(this.texts().warning)}</p>
      <button type="button" @click=${this.putOnPaper}>${text("setup.secret.written")}</button>
    `;
  }

  private asked({ groups }: ShownSecret): TemplateResult {
    return html`
      <form @submit=${this.giveGroups}>
        <h2>${text(this.texts().typing)}</h2>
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
