import { css, html, nothing, type TemplateResult } from "lit";

import type { Cbor } from "./api/cbor.ts";
import type { StepUpPrompt } from "./api/client-api.generated.ts";
import { type Reading, readingOf } from "./asked.ts";
import { Component } from "./component.ts";
import { type ConfirmationView, confirmationView, type End, endOf, unreadable, waiting } from "./confirmation.ts";
import { controls } from "./controls.ts";
import "./foreign.ts";
import { confirmWithPasskey } from "./passkey.ts";
import { text } from "./text.ts";

/**
 * Asks a member to confirm an action with their passkey. Each action has an element of its own, made from this one,
 * which gets as `asked` the prompt that the route of the action answered. What it shows of the action comes from the
 * bytes of that prompt alone, the same that are hashed and that the Core executes: whoever shows the element has no
 * say in it. It sends `confirmed` once the action is done, and `over` when it was not and this prompt is good no more.
 *
 * The dialog of the browser names no action, so the one that a member approves there stays on the screen until that
 * has ended. Another prompt, or taking the element away, ends it: then nothing is sent, unless it was already. In that
 * case the element says what became of it, and shows the other once the member goes on.
 */
export abstract class Confirm<What> extends Component {
  static override properties = {
    asked: { attribute: false },
    reading: { state: true },
    shown: { state: true },
    trying: { state: true },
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
  /** What was read of `asked`, and is on the screen. */
  declare private reading: Reading<What> | null;
  declare private shown: ConfirmationView;
  /** What stops the ceremony that is under way. */
  declare private trying: AbortController | null;
  /** The prompt that `reading` is of. */
  private taken: StepUpPrompt | undefined;

  constructor() {
    super();
    this.reading = null;
    this.shown = waiting;
    this.trying = null;
  }

  /** The name of the action, as the Core has it. */
  protected abstract readonly actionName: string;

  /** Reads the parameters of the action, all of them. Throws when they are not what it knows. */
  protected abstract understand(parameters: Cbor): What;

  /**
   * Says what the action does: whatever a member would want to know before it is done. A text of the
   * parameters is a `Foreign`, which no text of the catalogs takes: it is given to `<vilicus-foreign-text .foreign=…>`.
   */
  protected abstract describe(what: What): TemplateResult;

  /**
   * Says what an end means for whoever confirmed. An action whose description is wrong, or harmful, once it was not done
   * has a text of its own for each end.
   */
  protected describeEnd(what: What, _end: End): TemplateResult {
    return this.describe(what);
  }

  protected override willUpdate(changed: ReadonlyMap<PropertyKey, unknown>): void {
    if (!changed.has("asked")) {
      return;
    }
    if (this.trying === null) {
      this.showAsked();
    } else {
      this.trying.abort();
    }
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    this.trying?.abort();
  }

  /** Has what is asked now on the screen. */
  private readonly showAsked = (): void => {
    const { asked } = this;
    this.taken = asked;
    const isAsked = asked !== undefined;
    this.reading = isAsked ? readingOf(asked, this.actionName, (parameters) => this.understand(parameters)) : null;
    this.shown = isAsked && this.reading === null ? unreadable : waiting;
  };

  private readonly goOn = async (): Promise<void> => {
    this.showAsked();
    await this.focusTitle();
  };

  /** Has a reader begin at the title. */
  async focusTitle(): Promise<void> {
    await this.updateComplete;
    this.renderRoot.querySelector("h1")?.focus();
  }

  private readonly ask = async (): Promise<void> => {
    const { reading } = this;
    if (reading === null || this.trying !== null) {
      return;
    }
    const trying = new AbortController();
    this.trying = trying;
    const outcome = await confirmWithPasskey(reading.given, trying.signal);
    this.trying = null;
    if (outcome === null) {
      this.showAsked();
      return;
    }
    this.shown = confirmationView(outcome);
    await this.focusTitle();
    if (outcome.kind === "answered") {
      this.dispatchEvent(new Event("confirmed"));
    } else if (!this.shown.isOpen) {
      this.dispatchEvent(new Event("over"));
    }
  };

  private described({ what }: Reading<What>): TemplateResult {
    const end = endOf(this.shown);
    return end === null ? this.describe(what) : this.describeEnd(what, end);
  }

  protected override render(): TemplateResult {
    const { title, explanation, isOpen } = this.shown;
    return html`
      <div role="status">
        <h1 tabindex="-1">${text(title)}</h1>
        <p>${text(this.trying !== null ? "passkey.asking" : explanation)}</p>
      </div>
      ${this.reading === null ? nothing : this.described(this.reading)}
      ${this.reading !== null && isOpen
        ? html`<button type="button" @click=${this.ask}>${text("action.confirm")}</button>`
        : nothing}
      ${this.trying === null && this.asked !== undefined && this.asked !== this.taken
        ? html`<button type="button" @click=${this.goOn}>${text("action.next")}</button>`
        : nothing}
    `;
  }
}
