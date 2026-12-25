import { css, html, nothing, type TemplateResult } from "lit";

import type { Cbor } from "./api/cbor.ts";
import type { StepUpPrompt } from "./api/client-api.generated.ts";
import { type Reading, readingOf } from "./asked.ts";
import { Component } from "./component.ts";
import { type ConfirmationView, confirmationView, unreadable, waiting } from "./confirmation.ts";
import { controls } from "./controls.ts";
import { confirmWithPasskey } from "./passkey.ts";
import { text } from "./text.ts";

/**
 * Asks a member to confirm an action with their passkey. Each action has an element of its own, made from this one,
 * which gets as `asked` the prompt that the route of the action answered. What it shows of the action comes from the
 * bytes of that prompt alone, the same that are hashed and that the Core executes: whoever shows the element has no
 * say in it. It sends `confirmed` once the action is done.
 */
export abstract class Confirm<What> extends Component {
  static override properties = {
    asked: { attribute: false },
    reading: { state: true },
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
  /** What was read of `asked`, and is on the screen. */
  declare private reading: Reading<What> | null;
  declare private shown: ConfirmationView;
  declare private isTrying: boolean;

  constructor() {
    super();
    this.reading = null;
    this.shown = waiting;
    this.isTrying = false;
  }

  /** The name of the action, as the Core has it. */
  protected abstract readonly actionName: string;

  /** Reads the parameters of the action, all of them. Throws when they are not what it knows. */
  protected abstract understand(parameters: Cbor): What;

  /** Says what the action does: whatever a member would want to know before it is done. */
  protected abstract describe(what: What): TemplateResult;

  protected override willUpdate(changed: ReadonlyMap<PropertyKey, unknown>): void {
    if (!changed.has("asked")) {
      return;
    }
    const { asked } = this;
    const isAsked = asked !== undefined;
    this.reading = isAsked ? readingOf(asked, this.actionName, (parameters) => this.understand(parameters)) : null;
    this.shown = isAsked && this.reading === null ? unreadable : waiting;
    this.isTrying = false;
  }

  private readonly ask = async (): Promise<void> => {
    const { reading } = this;
    if (reading === null || this.isTrying) {
      return;
    }
    this.isTrying = true;
    const outcome = await confirmWithPasskey(reading.given);
    if (reading !== this.reading) {
      // Another action is on the screen meanwhile: this says nothing of it.
      return;
    }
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
      ${this.reading === null ? nothing : this.describe(this.reading.what)}
      ${this.reading !== null && isOpen
        ? html`<button type="button" @click=${this.ask}>${text("action.confirm")}</button>`
        : nothing}
    `;
  }
}
