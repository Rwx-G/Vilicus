import { css, html, nothing, type TemplateResult } from "lit";

import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { stopEverything } from "./stopping.ts";
import { type TextKey, text } from "./text.ts";

/** How long the page waits for the answer before it shows the command of the server too. `[ASSUMPTION]` */
const SLOW_MS = 4_000;

/** What the Core said last of the kill switch. Each answer is another one of these, also where it says the same. */
export interface Told {
  readonly isStopped: boolean;
}

/**
 * The kill switch, at the top of the first page of whoever is signed in (FR-30, Story 10.9): a button, and one question
 * in the page. No passkey is asked for, also while the session waits for one. That it holds, and how it ends, is said by
 * the notice of `kill-switch.ts`, which is then there in place of the button. It sends `locked` once it is done, since
 * what the member unlocked is locked with it.
 */
class StopEverything extends Component {
  static override properties = {
    told: { attribute: false },
    isAsked: { state: true },
    isDone: { state: true },
    isTrying: { state: true },
    isSlow: { state: true },
    error: { state: true },
  };

  static override styles = [
    controls,
    css`
      :host {
        display: block;
        margin-bottom: 1.5rem;
      }
      button {
        margin-top: 0;
      }
      h2 {
        margin: 0 0 0.75rem;
        font-size: 1.25rem;
        line-height: 1.3;
        overflow-wrap: anywhere;
      }
      .wrong {
        color: var(--accent-text);
      }
    `,
  ];

  /** What the notice of this page heard last, or `undefined` while the page does not know: the button is there then. */
  declare told: Told | undefined;
  declare private isAsked: boolean;
  /** It was done here, and the page may not have heard of it yet. */
  declare private isDone: boolean;
  declare private isTrying: boolean;
  /** No answer came for a while. */
  declare private isSlow: boolean;
  declare private error: TextKey | null;

  constructor() {
    super();
    this.told = undefined;
    this.isAsked = false;
    this.isDone = false;
    this.isTrying = false;
    this.isSlow = false;
    this.error = null;
  }

  protected override willUpdate(changed: ReadonlyMap<PropertyKey, unknown>): void {
    if (changed.has("told") && this.told !== undefined) {
      this.isDone = false;
    }
  }

  private async focusTitle(): Promise<void> {
    await this.updateComplete;
    this.renderRoot.querySelector("h2")?.focus();
  }

  private readonly ask = async (): Promise<void> => {
    this.isAsked = true;
    this.error = null;
    await this.focusTitle();
  };

  private readonly keep = async (): Promise<void> => {
    this.isAsked = false;
    this.error = null;
    await this.updateComplete;
    this.renderRoot.querySelector("button")?.focus();
  };

  private readonly stopAll = async (): Promise<void> => {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.error = null;
    const timer = setTimeout(() => {
      this.isSlow = true;
    }, SLOW_MS);
    this.error = await stopEverything();
    clearTimeout(timer);
    this.isTrying = false;
    this.isSlow = false;
    if (this.error === null) {
      this.isAsked = false;
      this.isDone = true;
      this.dispatchEvent(new Event("locked"));
      await this.focusTitle();
    }
  };

  protected override render(): TemplateResult {
    const isStopped = this.told?.isStopped === true;
    return html`
      <div role="status">
        ${this.isDone && !isStopped
          ? html`<h2 tabindex="-1">${text("stop.title")}</h2>
              <p>${text("stop.done")}</p>`
          : nothing}
      </div>
      ${isStopped || this.isDone ? nothing : this.isAsked ? this.question() : this.offer()}
    `;
  }

  private offer(): TemplateResult {
    return html`<button type="button" class="other" @click=${this.ask}>${text("stop.open")}</button>`;
  }

  private question(): TemplateResult {
    // Where it is stopped and was not stored, the command would do no more.
    const isCommandShown = this.isSlow || (this.error !== null && this.error !== "error.kill_switch.not_kept");
    return html`
      <h2 tabindex="-1">${text("stop.question")}</h2>
      <p>${text("stop.what")}</p>
      <p>${text("stop.back")}</p>
      <div role="status">${this.isTrying ? html`<p>${text("stop.asking")}</p>` : nothing}</div>
      ${this.error === null ? nothing : html`<p class="wrong" role="alert">${text(this.error)}</p>`}
      ${isCommandShown ? html`<p>${text("stop.at_server")} <code>${text("stop.command")}</code></p>` : nothing}
      <button type="button" @click=${this.stopAll}>${text("stop.now")}</button>
      <button type="button" class="other" ?disabled=${this.isTrying} @click=${this.keep}>${text("stop.keep")}</button>
    `;
  }
}

customElements.define("vilicus-stop-everything", StopEverything);
