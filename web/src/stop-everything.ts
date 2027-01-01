import { css, html, nothing, type TemplateResult } from "lit";

import { type KillSwitchScope, routes } from "./api/client-api.generated.ts";
import { change, isKillSwitchScope } from "./api/request.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { errorTextKey, type TextKey, text, unsignedTextKey } from "./text.ts";

const EVERYTHING: KillSwitchScope = { kind: "everything" };

/**
 * The kill switch, on the first page of whoever is signed in (FR-30, Story 10.9): a button, and one question in the
 * page. No passkey is asked for, also while the session waits for one. That it holds, and how it ends, is said by the
 * notice of `kill-switch.ts` on every page, which is then there in place of the button. It sends `locked` once it is
 * done, since what the member unlocked is locked with it.
 */
class StopEverything extends Component {
  static override properties = {
    isStopped: { attribute: false },
    isAsked: { state: true },
    isDone: { state: true },
    isTrying: { state: true },
    error: { state: true },
  };

  static override styles = [
    controls,
    css`
      :host {
        display: block;
        margin-top: 2.5rem;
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

  /** Whether the page says already that everything is stopped. */
  declare isStopped: boolean;
  declare private isAsked: boolean;
  /** It was done here, and the page may not have heard of it yet. */
  declare private isDone: boolean;
  declare private isTrying: boolean;
  declare private error: TextKey | null;

  constructor() {
    super();
    this.isStopped = false;
    this.isAsked = false;
    this.isDone = false;
    this.isTrying = false;
    this.error = null;
  }

  protected override willUpdate(changed: ReadonlyMap<PropertyKey, unknown>): void {
    if (changed.has("isStopped") && !this.isStopped) {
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
    const outcome = await change(routes.triggerKillSwitch, EVERYTHING, isKillSwitchScope);
    this.isTrying = false;
    switch (outcome.kind) {
      case "answered":
        this.isAsked = false;
        this.isDone = true;
        this.dispatchEvent(new Event("locked"));
        await this.focusTitle();
        break;
      case "refused":
        this.error = errorTextKey(outcome.error);
        break;
      case "unsigned":
        this.error = unsignedTextKey(outcome);
        break;
      case "no_answer":
        this.error = "stop.in_doubt";
    }
  };

  protected override render(): TemplateResult {
    return html`
      <div role="status">
        ${this.isDone && !this.isStopped
          ? html`<h2 tabindex="-1">${text("stop.title")}</h2>
              <p>${text("stop.done")}</p>`
          : nothing}
      </div>
      ${this.isStopped || this.isDone ? nothing : this.isAsked ? this.question() : this.offer()}
    `;
  }

  private offer(): TemplateResult {
    return html`
      <p class="quiet">${text("stop.explanation")}</p>
      <button type="button" class="other" @click=${this.ask}>${text("stop.open")}</button>
    `;
  }

  private question(): TemplateResult {
    return html`
      <h2 tabindex="-1">${text("stop.question")}</h2>
      <p>${text("stop.what")}</p>
      <p>${text("stop.back")}</p>
      ${this.error === null
        ? nothing
        : html`<p class="wrong" role="alert">${text(this.error)}</p>
            <p>${text("stop.at_server")} <code>${text("stop.command")}</code></p>`}
      <button type="button" ?disabled=${this.isTrying} @click=${this.stopAll}>${text("stop.now")}</button>
      <button type="button" class="other" ?disabled=${this.isTrying} @click=${this.keep}>${text("stop.keep")}</button>
    `;
  }
}

customElements.define("vilicus-stop-everything", StopEverything);
