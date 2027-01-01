import { css, html, nothing, type PropertyValues, type TemplateResult } from "lit";

import { routes } from "./api/client-api.generated.ts";
import { change, isLockScope } from "./api/request.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { isInDoubt, unlockErrorKey } from "./setup.ts";
import { type TextKey, text } from "./text.ts";
import { leftUntil, nextChange } from "./window.ts";

/** Time before the end is said again when nothing came of the first time. `[ASSUMPTION]`: no document fixes it. */
const OVER_AGAIN_MS = 10_000;

/**
 * How long the data of the member stays unlocked, and the button that locks it, on every page (FR-12). It sends `locked`
 * once it is locked, and `over` when its time has passed: the Core alone knows whether it is.
 */
class Unlocked extends Component {
  static override properties = {
    windowEnd: { attribute: false },
    isLockedHere: { attribute: false },
    now: { state: true },
    error: { state: true },
    isTrying: { state: true },
  };

  static override styles = [
    controls,
    css`
      :host {
        display: block;
        border-bottom: 1px solid var(--line);
        background: var(--surface);
      }
      div {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: 0.25rem 1rem;
        margin-inline: var(--margin);
        padding-block: 0.5rem;
      }
      p,
      button {
        margin: 0;
      }
      .wrong {
        flex-basis: 100%;
        color: var(--accent-text);
      }
    `,
  ];

  /** When it locks by itself, or `null` when the page does not know: the session waits for a passkey. */
  declare windowEnd: number | null;
  /** The member locked it on this page, which cannot know what became of it since. */
  declare isLockedHere: boolean;
  declare private now: number;
  declare private error: TextKey | null;
  declare private isTrying: boolean;
  private next: number | undefined;

  constructor() {
    super();
    this.windowEnd = null;
    this.isLockedHere = false;
    this.now = Date.now();
    this.error = null;
    this.isTrying = false;
  }

  override connectedCallback(): void {
    super.connectedCallback();
    this.tick();
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    clearTimeout(this.next);
  }

  protected override willUpdate(changed: PropertyValues<this>): void {
    if (changed.has("windowEnd")) {
      this.tick();
    }
  }

  /** Says what is left now, and again as soon as that is something else. */
  private readonly tick = (): void => {
    clearTimeout(this.next);
    this.now = Date.now();
    if (this.windowEnd === null || !this.isConnected) {
      return;
    }
    const isOver = leftUntil(this.windowEnd, this.now) === null;
    if (isOver) {
      this.dispatchEvent(new Event("over"));
    }
    this.next = setTimeout(this.tick, isOver ? OVER_AGAIN_MS : nextChange(this.windowEnd, this.now));
  };

  private readonly lockNow = async (): Promise<void> => {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.error = null;
    const outcome = await change(routes.lock, { kind: "own_data" }, isLockScope);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      this.dispatchEvent(new Event("locked"));
      return;
    }
    this.error = isInDoubt(outcome) ? "window.in_doubt" : unlockErrorKey(outcome);
  };

  protected override render(): TemplateResult {
    return html`
      <div>
        <p>${this.whatIsLeft()}</p>
        <button type="button" class="other" ?disabled=${this.isTrying} @click=${this.lockNow}>${text("window.lock")}</button>
        ${this.error === null ? nothing : html`<p class="wrong" role="alert">${text(this.error)}</p>`}
      </div>
    `;
  }

  private whatIsLeft(): TemplateResult {
    if (this.windowEnd === null) {
      return this.isLockedHere ? html`${text("window.locked_here")}` : html`${text("window.unknown")}`;
    }
    const left = leftUntil(this.windowEnd, this.now);
    if (left === null) {
      return html`${text("window.over")}`;
    }
    const { hours, minutes } = left;
    return hours === 0
      ? html`${text("window.left.minutes", { minutes })}`
      : html`${text("window.left.hours", { hours, minutes })}`;
  }
}

customElements.define("vilicus-unlocked", Unlocked);
