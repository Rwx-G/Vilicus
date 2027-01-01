import { css, html, nothing, type PropertyValues, type TemplateResult } from "lit";

import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { type TextKey, text } from "./text.ts";
import { leftUntil, nextChange } from "./window.ts";

/** At how many minutes that are left it is read out too, and not each minute. It is at the end besides. */
const READ_OUT: ReadonlyArray<number> = [5, 1];

/** How long after the end `over` is sent: what is left of a second is not told, so the Core counts on for a moment. */
const LATER_MS = 2000;

/**
 * How long somebody who is added to a household has left, for all the steps together: the token they brought has to be
 * good still when the last one is done (Story 9.5). The Core alone decides whether it is, and whether they are a member
 * already, by another tab or by an answer that was lost. So the page says only that the time should be over, and sends
 * `over`, for whoever can ask.
 */
class TimeLeft extends Component {
  static override properties = {
    overAt: { attribute: false },
    overKey: { attribute: false },
    now: { state: true },
  };

  static override styles = [
    controls,
    css`
      p {
        margin: 0 0 1rem;
        font-weight: 600;
      }
      /* Seen by nobody, and read out as it changes. */
      .read-out {
        position: absolute;
        width: 1px;
        height: 1px;
        overflow: hidden;
        clip-path: inset(50%);
      }
    `,
  ];

  /** When the time is over, by the clock of this device. */
  declare overAt: number;
  /** What is said from then on. */
  declare overKey: TextKey;
  declare private now: number;
  private next: number | undefined;

  constructor() {
    super();
    this.overAt = Date.now();
    this.overKey = "enroll.time_over";
    this.now = this.overAt;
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
    if (changed.has("overAt")) {
      this.tick();
    }
  }

  private readonly tick = (): void => {
    clearTimeout(this.next);
    this.now = Date.now();
    if (!this.isConnected) {
      return;
    }
    this.next =
      leftUntil(this.overAt, this.now) === null
        ? setTimeout(this.isOver, LATER_MS)
        : setTimeout(this.tick, nextChange(this.overAt, this.now));
  };

  private readonly isOver = (): void => {
    this.dispatchEvent(new Event("over"));
  };

  protected override render(): TemplateResult {
    const left = leftUntil(this.overAt, this.now);
    const minutes = left === null ? 0 : left.hours * 60 + left.minutes;
    return html`
      <p>${this.said(minutes, left === null)}</p>
      <div class="read-out" role="status">
        ${left === null || READ_OUT.includes(minutes) ? this.said(minutes, left === null) : nothing}
      </div>
    `;
  }

  private said(minutes: number, isOver: boolean): TemplateResult {
    return html`${isOver ? text(this.overKey) : text("enroll.time_left", { minutes })}`;
  }
}

customElements.define("vilicus-time-left", TimeLeft);
