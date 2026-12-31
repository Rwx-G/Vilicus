import { css, html, type PropertyValues, type TemplateResult } from "lit";

import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { text } from "./text.ts";
import { leftUntil, nextChange } from "./window.ts";

/**
 * How long somebody who is added to a household has left, for all the steps together: the token they brought has to be
 * good still when the last one is done (Story 9.5). The Core alone decides whether it is.
 */
class TimeLeft extends Component {
  static override properties = {
    overAt: { attribute: false },
    now: { state: true },
  };

  static override styles = [
    controls,
    css`
      p {
        margin: 0 0 1rem;
        font-weight: 600;
      }
    `,
  ];

  /** When the time is over, by the clock of this device. */
  declare overAt: number;
  declare private now: number;
  private next: number | undefined;

  constructor() {
    super();
    this.overAt = Date.now();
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
    if (this.isConnected && leftUntil(this.overAt, this.now) !== null) {
      this.next = setTimeout(this.tick, nextChange(this.overAt, this.now));
    }
  };

  protected override render(): TemplateResult {
    const left = leftUntil(this.overAt, this.now);
    return html`
      <p>${left === null ? text("enroll.time_over") : text("enroll.time_left", { minutes: left.hours * 60 + left.minutes })}</p>
    `;
  }
}

customElements.define("vilicus-time-left", TimeLeft);
