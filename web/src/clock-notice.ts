import { css, html, nothing, type TemplateResult } from "lit";

import { type Cbor, fieldsOf } from "./api/cbor.ts";
import { type ClockStatus, type DelaysSuspended, routes, type StepUpPrompt } from "./api/client-api.generated.ts";
import { change, isClockStatus, isStepUpPrompt, readAgain } from "./api/request.ts";
import { whenChanged } from "./changes.ts";
import { Component } from "./component.ts";
import { Confirm } from "./confirm.ts";
import { controls } from "./controls.ts";
import { errorTextKey, type TextKey, text, unsignedTextKey } from "./text.ts";

/**
 * Says on every page of a member who is signed in that the clock of the server came in doubt, and has an adult
 * acknowledge it (Story 11.9). It reads that by itself, so an adult finds it even when no push can leave the server.
 *
 * Whoever acknowledges says that the time of the server is right. So both times are there to compare before the button,
 * and what is signed has the one of the server.
 */

const MINUTE_MS = 60_000;
const HOUR_MS = 60 * MINUTE_MS;
const DAY_MS = 24 * HOUR_MS;

interface Acknowledged {
  readonly now: Date;
  readonly isOwn: boolean;
}

/** Asks an adult to confirm that the time of the server is right. */
class ConfirmClock extends Confirm<Acknowledged> {
  protected override readonly actionName: string = "clock.acknowledge_jump";

  protected override understand(parameters: Cbor): Acknowledged {
    const field = fieldsOf(parameters, ["suspension", "last_doubt", "now", "own_delay"]);
    const [now, isOwn] = [field("now"), field("own_delay")];
    if (typeof now !== "bigint" || typeof isOwn !== "boolean") {
      throw new RangeError("no time");
    }
    return { now: new Date(Number(now)), isOwn };
  }

  protected override describe({ now, isOwn }: Acknowledged): TemplateResult {
    return html`<p>${text("clock.confirm", { when: now })}</p>
      <p>${text("clock.confirm.goes_on")}</p>
      ${isOwn ? html`<p>${text("clock.confirm.own")}</p>` : nothing}
      <p>${text("clock.confirm.told")}</p>`;
  }
}
customElements.define("vilicus-confirm-clock", ConfirmClock);

/** The time between two looks at the times on the screen, which go on. */
const TICK_MS = 5_000;

/** What the server said, and when, on the clock of the page that nobody sets. */
interface Told {
  readonly answer: ClockStatus;
  readonly at: number;
}

/** What an adult is asked to confirm, and of which suspension. */
interface Asked {
  readonly stepUp: StepUpPrompt;
  readonly suspension: DelaysSuspended["suspension"];
}

function causeOf({ cause, before, after }: DelaysSuspended): TextKey {
  switch (cause) {
    case "clock_jump":
      // The time that Vilicus counts stands still while the host sleeps, and the clock does not.
      return before !== undefined && new Date(after) > new Date(before)
        ? "clock.cause.clock_jump.ahead"
        : "clock.cause.clock_jump";
    case "clock_behind":
      return "clock.cause.clock_behind";
    case "delay_disagreement":
      return "clock.cause.delay_disagreement";
  }
}

function heldOf(kind: DelaysSuspended["delays"][number]): TextKey {
  switch (kind) {
    case "adult_veto":
    case "adult_veto_cap":
      return "clock.held.adult_veto";
    case "recovery_wait":
    case "recovery_cap":
      return "clock.held.recovery_wait";
    default:
      return "clock.held.other";
  }
}

class ClockNotice extends Component {
  static override properties = {
    isAdmin: { attribute: false },
    told: { state: true },
    asked: { state: true },
    error: { state: true },
    isTrying: { state: true },
  };

  static override styles = [
    controls,
    css`
      :host {
        display: block;
      }
      section {
        margin: 0 0 2rem;
        padding: 1rem;
        border: 0.125rem solid var(--accent);
        border-radius: 0.375rem;
        background: var(--surface);
      }
      h2 {
        margin: 0 0 0.75rem;
        font-size: 1.25rem;
        line-height: 1.3;
        overflow-wrap: anywhere;
      }
      ul {
        margin: 0 0 0.75rem;
        padding-inline-start: 1.25rem;
      }
      .wrong {
        color: var(--accent-text);
      }
    `,
  ];

  /** Whether it is for the instance admin, who acknowledges at the server and not here. */
  declare isAdmin: boolean;
  declare private told: Told | null;
  declare private asked: Asked | null;
  declare private error: TextKey | null;
  declare private isTrying: boolean;
  private stopListening: (() => void) | undefined;
  private gone = new AbortController();
  private next: number | undefined;

  constructor() {
    super();
    this.isAdmin = false;
    this.told = null;
    this.asked = null;
    this.error = null;
    this.isTrying = false;
  }

  override connectedCallback(): void {
    super.connectedCallback();
    this.gone = new AbortController();
    this.stopListening = whenChanged(({ everything }) => {
      if (everything) {
        void this.readIt();
      }
    });
    void this.readIt();
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    this.stopListening?.();
    clearTimeout(this.next);
    this.gone.abort();
  }

  /** A confirmation goes, finished or not, once another suspension came after the one that it is of. */
  protected override willUpdate(): void {
    const suspended = this.told?.answer.suspended;
    if (this.asked !== null && suspended !== undefined && suspended.suspension !== this.asked.suspension) {
      this.asked = null;
      this.error = null;
    }
  }

  /** Where no answer comes, what is on the screen stays: the next notice has it read again. */
  private async readIt(): Promise<void> {
    const outcome = await readAgain(this.gone.signal, routes.clock, isClockStatus);
    if (outcome.kind === "answered") {
      this.told = { answer: outcome.answer, at: performance.now() };
      this.tick();
    }
  }

  /** Has the times go on for as long as they are shown. */
  private readonly tick = (): void => {
    clearTimeout(this.next);
    if (this.told?.answer.suspended !== undefined && this.isConnected) {
      this.requestUpdate();
      this.next = setTimeout(this.tick, TICK_MS);
    }
  };

  private readonly begin = async ({ suspension, last_doubt }: DelaysSuspended): Promise<void> => {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    const outcome = await change(routes.acknowledgeClock, { suspension, last_doubt }, isStepUpPrompt);
    this.error = null;
    switch (outcome.kind) {
      case "answered":
        this.asked = { stepUp: outcome.answer, suspension };
        break;
      case "refused":
        this.error = errorTextKey(outcome.error);
        // What it was asked for may be another by now, and has to be looked at again.
        await this.readIt();
        break;
      case "unsigned":
        this.error = unsignedTextKey(outcome);
        break;
      case "no_answer":
        // Nothing is done before it is confirmed.
        this.error = "error.retryable";
    }
    this.isTrying = false;
  };

  private readonly goBack = async (): Promise<void> => {
    this.asked = null;
    this.error = null;
    await this.readIt();
  };

  protected override render(): TemplateResult {
    const { asked } = this;
    const suspended = this.told?.answer.suspended;
    // What comes into a region that is there already is read out. The times are in none: they change.
    return html`
      <div role="status">
        ${suspended === undefined || asked !== null
          ? nothing
          : html`<h2>${text("clock.title")}</h2>
              <p>${text(causeOf(suspended))}</p>`}
      </div>
      ${asked === null
        ? nothing
        : html`<section>
            <vilicus-confirm-clock .asked=${asked.stepUp}></vilicus-confirm-clock>
            <button type="button" @click=${this.goBack}>${text("sink.back")}</button>
          </section>`}
      ${this.told === null || suspended === undefined || asked !== null ? nothing : this.shown(this.told, suspended)}
    `;
  }

  private shown({ answer, at }: Told, suspended: DelaysSuspended): TemplateResult {
    const now = new Date(new Date(answer.now).getTime() + performance.now() - at);
    const here = new Date();
    const isApart = Math.abs(now.getTime() - here.getTime()) > MINUTE_MS;
    return html`<section>
      ${suspended.before === undefined ? nothing : this.moved(suspended, new Date(suspended.before))}
      ${suspended.delays.length === 0
        ? html`<p>${text("clock.held.none")}</p>`
        : html`<p>${text("clock.held")}</p>
            <ul>
              ${[...new Set(suspended.delays.map(heldOf))].map((held) => html`<li>${text(held)}</li>`)}
            </ul>`}
      ${suspended.is_own && suspended.may_acknowledge ? html`<p>${text("clock.own")}</p>` : nothing}
      <p><strong>${text("clock.now", { when: now })}</strong></p>
      <p>${text("clock.here", { when: here })}</p>
      ${isApart ? html`<p class="wrong">${text("clock.differ")}</p>` : nothing}
      <p>${text("clock.compare")}</p>
      ${this.error === null ? nothing : html`<p class="wrong">${text(this.error)}</p>`}
      ${suspended.may_acknowledge
        ? html`<button type="button" ?disabled=${this.isTrying} @click=${() => this.begin(suspended)}>
            ${text("clock.check")}
          </button>`
        : html`<p>${text(this.isAdmin ? "clock.not_yours.admin" : "clock.not_yours")}</p>
            ${this.isAdmin ? html`<p><code>${text("clock.command")}</code></p>` : nothing}`}
    </section>`;
  }

  /** How long `time` is, in the largest unit of which there are two. */
  private lengthOf(time: number): TemplateResult {
    if (time >= 2 * DAY_MS) {
      return html`${text("clock.days", { days: Math.round(time / DAY_MS) })}`;
    }
    if (time >= 2 * HOUR_MS) {
      return html`${text("clock.hours", { hours: Math.round(time / HOUR_MS) })}`;
    }
    return html`${text("clock.minutes", { minutes: Math.round(time / MINUTE_MS) })}`;
  }

  /** How the clock moved. How far is said only of what the server measured. */
  private moved({ after, is_measured: isMeasured }: DelaysSuspended, from: Date): TemplateResult {
    const to = new Date(after);
    if (!isMeasured) {
      return html`<p>${text("clock.before.last", { when: from })} ${text("clock.after", { when: to })}</p>
        <p>${text("clock.not_measured")}</p>`;
    }
    const by = Math.abs(to.getTime() - from.getTime());
    if (by < MINUTE_MS) {
      return html`<p>${text("clock.restored")}</p>`;
    }
    return html`<p>
      ${text("clock.before", { when: from })} ${text("clock.after", { when: to })} ${this.lengthOf(by)}
    </p>`;
  }
}
customElements.define("vilicus-clock-notice", ClockNotice);
