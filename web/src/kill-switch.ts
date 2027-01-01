import { css, html, nothing, type TemplateResult } from "lit";

import { bytesOf, type Cbor, fieldsOf } from "./api/cbor.ts";
import { type KillSwitchInForce, routes, type StepUpPrompt } from "./api/client-api.generated.ts";
import { change, isKillSwitchStatus, isStepUpPrompt, readAgain } from "./api/request.ts";
import { whenChanged } from "./changes.ts";
import { Component } from "./component.ts";
import { Confirm } from "./confirm.ts";
import type { End } from "./confirmation.ts";
import { controls } from "./controls.ts";
import type { Told } from "./stop-everything.ts";
import { stopEverything } from "./stopping.ts";
import { errorTextKey, type TextKey, text, unsignedTextKey } from "./text.ts";

/**
 * Says above the page of whoever is signed in that everything is stopped, as long as it is, and has an adult lift that
 * with their passkey (FR-30, Story 10.9). It reads that by itself: as the page opens, and with each word of the change
 * stream, which the pages that finish something have not. A session that waits for a passkey is told nothing. The button
 * that stops everything is in `stop-everything.ts`.
 */

/** What each end of the confirmation means for the household. */
const RESUMED = {
  done: "stopped.resumed",
  not_done: "stopped.still",
  in_doubt: "stopped.in_doubt",
} as const satisfies Record<End, TextKey>;

/** Asks an adult to confirm that the assistants and the plugins may act again. */
class ConfirmResume extends Confirm<null> {
  static override properties = {
    ...Confirm.properties,
    lifts: { attribute: false },
  };

  /** The time that everything was stopped of which the page spoke. */
  declare lifts: KillSwitchInForce["switch"] | undefined;

  protected override readonly actionName: string = "kill_switch.resume";

  constructor() {
    super();
    this.lifts = undefined;
  }

  protected override understand(parameters: Cbor): null {
    // It says nothing to a person, who would not see that it is of a later time than the one on the page.
    const lifted = bytesOf(fieldsOf(parameters, ["switch"])("switch")).toHex();
    if (lifted !== this.lifts?.replaceAll("-", "")) {
      throw new RangeError("it is not the time that was shown");
    }
    return null;
  }

  protected override describe(): TemplateResult {
    return html`<p>${text("stopped.confirm")}</p>
      <p>${text("stopped.confirm.anew")}</p>
      <p>${text("stopped.confirm.told")}</p>`;
  }

  protected override describeEnd(_none: null, end: End): TemplateResult {
    return html`<p>${text(RESUMED[end])}</p>`;
  }
}
customElements.define("vilicus-confirm-resume", ConfirmResume);

/** What an adult is asked to confirm, and of which time. */
interface Asked {
  readonly stepUp: StepUpPrompt;
  readonly lifts: KillSwitchInForce["switch"];
}

export class KillSwitchNotice extends Component {
  static override properties = {
    isAdmin: { attribute: false },
    whenTold: { attribute: false },
    inForce: { state: true },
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
      .wrong {
        color: var(--accent-text);
      }
    `,
  ];

  /** Whether it is for the instance admin, who lifts nothing. */
  declare isAdmin: boolean;
  /** Hears whether everything is stopped, each time the Core says it. */
  declare whenTold: ((told: Told) => void) | undefined;
  declare private inForce: KillSwitchInForce | undefined;
  declare private asked: Asked | null;
  declare private error: TextKey | null;
  declare private isTrying: boolean;
  private stopListening: (() => void) | undefined;
  private gone = new AbortController();

  constructor() {
    super();
    this.isAdmin = false;
    this.whenTold = undefined;
    this.inForce = undefined;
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
    this.gone.abort();
  }

  /** A confirmation goes, finished or not, once everything was stopped again after the time that it is of. */
  protected override willUpdate(): void {
    if (this.asked !== null && this.inForce !== undefined && this.inForce.switch !== this.asked.lifts) {
      this.asked = null;
      this.error = null;
    }
  }

  /** Where no answer comes, what is on the screen stays: the next notice has it read again. */
  private readonly readIt = async (): Promise<void> => {
    const outcome = await readAgain(this.gone.signal, routes.killSwitch, isKillSwitchStatus);
    if (outcome.kind === "answered") {
      this.inForce = outcome.answer.in_force;
      this.whenTold?.({ isStopped: this.inForce !== undefined });
    }
  };

  /** Has a reader begin at the title, if there is one. */
  async focusTitle(): Promise<void> {
    await this.updateComplete;
    this.renderRoot.querySelector("h2")?.focus();
  }

  private readonly begin = async (lifts: KillSwitchInForce["switch"]): Promise<void> => {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    const outcome = await change(routes.resume, { switch: lifts }, isStepUpPrompt);
    this.error = null;
    switch (outcome.kind) {
      case "answered":
        this.asked = { stepUp: outcome.answer, lifts };
        break;
      case "refused":
        this.error = errorTextKey(outcome.error);
        // It may have been lifted or triggered again by now.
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
    await this.updateComplete;
    await this.renderRoot.querySelector<ConfirmResume>("vilicus-confirm-resume")?.focusTitle();
  };

  /** Everything is stopped, and the server could not store that: once more, so that it lasts. */
  private readonly storeIt = async (): Promise<void> => {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.error = await stopEverything();
    await this.readIt();
    this.isTrying = false;
  };

  private readonly goBack = async (): Promise<void> => {
    this.asked = null;
    this.error = null;
    await this.readIt();
    await this.focusTitle();
  };

  protected override render(): TemplateResult {
    const { asked, inForce } = this;
    // What comes into a region that is there already is read out.
    return html`
      <div role="status">
        ${inForce === undefined
          ? nothing
          : html`<h2 tabindex="-1">${text("stop.title")}</h2>
              <p>${text("stopped.explanation")}</p>`}
      </div>
      ${asked === null
        ? nothing
        : html`<section>
            <vilicus-confirm-resume
              .asked=${asked.stepUp}
              .lifts=${asked.lifts}
              @confirmed=${this.readIt}
            ></vilicus-confirm-resume>
            <button type="button" @click=${this.goBack}>${text("sink.back")}</button>
          </section>`}
      ${inForce === undefined || asked !== null ? nothing : this.shown(inForce)}
    `;
  }

  private shown(inForce: KillSwitchInForce): TemplateResult {
    const { since, is_kept: isKept, may_lift: mayLift } = inForce;
    return html`<section>
      ${since === undefined ? nothing : html`<p>${text("stopped.since", { when: new Date(since) })}</p>`}
      <p>${text("stopped.people")}</p>
      ${isKept
        ? nothing
        : html`<p class="wrong">${text("stopped.not_kept")}</p>
            <button type="button" ?disabled=${this.isTrying} @click=${this.storeIt}>${text("stopped.again")}</button>`}
      ${this.error === null ? nothing : html`<p class="wrong" role="alert">${text(this.error)}</p>`}
      ${mayLift
        ? html`<p>${text("stopped.before")}</p>
            ${isKept ? html`<p>${text("stopped.who")}</p>` : nothing}
            <button type="button" class="other" ?disabled=${this.isTrying} @click=${() => this.begin(inForce.switch)}>
              ${text("stopped.resume")}
            </button>`
        : isKept || this.isAdmin
          ? html`<p>${text(this.isAdmin ? "stopped.not_yours.admin" : "stopped.not_yours")}</p>`
          : // The server may not have said who the reader is.
            nothing}
    </section>`;
  }
}
customElements.define("vilicus-kill-switch-notice", KillSwitchNotice);
