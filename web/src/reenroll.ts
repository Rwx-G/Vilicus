import { css, html, nothing, type TemplateResult } from "lit";

import {
  type Id,
  type ListedDevice,
  type OwnPasskey,
  type Reenrollment,
  type ReenrollmentChoice,
  type ReenrollmentDestination,
  routes,
} from "./api/client-api.generated.ts";
import { change, isReenrollment, read } from "./api/request.ts";
import { ByToken } from "./by-token.ts";
import { controls } from "./controls.ts";
import { forgetComingBack, hasComingBack, memberHere, ownDevices, settleComingBack } from "./device.ts";
import { makeComingBack } from "./passkey.ts";
import { keptShut, reenrollErrorKey } from "./recovery.ts";
import { type AdministratorFailure, type Failure, isInDoubt, mayHaveOpened } from "./setup.ts";
import "./setup-destination.ts";
import { forgetTest } from "./setup-destination.ts";
import { steps } from "./setup-style.ts";
import { type TextKey, text } from "./text.ts";
import "./time-left.ts";

const isOver = (failure: AdministratorFailure): boolean =>
  failure.kind === "refused" && ["setup.session_ended", "unlock.tries_used"].includes(failure.error.code);

/** `ticked` with `one`, or without it if it was there. */
const turnedIn = <One>(ticked: ReadonlySet<One>, one: One): ReadonlySet<One> =>
  new Set(ticked.has(one) ? [...ticked].filter((other) => other !== one) : [...ticked, one]);

/** The Core is at another step than this page: another tab went on. */
const isElsewhere = (failure: Failure): boolean =>
  failure.kind === "refused" && failure.error.code === "gateway.not_found";

/**
 * Lets a member back in who lost every passkey and kept their passphrase, with the token that the server gave for it (Story
 * 9.12). The Core says which step is next. It stores nothing before the last one, in which the member chooses what stays
 * of what they had: nothing is chosen for them. It sends `made` once they go on to sign in.
 */
class Reenroll extends ByToken {
  static override properties = {
    ...ByToken.properties,
    state: { state: true },
    hasKey: { state: true },
    isPairedAlready: { state: true },
    keptPasskeys: { state: true },
    keptDevices: { state: true },
  };

  static override styles = [
    controls,
    steps,
    css`
      input[type=password] {
        box-sizing: border-box;
        width: 100%;
        min-height: 2.75rem;
        margin-top: 0.375rem;
        padding: 0.5rem 0.75rem;
        border: 1px solid var(--quiet);
        border-radius: 0.375rem;
        background: var(--surface);
        color: var(--ink);
        font: 1.0625rem / 1.5 ui-monospace, monospace;
      }
      input[type=checkbox] {
        flex: none;
        width: 1.125rem;
        height: 1.125rem;
        margin: 0;
        accent-color: var(--accent);
      }
      .choice span span {
        display: block;
      }
    `,
  ];

  protected override readonly words = {
    commandKey: "reenroll.command",
    codeKey: "reenroll.step.passphrase",
    stepKey: "reenroll.step.token",
    labelKey: "reenroll.token",
    mistypedKey: "reenroll.token.mistyped",
    makeKey: "reenroll.passkey.make",
  } as const;

  /** How far it is, once this browser brought the token. */
  declare private state: Reenrollment | null;
  /** This browser has the key that the Core took for it. Without it both are made again. */
  declare private hasKey: boolean;
  /** This browser signs a member in. */
  declare private isPairedAlready: boolean;
  /** When the time is over, by the clock of this device. */
  private overAt = 0;
  /** What this browser is as a device before the last step, whose key goes as the new one takes its place. */
  private former: Id | undefined;
  /** What the member ticked. */
  declare private keptPasskeys: ReadonlySet<OwnPasskey["credential"]>;
  declare private keptDevices: ReadonlySet<Id>;

  constructor() {
    super();
    this.state = null;
    this.hasKey = false;
    this.isPairedAlready = false;
    this.keptPasskeys = new Set();
    this.keptDevices = new Set();
  }

  override connectedCallback(): void {
    super.connectedCallback();
    void this.lookAtOwn();
  }

  private async lookAtOwn(): Promise<void> {
    this.isPairedAlready = (await memberHere()).kind === "enrolled";
    // The page was loaded again on the way, maybe by a phone whose owner read their test in another app.
    if (!(await hasComingBack())) {
      return;
    }
    const outcome = await read(routes.reenrollment, isReenrollment);
    if (this.state !== null) {
      return;
    }
    if (outcome.kind === "answered") {
      await this.goTo(outcome.answer);
      await this.showStep();
    } else if (isOver(outcome)) {
      try {
        await forgetComingBack();
      } catch {
        // It opens nothing either way.
      }
    }
  }

  /** Shows what the Core says comes next. */
  private async goTo(state: Reenrollment): Promise<void> {
    this.overAt = Date.now() + state.seconds_left * 1000;
    const own = await ownDevices();
    this.former = own.kind === "read" ? own.devices.member?.id : undefined;
    this.hasKey = state.step.kind === "done" ? await settleComingBack() : await hasComingBack();
    // What was ticked may be gone, or may be what somebody else had.
    this.keptPasskeys = new Set();
    this.keptDevices = new Set();
    this.state = state;
    this.isOpen = true;
  }

  private async showStep(): Promise<void> {
    await this.updateComplete;
    this.renderRoot.querySelector<HTMLElement>(this.isOpen ? "h2" : "#token")?.focus();
  }

  protected override async whatKeptShut(code: string): Promise<TextKey | null> {
    const outcome = await change(routes.openReenrollment, { code }, isReenrollment);
    if (outcome.kind === "answered") {
      // Whoever stopped at their alerts in this tab before may be another member, whose phone has that topic.
      forgetTest("member");
      await this.goTo(outcome.answer);
      return null;
    }
    // The answer was lost, or the page was loaded again: this browser may have it all the same.
    const begun = mayHaveOpened(outcome) ? await read(routes.reenrollment, isReenrollment) : outcome;
    if (begun.kind !== "answered") {
      return reenrollErrorKey(keptShut(outcome, begun));
    }
    await this.goTo(begun.answer);
    return null;
  }

  /** Says what became of a step that was not answered as it should be, and where the Core is now if that may be elsewhere. */
  private async failed(failure: AdministratorFailure): Promise<void> {
    this.error = reenrollErrorKey(failure);
    if (isOver(failure)) {
      this.close();
      return;
    }
    if (failure.kind !== "refused" && failure.kind !== "no_answer") {
      return;
    }
    const isAtLast = this.state?.step.kind === "keep";
    if (!isAtLast && !isElsewhere(failure) && !isInDoubt(failure)) {
      return;
    }
    const before = this.state?.step.kind;
    const now = await read(routes.reenrollment, isReenrollment);
    if (now.kind !== "answered") {
      if (isOver(now)) {
        this.error = reenrollErrorKey(now);
        this.close();
      }
      return;
    }
    await this.goTo(now.answer);
    if (isElsewhere(failure)) {
      this.error = isAtLast && now.answer.step.kind === "keep" ? "reenroll.keep.changed" : null;
    } else if (isInDoubt(failure) && now.answer.step.kind !== before) {
      // It was done all the same.
      this.error = null;
    }
  }

  private close(): void {
    this.state = null;
    this.isOpen = false;
  }

  /** Runs a step, and shows the one that is next then. */
  private async run(step: () => Promise<AdministratorFailure | { readonly kind: "answered"; readonly answer: Reenrollment }>): Promise<void> {
    if (this.isBusy) {
      return;
    }
    this.isBusy = true;
    this.error = null;
    const outcome = await step();
    if (outcome.kind === "answered") {
      await this.goTo(outcome.answer);
    } else {
      await this.failed(outcome);
    }
    this.isBusy = false;
  }

  private readonly prove = async (submit: Event): Promise<void> => {
    submit.preventDefault();
    const field = this.renderRoot.querySelector<HTMLInputElement>("#passphrase");
    if (field === null || this.isBusy) {
      return;
    }
    const passphrase = field.value;
    field.value = "";
    await this.run(() => change(routes.proveReenrollment, { passphrase }, isReenrollment));
    await this.updateComplete;
    if (this.state?.step.kind === "passphrase") {
      field.focus();
    } else {
      await this.showStep();
    }
  };

  protected override readonly make = async (): Promise<void> => {
    const { state } = this;
    if (this.isBusy || state === null) {
      return;
    }
    const not: { why?: TextKey } = {};
    await this.run(async () => {
      const made = await makeComingBack(state.name);
      if (made.kind === "held" || made.kind === "other_member") {
        not.why = made.kind === "held" ? "reenroll.passkey.held" : "reenroll.passkey.other_member";
        return { kind: "not_given" };
      }
      return made;
    });
    if (not.why !== undefined) {
      this.error = not.why;
    }
    if (this.error === null) {
      await this.showStep();
    }
  };

  private readonly destinationIsKept = async (): Promise<void> => {
    await this.run(() => read(routes.reenrollment, isReenrollment));
    await this.showStep();
  };

  private readonly isEnded = async (): Promise<void> => {
    this.error = "reenroll.ended";
    this.close();
    await this.showStep();
  };

  private readonly storeAll = async (submit: Event): Promise<void> => {
    submit.preventDefault();
    const kept = { passkeys: [...this.keptPasskeys], devices: [...this.keptDevices] };
    await this.run(() => change(routes.completeReenrollment, kept, isReenrollment));
    await this.showStep();
  };

  private readonly goOn = (): void => {
    this.dispatchEvent(new Event("made"));
  };

  protected override beforeToken(): TemplateResult {
    return html`
      <p>${text("reenroll.never_first")}</p>
      ${this.isPairedAlready ? html`<p>${text("reenroll.paired_already")}</p>` : nothing}
    `;
  }

  protected override beforehand(): TemplateResult {
    const isAgain = this.state?.step.kind !== "passkey";
    return html`
      <h2 tabindex="-1">${text("reenroll.passkey", { name: this.state?.name ?? "" })}</h2>
      ${this.timeLeft()}
      ${isAgain ? html`<p>${text("reenroll.passkey.again")}</p>` : nothing}
      <ul>
        <li>${text("reenroll.passkey.elsewhere")}</li>
        <li>${text("reenroll.passkey.browser")}</li>
        <li>${text("setup.admin.device")}</li>
      </ul>
    `;
  }

  private timeLeft(): TemplateResult {
    return html`<vilicus-time-left .overAt=${this.overAt} .overKey=${"reenroll.time_over"}></vilicus-time-left>`;
  }

  protected override isPasskeyNext(): boolean {
    const kind = this.state?.step.kind;
    return kind === "passkey" || ((kind === "destination" || kind === "keep") && !this.hasKey);
  }

  protected override otherStep(): TemplateResult {
    const { state } = this;
    switch (state?.step.kind) {
      case "passphrase":
        return this.passphrase(state.name);
      case "destination":
        return this.destination(state.step.value);
      case "keep":
        return this.choice(state.step.value);
      case "done":
        return this.done();
      default:
        return html``;
    }
  }

  private destination({ stored, server }: ReenrollmentDestination): TemplateResult {
    return html`
      <h2 tabindex="-1">${text("reenroll.destination")}</h2>
      ${this.timeLeft()}
      <p>${text("reenroll.destination.explanation")}</p>
      ${this.wrong()}
      <vilicus-setup-destination
        .isComingBack=${true}
        .isAgain=${stored !== undefined}
        .offered=${server}
        @kept=${this.destinationIsKept}
        @over=${this.isEnded}
      ></vilicus-setup-destination>
    `;
  }

  private wrong(): TemplateResult {
    return html`<div class="said" role="status">${this.error === null ? nothing : html`<p class="wrong">${text(this.error)}</p>`}</div>`;
  }

  private passphrase(called: string): TemplateResult {
    return html`
      <h2 tabindex="-1">${text("reenroll.passphrase", { name: called })}</h2>
      ${this.timeLeft()}
      <p>${text("reenroll.passphrase.explanation")}</p>
      <form @submit=${this.prove}>
        <label for="passphrase">${text("enroll.passphrase.field")}</label>
        <input id="passphrase" type="password" required autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="said" />
        <div id="said" class="said" role="status">
          ${this.isBusy
            ? html`<p class="quiet">${text("unlock.trying")}</p>`
            : this.error === null
              ? nothing
              : html`<p class="wrong">${text(this.error)}</p>`}
        </div>
        <button type="submit" ?disabled=${this.isBusy}>${text("recovery.token.give")}</button>
      </form>
    `;
  }

  /** What stays. Nothing is ticked before the member does it. */
  private choice({ passkeys, devices }: ReenrollmentChoice): TemplateResult {
    const others = devices.filter(({ id }) => id !== this.former);
    return html`
      <h2 tabindex="-1">${text("reenroll.keep")}</h2>
      ${this.timeLeft()}
      <p>${text("reenroll.keep.explanation")}</p>
      <form @submit=${this.storeAll}>
        ${passkeys.length === 0
          ? nothing
          : html`<fieldset>
              <legend>${text("profile.passkeys")}</legend>
              ${passkeys.map((one, place) => this.passkeyBefore(one, place))}
            </fieldset>`}
        ${others.length === 0
          ? nothing
          : html`<fieldset>
              <legend>${text("devices.title")}</legend>
              ${others.map((one, place) => this.deviceBefore(one, place))}
            </fieldset>`}
        ${others.length === devices.length ? nothing : html`<p>${text("reenroll.keep.this")}</p>`}
        ${passkeys.length + devices.length === 0 ? html`<p>${text("reenroll.keep.nothing")}</p>` : nothing}
        <p>${text("reenroll.keep.sessions")}</p>
        <div class="said" role="status">
          ${this.isBusy
            ? html`<p class="quiet">${text("reenroll.trying")}</p>`
            : this.error === null
              ? nothing
              : html`<p class="wrong">${text(this.error)}</p>`}
        </div>
        <button type="submit" ?disabled=${this.isBusy}>${text("reenroll.finish")}</button>
      </form>
    `;
  }

  private passkeyBefore(one: OwnPasskey, place: number): TemplateResult {
    const { credential } = one;
    const turned = (): void => {
      this.keptPasskeys = turnedIn(this.keptPasskeys, credential);
    };
    return html`
      <label class="choice" for=${`passkey-${place}`}>
        <input
          id=${`passkey-${place}`}
          type="checkbox"
          .checked=${this.keptPasskeys.has(credential)}
          ?disabled=${this.isBusy}
          @change=${turned}
        />
        <span>
          <span>${text("profile.passkey.since", { when: new Date(one.registered_at) })}</span>
          <span>${text(one.is_synced ? "profile.passkey.synced" : "profile.passkey.bound")}</span>
          <span class="quiet">
            ${one.signed_in_at === undefined
              ? text("profile.passkey.unused")
              : text("profile.passkey.used", { when: new Date(one.signed_in_at) })}
          </span>
        </span>
      </label>
    `;
  }

  private deviceBefore(one: ListedDevice, place: number): TemplateResult {
    const turned = (): void => {
      this.keptDevices = turnedIn(this.keptDevices, one.id);
    };
    return html`
      <label class="choice" for=${`device-${place}`}>
        <input
          id=${`device-${place}`}
          type="checkbox"
          .checked=${this.keptDevices.has(one.id)}
          ?disabled=${this.isBusy}
          @change=${turned}
        />
        <span>
          <span>${text("devices.paired", { when: new Date(one.paired_at) })}</span>
          <span class="quiet">
            ${one.signed_in_at === undefined
              ? text("devices.unused")
              : text("devices.signed_in_at", { when: new Date(one.signed_in_at) })}
          </span>
        </span>
      </label>
    `;
  }

  private done(): TemplateResult {
    if (!this.hasKey) {
      return html`
        <h2 tabindex="-1">${text("reenroll.done")}</h2>
        <p class="wrong">${text("reenroll.done.not_kept")}</p>
      `;
    }
    return html`
      <h2 tabindex="-1">${text("reenroll.done")}</h2>
      <p>${text("reenroll.done.explanation")}</p>
      <p>${text("reenroll.done.former")}</p>
      <button type="button" @click=${this.goOn}>${text("reenroll.done.sign_in")}</button>
    `;
  }
}

customElements.define("vilicus-reenroll", Reenroll);
