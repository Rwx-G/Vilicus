import { html, nothing, type TemplateResult } from "lit";

import { type Id, type PairedDevice, pairing, routes } from "./api/client-api.generated.ts";
import { change, isPairingState, isPendingDevice, read } from "./api/request.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { keepsAnything, type NewDevice, newDevice, ownDevices } from "./device.ts";
import { codeDigits, numberOf, sentDigits } from "./pair-number.ts";
import { pairErrorKey } from "./setup.ts";
import { forgetTest } from "./setup-destination.ts";
import { steps } from "./setup-style.ts";
import { type TextKey, text } from "./text.ts";

/** How long the page waits before it asks again whether the number was typed at the server. `[ASSUMPTION]` */
const ASK_MS = 2_000;

/** The key of this browser in the pairing of the code of which these digits are sent. */
interface Made {
  readonly sent: string;
  readonly device: NewDevice;
}

/** What the page shows while the number is waited for. */
interface Shown {
  readonly made: Made;
  readonly id: Id;
  readonly number: string;
}

/**
 * Pairs this browser with the member who typed their passphrase at the server (Story 9.7). It makes the key of this
 * browser, brings it with the code, and shows its number, which is typed at the server. The key takes the place of the
 * one there was for a member only once the Core said that it is paired. It sends `made` then.
 */
class Pair extends Component {
  static override properties = {
    error: { state: true },
    isBusy: { state: true },
    shown: { state: true },
    isPairedAlready: { state: true },
  };

  static override styles = [controls, steps];

  /** What went wrong the last time. */
  declare private error: TextKey | null;
  declare private isBusy: boolean;
  declare private shown: Shown | null;
  /** This browser has the key of a member. */
  declare private isPairedAlready: boolean;
  /** The key of the last try, which is brought again with the same code: its answer may have been lost. */
  private last: Made | null = null;
  private next: number | undefined;

  constructor() {
    super();
    this.error = null;
    this.isBusy = false;
    this.shown = null;
    this.isPairedAlready = false;
  }

  override connectedCallback(): void {
    super.connectedCallback();
    void this.lookAtOwn();
    this.askLater();
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    clearTimeout(this.next);
  }

  private async lookAtOwn(): Promise<void> {
    const own = await ownDevices();
    this.isPairedAlready = own.kind === "read" && own.devices.member !== undefined;
  }

  private readonly giveCode = async (submit: Event): Promise<void> => {
    submit.preventDefault();
    const field = this.renderRoot.querySelector("input");
    if (this.isBusy || field === null) {
      return;
    }
    const digits = codeDigits(field.value);
    if (digits === null) {
      // It may be a passphrase, which does not stay on the screen.
      field.value = "";
      this.error = "pair.code.mistyped";
    } else {
      this.isBusy = true;
      this.error = await this.bring(digits);
      this.isBusy = false;
    }
    await this.updateComplete;
    if (this.shown === null) {
      field.focus();
    } else {
      this.renderRoot.querySelector("h2")?.focus();
    }
  };

  /** Brings a key of this browser with the code, and says what kept it from it. */
  private async bring(digits: string): Promise<TextKey | null> {
    const refused = await keepsAnything();
    if (refused !== null) {
      return pairErrorKey(refused);
    }
    const sent = sentDigits(digits);
    // Nor does the proof cover the digits that are kept: they would be found from it.
    const made = this.last?.sent === sent ? this.last : { sent, device: await newDevice(new TextEncoder().encode(sent)) };
    this.last = made;
    const { key, proof } = made.device;
    const brought = await change(
      routes.openPairing,
      { code: sent, device_key: key, device_proof: proof },
      isPendingDevice,
    );
    if (brought.kind !== "answered") {
      return pairErrorKey(brought);
    }
    this.shown = { made, id: brought.answer.device, number: await numberOf(digits, key) };
    this.askLater();
    return null;
  }

  private askLater(): void {
    clearTimeout(this.next);
    if (this.shown !== null && this.isConnected) {
      this.next = setTimeout(() => {
        void this.ask();
      }, ASK_MS);
    }
  }

  private async ask(): Promise<void> {
    const { shown } = this;
    if (shown === null) {
      return;
    }
    const asked = await read(routes.pairing, isPairingState, shown.id);
    if (asked.kind !== "answered" || asked.answer.kind === "waiting") {
      // No answer says nothing of the pairing: it is asked again.
      this.askLater();
      return;
    }
    this.shown = null;
    this.last = null;
    if (asked.answer.kind === "over") {
      this.error = "pair.over";
    } else if (await this.keep(shown, asked.answer.value.user_handle)) {
      // Whoever stopped at their alerts in this tab may be another member, whose phone has that topic.
      forgetTest("member");
      this.dispatchEvent(new Event("made"));
      return;
    } else {
      this.error = "pair.not_kept";
    }
    await this.updateComplete;
    this.renderRoot.querySelector("input")?.focus();
  }

  private async keep({ made, id }: Shown, userHandle: PairedDevice["user_handle"]): Promise<boolean> {
    try {
      await made.device.keep("member", { id, userHandle });
      return true;
    } catch {
      return false;
    }
  }

  protected override render(): TemplateResult {
    return this.shown === null ? this.code() : this.number(this.shown.number);
  }

  private number(number: string): TemplateResult {
    return html`
      <h2 tabindex="-1">${text("pair.number")}</h2>
      <p class="number">${text("pair.number.words", { number })}</p>
      <p>${text("pair.number.refused")}</p>
      <p class="quiet">${text("pair.number.waiting")}</p>
    `;
  }

  private code(): TemplateResult {
    return html`
      <p><strong>${text("pair.never_here")}</strong></p>
      <p>${text("pair.keeps")}</p>
      ${this.isPairedAlready ? html`<p>${text("pair.paired_already")}</p>` : nothing}
      <h2>${text("pair.passkey")}</h2>
      <p>${text("pair.passkey.needed")}</p>
      <ul>
        <li>${text("pair.passkey.synchronised")}</li>
        <li>${text("pair.passkey.phone")}</li>
        <li>${text("pair.passkey.security_key")}</li>
        <li>${text("pair.passkey.elsewhere")}</li>
      </ul>
      <h2>${text("pair.steps")}</h2>
      <ol>
        <li>${text("setup.step.command")} <code>${text("pair.command")}</code></li>
        <li>${text("pair.step.passphrase")}</li>
        <li>${text("pair.step.code", { minutes: pairing.codeMinutes })}</li>
      </ol>
      <form @submit=${this.giveCode}>
        <label for="code">${text("pair.code")}</label>
        <input
          id="code"
          type="text"
          inputmode="numeric"
          autocomplete="off"
          spellcheck="false"
          aria-describedby="said"
          aria-invalid=${this.error === null ? "false" : "true"}
        />
        <div id="said" class="said" role="status">${this.said()}</div>
        <button type="submit" ?disabled=${this.isBusy}>${text("pair.give")}</button>
      </form>
    `;
  }

  private said(): TemplateResult {
    if (this.isBusy) {
      return html`<p class="quiet">${text("pair.trying")}</p>`;
    }
    return this.error === null
      ? html`<p class="quiet">${text("pair.code.hint")}</p>`
      : html`<p class="wrong">${text(this.error)}</p>`;
  }
}

customElements.define("vilicus-pair", Pair);
