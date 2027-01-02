import { css, html, nothing, type TemplateResult } from "lit";

import { type DeviceList, type ListedDevice, routes } from "./api/client-api.generated.ts";
import { change, isDeviceList, isRemovedDevice, type Outcome, read, readAgain } from "./api/request.ts";
import { whenChanged } from "./changes.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { forgetRemoved } from "./device.ts";
import { isInDoubt } from "./setup.ts";
import { errorTextKey, type TextKey, text, unsignedTextKey } from "./text.ts";

/** What a person is told of an answer that is not the one they wait for. */
function reasonOf(outcome: Exclude<Outcome<never>, { kind: "answered" }>): TextKey {
  switch (outcome.kind) {
    case "refused":
      return errorTextKey(outcome.error);
    case "unsigned":
      return unsignedTextKey(outcome);
    case "no_answer":
      return "error.retryable";
  }
}

/**
 * The browsers and devices a member is paired with, any of which they remove (Story 9.8). It dispatches `removed` when it was
 * this one: nobody is signed in here any more, and its key is gone. It sends `unproven` when a passkey is due first,
 * and `over` once its session is.
 */
class Devices extends Component {
  static override properties = {
    devices: { state: true },
    asked: { state: true },
    said: { state: true },
    isWrong: { state: true },
    isTrying: { state: true },
  };

  static override styles = [
    controls,
    css`
      :host {
        display: block;
      }
      ul {
        margin: 1.25rem 0;
        padding: 0;
        list-style: none;
      }
      li {
        margin-bottom: 1.5rem;
      }
      li p {
        margin: 0.25rem 0 0;
      }
      h2 {
        margin: 0 0 0.75rem;
        font-size: 1.25rem;
      }
      h2:focus {
        outline: none;
      }
      .apart {
        font-weight: 600;
      }
      .wrong {
        margin: 0.75rem 0 0;
        color: var(--accent-text);
      }
    `,
  ];

  /** `null` until they were told. */
  declare private devices: ReadonlyArray<ListedDevice> | null;
  /** The one that the member is asked about. */
  declare private asked: ListedDevice | null;
  declare private said: TextKey | null;
  declare private isWrong: boolean;
  declare private isTrying: boolean;
  private stopListening: (() => void) | undefined;
  private gone = new AbortController();
  /** Counts the readings. An answer from before the last one that is `shown` is not shown any more. */
  private readings = 0;
  private shown = 0;

  constructor() {
    super();
    this.devices = null;
    this.asked = null;
    this.said = null;
    this.isWrong = false;
    this.isTrying = false;
  }

  override connectedCallback(): void {
    super.connectedCallback();
    this.gone = new AbortController();
    this.stopListening = whenChanged(({ everything }) => {
      if (everything) {
        void this.readByItself();
      }
    });
    void this.readThem();
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    this.stopListening?.();
    this.gone.abort();
  }

  private readonly readThem = async (): Promise<void> => {
    this.readings += 1;
    const { readings } = this;
    const outcome = await read(routes.devices, isDeviceList);
    // One that began later has an answer already. Without one, this is all that there is to say.
    if (readings < this.shown) {
      return;
    }
    if (outcome.kind === "answered") {
      this.put(readings, outcome.answer);
    } else if (outcome.kind === "refused" && outcome.error.code === "session.unproven") {
      this.dispatchEvent(new Event("unproven"));
    } else if (outcome.kind === "refused" && outcome.error.code === "session.ended") {
      this.dispatchEvent(new Event("over"));
    } else {
      this.say(reasonOf(outcome));
    }
  };

  private readonly tryAgain = async (): Promise<void> => {
    this.said = null;
    await this.readThem();
  };

  /** Where no answer comes, what is on the screen stays. */
  private async readByItself(): Promise<void> {
    this.readings += 1;
    const { readings } = this;
    const outcome = await readAgain(this.gone.signal, routes.devices, isDeviceList);
    if (outcome.kind === "answered" && readings > this.shown) {
      this.put(readings, outcome.answer);
    }
  }

  private put(reading: number, { devices }: DeviceList): void {
    this.shown = reading;
    if (this.devices === null) {
      // That there was no list is no longer so. What became of a removal stays.
      this.said = null;
    }
    this.devices = devices;
  }

  private say(said: TextKey, isWrong = true): void {
    this.said = said;
    this.isWrong = isWrong;
  }

  private readonly ask = async (one: ListedDevice): Promise<void> => {
    this.said = null;
    this.asked = one;
    await this.updateComplete;
    this.renderRoot.querySelector("h2")?.focus();
  };

  private readonly goBack = async (): Promise<void> => {
    this.asked = null;
    await this.updateComplete;
    this.renderRoot.querySelector("h1")?.focus();
  };

  private async takeAway({ id }: ListedDevice): Promise<void> {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    const outcome = await change(routes.removeDevice, { device: id }, isRemovedDevice);
    if (outcome.kind === "answered" && outcome.answer.was_this) {
      await forgetRemoved(id);
      this.dispatchEvent(new Event("removed"));
      return;
    }
    this.isTrying = false;
    if (outcome.kind === "answered") {
      this.say("devices.removed", false);
    } else if (isInDoubt(outcome)) {
      this.say("devices.in_doubt");
    } else if (outcome.kind === "refused" && outcome.error.code === "gateway.not_found") {
      this.say("devices.gone", false);
    } else {
      this.say(reasonOf(outcome));
    }
    await this.goBack();
    await this.readThem();
  }

  protected override render(): TemplateResult {
    return html`
      <h1 tabindex="-1">${text("devices.title")}</h1>
      ${this.asked === null ? this.listed() : this.confirming(this.asked)}
    `;
  }

  private listed(): TemplateResult {
    return html`
      <p>${text("devices.explanation")}</p>
      <div role="status">${this.said === null ? nothing : html`<p class=${this.isWrong ? "wrong" : ""}>${text(this.said)}</p>`}</div>
      ${this.devices === null
        ? nothing
        : html`<ul>
            ${this.devices.map(
              (one) => html`<li>
                ${this.described(one)}
                <button type="button" class="other" @click=${() => this.ask(one)}>${text("devices.remove")}</button>
              </li>`,
            )}
          </ul>`}
      ${this.devices === null && this.said !== null
        ? html`<button type="button" @click=${this.tryAgain}>${text("action.again")}</button>`
        : nothing}
    `;
  }

  /** What there is to tell one from another. */
  private described(one: ListedDevice): TemplateResult {
    return html`
      ${one.is_this ? html`<p class="apart">${text("devices.this")}</p>` : nothing}
      <p>${text("devices.paired", { when: new Date(one.paired_at) })}</p>
      <p>${one.signed_in_at === undefined
        ? text("devices.unused")
        : text("devices.signed_in_at", { when: new Date(one.signed_in_at) })}</p>
      ${one.is_signed_in && !one.is_this ? html`<p>${text("devices.signed_in")}</p>` : nothing}
    `;
  }

  private confirming(one: ListedDevice): TemplateResult {
    const isLast = this.devices?.every(({ id }) => id === one.id);
    return html`
      <h2 tabindex="-1">${text("devices.confirm")}</h2>
      ${this.described(one)}
      <p>${text(one.is_this ? "devices.confirm.this" : "devices.confirm.other")}</p>
      <p>${text(isLast ? "devices.confirm.last" : "devices.confirm.again")}</p>
      <p>${text("devices.confirm.stays")}</p>
      <button type="button" ?disabled=${this.isTrying} @click=${() => this.takeAway(one)}>${text("devices.confirm.remove")}</button>
      <button type="button" class="other" ?disabled=${this.isTrying} @click=${this.goBack}>${text("devices.confirm.keep")}</button>
    `;
  }
}
customElements.define("vilicus-devices", Devices);
