import { css, html, nothing, type TemplateResult } from "lit";

import { type Cbor, fieldsOf, type Foreign, textOf } from "./api/cbor.ts";
import { type NamedDestination, routes, type StepUpPrompt } from "./api/client-api.generated.ts";
import { change, isNamedDestinations, isStepUpPrompt, type Outcome, read } from "./api/request.ts";
import { Component } from "./component.ts";
import { Confirm } from "./confirm.ts";
import { controls } from "./controls.ts";
import "./foreign.ts";
import { errorTextKey, type TextKey, text, unsignedTextKey } from "./text.ts";

/**
 * The private destinations, for the instance admin (Story 11.7): a server of the household's own network that Vilicus
 * may reach. The page that has this element is Story 8.4's, which gives the instance admin a way to sign in.
 */

interface Place {
  readonly host: Foreign;
  readonly port: string;
  readonly range?: Foreign;
}

/** The port that `value` is. */
function portOf(value: Cbor): string {
  if (typeof value !== "bigint") {
    throw new RangeError("no port");
  }
  return value.toString();
}

/** Where a server is, each part apart and as it was given. */
class PlaceOf extends Component {
  static override properties = {
    place: { attribute: false },
  };

  static override styles = [
    controls,
    css`
      :host {
        display: block;
        margin-bottom: 0.75rem;
      }
      .part {
        margin: 0.75rem 0 0;
        font-weight: 600;
      }
    `,
  ];

  declare place: Place | undefined;

  protected override render(): TemplateResult {
    const { place } = this;
    if (place === undefined) {
      return html``;
    }
    return html`
      <p class="part">${text("private.host")}</p>
      <vilicus-foreign-text .foreign=${place.host}></vilicus-foreign-text>
      <p>${text("private.port.is", { port: place.port })}</p>
      ${place.range === undefined
        ? nothing
        : html`<p class="part">${text("private.range")}</p>
            <vilicus-foreign-text .foreign=${place.range}></vilicus-foreign-text>`}
    `;
  }
}
customElements.define("vilicus-private-place", PlaceOf);

/**
 * What both confirmations say beside what is signed: the range that the server has now, by the list the page shows. It
 * decides nothing.
 */
abstract class ConfirmPlace extends Confirm<Place> {
  static override properties = {
    ...Confirm.properties,
    named: { attribute: false },
  };

  declare named: ReadonlyArray<NamedDestination> | undefined;

  constructor() {
    super();
    this.named = undefined;
  }

  protected rangeNow({ host, port }: Place): Foreign | undefined {
    const now = this.named?.find((one) => one.host === host.foreign && one.port.toString() === port);
    return now === undefined ? undefined : { foreign: now.range };
  }
}

/** Asks the instance admin to confirm that Vilicus may reach a server. */
class ConfirmNaming extends ConfirmPlace {
  protected override readonly actionName: string = "instance.name_private_destination";

  protected override understand(parameters: Cbor): Place {
    const field = fieldsOf(parameters, ["host", "port", "range"]);
    return { host: textOf(field("host")), port: portOf(field("port")), range: textOf(field("range")) };
  }

  protected override describe(what: Place): TemplateResult {
    const now = this.rangeNow(what);
    return html`<p>${text("private.confirm.name")}</p>
      <vilicus-private-place .place=${what}></vilicus-private-place>
      ${now === undefined || now.foreign === what.range?.foreign
        ? nothing
        : html`<p>${text("private.confirm.replaces")}</p>
            <vilicus-foreign-text .foreign=${now}></vilicus-foreign-text>`}
      <p>${text("private.confirm.told")}</p>`;
  }
}
customElements.define("vilicus-confirm-private-destination", ConfirmNaming);

/** The same for one that is taken back. */
class ConfirmRemoval extends ConfirmPlace {
  protected override readonly actionName: string = "instance.remove_private_destination";

  protected override understand(parameters: Cbor): Place {
    const field = fieldsOf(parameters, ["host", "port"]);
    return { host: textOf(field("host")), port: portOf(field("port")) };
  }

  protected override describe(what: Place): TemplateResult {
    const range = this.rangeNow(what);
    return html`<p>${text("private.confirm.remove")}</p>
      <vilicus-private-place .place=${range === undefined ? what : { ...what, range }}></vilicus-private-place>
      <p>${text("private.confirm.told")}</p>`;
  }
}
customElements.define("vilicus-confirm-private-destination-removal", ConfirmRemoval);

/** What is asked of the instance admin now. */
interface Asked {
  readonly given: StepUpPrompt;
  readonly isRemoval: boolean;
}

/** What a person is told of an answer that is not the one they wait for. */
function reasonOf(outcome: Exclude<Outcome<never>, { kind: "answered" }>): TextKey {
  switch (outcome.kind) {
    case "refused":
      return errorTextKey(outcome.error);
    case "unsigned":
      return unsignedTextKey(outcome);
    case "no_answer":
      // Nothing is done before it is confirmed.
      return "error.retryable";
  }
}

/** Lists what Vilicus may reach on the network of the household, and has the instance admin name and remove it. */
class PrivateDestinations extends Component {
  static override properties = {
    named: { state: true },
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
      ul {
        margin: 1.25rem 0;
        padding: 0;
        list-style: none;
      }
      li {
        margin-bottom: 1.25rem;
      }
      label {
        display: block;
        margin: 0.75rem 0 0;
        font-weight: 600;
      }
      input {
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
      input:focus-visible {
        outline: 0.1875rem solid var(--focus);
        outline-offset: 0.1875rem;
      }
      .wrong {
        margin: 0.75rem 0 0;
        color: var(--accent-text);
      }
    `,
  ];

  /** `null` until they were told. */
  declare private named: ReadonlyArray<NamedDestination> | null;
  declare private asked: Asked | null;
  declare private error: TextKey | null;
  declare private isTrying: boolean;

  constructor() {
    super();
    this.named = null;
    this.asked = null;
    this.error = null;
    this.isTrying = false;
  }

  override connectedCallback(): void {
    super.connectedCallback();
    void this.readThem();
  }

  private readonly readThem = async (): Promise<void> => {
    const outcome = await read(routes.privateDestinations, isNamedDestinations);
    if (outcome.kind === "answered") {
      this.named = outcome.answer.destinations;
      this.error = null;
    } else {
      this.error = reasonOf(outcome);
    }
  };

  /** Shows what there is to confirm, once the Core says what that is. */
  private async begin(asking: Promise<Outcome<StepUpPrompt>>, isRemoval: boolean): Promise<void> {
    this.isTrying = true;
    const outcome = await asking;
    this.isTrying = false;
    if (outcome.kind === "answered") {
      this.error = null;
      this.asked = { given: outcome.answer, isRemoval };
    } else {
      this.error = reasonOf(outcome);
    }
  }

  private readonly beginNaming = async (submit: Event): Promise<void> => {
    submit.preventDefault();
    if (this.isTrying) {
      return;
    }
    const typed = (id: string): string => this.renderRoot.querySelector<HTMLInputElement>(`#${id}`)?.value.trim() ?? "";
    const port = typed("port");
    // What is no port at all is refused as one that there is not.
    const destination = { host: typed("host"), port: /^\d{1,5}$/.test(port) ? Number(port) : 0, range: typed("range") };
    if (destination.port > 65_535) {
      this.error = "error.private_destination.port";
      return;
    }
    await this.begin(change(routes.namePrivateDestination, destination, isStepUpPrompt), false);
  };

  private readonly beginRemoval = async ({ host, port }: NamedDestination): Promise<void> => {
    if (!this.isTrying) {
      await this.begin(change(routes.removePrivateDestination, { host, port }, isStepUpPrompt), true);
    }
  };

  /** Goes back to the list, which says what there is now. */
  private readonly goBack = async (): Promise<void> => {
    this.asked = null;
    await this.readThem();
  };

  protected override render(): TemplateResult {
    if (this.asked !== null) {
      const { given, isRemoval } = this.asked;
      const named = this.named ?? undefined;
      return html`
        ${isRemoval
          ? html`<vilicus-confirm-private-destination-removal .asked=${given} .named=${named}></vilicus-confirm-private-destination-removal>`
          : html`<vilicus-confirm-private-destination .asked=${given} .named=${named}></vilicus-confirm-private-destination>`}
        <button type="button" @click=${this.goBack}>${text("private.back")}</button>
      `;
    }
    return html`
      <h1>${text("private.title")}</h1>
      <p>${text("private.explanation")}</p>
      ${this.named === null ? nothing : this.listed(this.named)}
      <form @submit=${this.beginNaming}>
        ${this.field("host", "private.host", "private.host.hint")}
        ${this.field("port", "private.port", "private.port.hint")}
        ${this.field("range", "private.range", "private.range.hint")}
        <div role="status">${this.error === null ? nothing : html`<p class="wrong">${text(this.error)}</p>`}</div>
        <button type="submit" ?disabled=${this.isTrying}>${text("private.name_it")}</button>
      </form>
    `;
  }

  private field(id: string, label: TextKey, hint: TextKey): TemplateResult {
    return html`
      <label for=${id}>${text(label)}</label>
      <input id=${id} type="text" autocomplete="off" autocapitalize="off" spellcheck="false" aria-describedby="${id}-hint" />
      <p id="${id}-hint" class="quiet">${text(hint)}</p>
    `;
  }

  private listed(named: ReadonlyArray<NamedDestination>): TemplateResult {
    if (named.length === 0) {
      return html`<p>${text("private.none")}</p>`;
    }
    return html`<ul>
      ${named.map(
        (one) => html`<li>
          <vilicus-private-place
            .place=${{ host: { foreign: one.host }, port: one.port.toString(), range: { foreign: one.range } }}
          ></vilicus-private-place>
          <p class="quiet">${text("private.since", { when: new Date(one.named_at) })}</p>
          <button type="button" ?disabled=${this.isTrying} @click=${() => this.beginRemoval(one)}>${text("private.remove")}</button>
        </li>`,
      )}
    </ul>`;
  }
}
customElements.define("vilicus-private-destinations", PrivateDestinations);
