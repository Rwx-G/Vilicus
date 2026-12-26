import { css, html, nothing, type TemplateResult } from "lit";

import { type Cbor, fieldsOf, type Foreign, textOf } from "./api/cbor.ts";
import { routes, type SinkInForce, type StepUpPrompt } from "./api/client-api.generated.ts";
import { change, isSinkStatus, isStepUpPrompt, type Outcome, read } from "./api/request.ts";
import { Component } from "./component.ts";
import { Confirm } from "./confirm.ts";
import { controls } from "./controls.ts";
import "./foreign.ts";
import { errorTextKey, type TextKey, text, unsignedTextKey } from "./text.ts";

/**
 * The remote audit sink, for the instance admin (Story 11.6): the server elsewhere that keeps the end of the audit log.
 * The page that has this element is Story 8.4's, which gives the instance admin a way to sign in.
 */

/** Asks the instance admin to confirm where the records go. */
class ConfirmSetting extends Confirm<Foreign> {
  protected override readonly actionName: string = "instance.set_audit_sink";

  protected override understand(parameters: Cbor): Foreign {
    return textOf(fieldsOf(parameters, ["url"])("url"));
  }

  protected override describe(url: Foreign): TemplateResult {
    return html`<p>${text("sink.confirm.set")}</p>
      <vilicus-foreign-text .foreign=${url}></vilicus-foreign-text>
      <p>${text("sink.confirm.replaces")}</p>
      <p>${text("private.confirm.told")}</p>`;
  }
}
customElements.define("vilicus-confirm-audit-sink", ConfirmSetting);

interface Server {
  readonly host: Foreign;
  readonly port: string;
}

/** The same for its removal. */
class ConfirmRemoval extends Confirm<Server> {
  protected override readonly actionName: string = "instance.remove_audit_sink";

  protected override understand(parameters: Cbor): Server {
    const field = fieldsOf(parameters, ["host", "port"]);
    const port = field("port");
    if (typeof port !== "bigint") {
      throw new RangeError("no port");
    }
    return { host: textOf(field("host")), port: port.toString() };
  }

  protected override describe({ host, port }: Server): TemplateResult {
    return html`<p>${text("sink.confirm.remove")}</p>
      <vilicus-foreign-text .foreign=${host}></vilicus-foreign-text>
      <p>${text("private.port.is", { port })}</p>
      <p>${text("private.confirm.told")}</p>`;
  }
}
customElements.define("vilicus-confirm-audit-sink-removal", ConfirmRemoval);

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

/** Shows the sink there is and how it goes, and has the instance admin set another one or remove it. */
class AuditSink extends Component {
  static override properties = {
    sink: { state: true },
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
      .part {
        margin: 0.75rem 0 0;
        font-weight: 600;
      }
      label {
        display: block;
        margin: 1.25rem 0 0;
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

  /** `null` until it was told, and `undefined` when there is none. */
  declare private sink: SinkInForce | null | undefined;
  declare private asked: Asked | null;
  declare private error: TextKey | null;
  declare private isTrying: boolean;

  constructor() {
    super();
    this.sink = null;
    this.asked = null;
    this.error = null;
    this.isTrying = false;
  }

  override connectedCallback(): void {
    super.connectedCallback();
    void this.readIt();
  }

  private readonly readIt = async (): Promise<void> => {
    const outcome = await read(routes.auditSink, isSinkStatus);
    if (outcome.kind === "answered") {
      this.sink = outcome.answer.sink;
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

  private readonly beginSetting = async (submit: Event): Promise<void> => {
    submit.preventDefault();
    if (!this.isTrying) {
      const url = this.renderRoot.querySelector<HTMLInputElement>("#url")?.value.trim() ?? "";
      await this.begin(change(routes.setAuditSink, { url }, isStepUpPrompt), false);
    }
  };

  private readonly beginRemoval = async ({ host, port }: SinkInForce): Promise<void> => {
    if (!this.isTrying) {
      await this.begin(change(routes.removeAuditSink, { host, port }, isStepUpPrompt), true);
    }
  };

  /** Goes back to what there is now. */
  private readonly goBack = async (): Promise<void> => {
    this.asked = null;
    await this.readIt();
  };

  protected override render(): TemplateResult {
    if (this.asked !== null) {
      const { given, isRemoval } = this.asked;
      return html`
        ${isRemoval
          ? html`<vilicus-confirm-audit-sink-removal .asked=${given}></vilicus-confirm-audit-sink-removal>`
          : html`<vilicus-confirm-audit-sink .asked=${given}></vilicus-confirm-audit-sink>`}
        <button type="button" @click=${this.goBack}>${text("sink.back")}</button>
      `;
    }
    return html`
      <h1>${text("sink.title")}</h1>
      <p>${text("sink.explanation")}</p>
      <p>${text("sink.learns")}</p>
      <p>${text("sink.key")}</p>
      ${this.sink === null ? nothing : this.shown(this.sink)}
      <form @submit=${this.beginSetting}>
        <label for="url">${text("sink.url")}</label>
        <input
          id="url"
          type="text"
          autocomplete="off"
          autocapitalize="off"
          spellcheck="false"
          aria-describedby="url-hint"
        />
        <p id="url-hint" class="quiet">${text("sink.url.hint")}</p>
        <div role="status">${this.error === null ? nothing : html`<p class="wrong">${text(this.error)}</p>`}</div>
        <button type="submit" ?disabled=${this.isTrying}>${text("sink.set")}</button>
      </form>
    `;
  }

  private shown(sink: SinkInForce | undefined): TemplateResult {
    if (sink === undefined) {
      return html`<p>${text("sink.none")}</p>`;
    }
    const { taken_at: taken, failing_since: failing } = sink;
    return html`
      <p class="part">${text("sink.now")}</p>
      <vilicus-foreign-text .foreign=${{ foreign: sink.host }}></vilicus-foreign-text>
      <p>${text("private.port.is", { port: sink.port.toString() })}</p>
      <p class="quiet">${text("sink.since", { when: new Date(sink.set_at) })}</p>
      <p>${taken === undefined ? text("sink.taken.none") : text("sink.taken", { when: new Date(taken) })}</p>
      ${failing === undefined ? nothing : html`<p class="wrong">${text("sink.failing", { when: new Date(failing) })}</p>`}
      <button type="button" ?disabled=${this.isTrying} @click=${() => this.beginRemoval(sink)}>${text("sink.remove")}</button>
    `;
  }
}
customElements.define("vilicus-audit-sink", AuditSink);
