import { html, type TemplateResult } from "lit";

import type { CertificateSource } from "./api/client-api.generated.ts";
import { routes } from "./api/client-api.generated.ts";
import { change, isSetupState } from "./api/request.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { nameErrorKey, type Understood, understood } from "./setup.ts";
import { isAskingAllowed } from "./setup-policy.ts";
import { steps } from "./setup-style.ts";
import { type TextKey, text } from "./text.ts";

/**
 * Asks what the instance is called and where its certificate comes from, and says before that what the name holds the
 * household to. It sends `chosen` once Vilicus took both.
 */
class SetupName extends Component {
  static override properties = {
    typed: { state: true },
    from: { state: true },
    error: { state: true },
    isSending: { state: true },
  };

  static override styles = [controls, steps];

  /** What was understood of the name, or `null` where nothing is typed. */
  declare private typed: Understood | null;
  declare private from: CertificateSource;
  /** What was wrong with the name that was given last. */
  declare private error: TextKey | null;
  declare private isSending: boolean;

  constructor() {
    super();
    this.typed = null;
    this.from = "files";
    this.error = null;
    this.isSending = false;
  }

  private readonly takeTyped = (): void => {
    const field = this.renderRoot.querySelector("input");
    this.typed = field === null || field.value.trim() === "" ? null : understood(field.value);
    this.error = null;
  };

  private readonly takeFiles = (): void => {
    this.from = "files";
  };

  private readonly takeProxy = (): void => {
    this.from = "proxy";
  };

  private readonly choose = async (submit: Event): Promise<void> => {
    submit.preventDefault();
    if (this.isSending) {
      return;
    }
    const { typed, from } = this;
    if (typed?.kind === "name") {
      this.isSending = true;
      const body = { name: typed.host, certificate_source: from };
      const outcome = await change(routes.chooseName, body, isSetupState);
      if (outcome.kind === "answered") {
        if (await isAskingAllowed(typed.host)) {
          location.reload();
        } else {
          this.dispatchEvent(new Event("chosen"));
        }
        return;
      }
      this.isSending = false;
      this.error = nameErrorKey(outcome);
    } else {
      this.error = typed?.why ?? "error.setup.name_refused";
    }
    await this.updateComplete;
    this.renderRoot.querySelector("input")?.focus();
  };

  protected override render(): TemplateResult {
    return html`
      <form @submit=${this.choose}>
        <label for="name">${text("setup.name")}</label>
        <input
          id="name"
          type="text"
          autocomplete="off"
          autocapitalize="none"
          spellcheck="false"
          aria-describedby="said"
          aria-invalid=${this.error === null ? "false" : "true"}
          @input=${this.takeTyped}
        />
        <div id="said" class="said" role="status">${this.said()}</div>
        <details>
          <summary>${text("setup.names.which")}</summary>
          <h2>${text("setup.names.dns")}</h2>
          <p>${text("setup.names.dns.explanation")}</p>
          <h2>${text("setup.names.private")}</h2>
          <p>${text("setup.names.private.explanation")}</p>
          <p>${text("setup.names.private.android")}</p>
          <p>${text("setup.names.private.listen")}</p>
          <h2>${text("setup.names.authority")}</h2>
          <p>${text("setup.names.authority.explanation")}</p>
        </details>
        <fieldset>
          <legend>${text("setup.source")}</legend>
          <label class="choice" for="files">
            <input id="files" type="radio" name="source" ?checked=${this.from === "files"} @change=${this.takeFiles} />
            <span>${text("setup.source.files")}</span>
          </label>
          <label class="choice" for="proxy">
            <input id="proxy" type="radio" name="source" ?checked=${this.from === "proxy"} @change=${this.takeProxy} />
            <span>${text("setup.source.proxy")}</span>
          </label>
          <p class="quiet">
            ${this.from === "proxy" ? text("setup.source.proxy.explanation") : text("setup.source.files.explanation")}
          </p>
        </fieldset>
        <h2>${text("setup.name.before")}</h2>
        <ul>
          <li>${text("setup.name.keep")}</li>
          <li>${text("setup.name.https")}</li>
          <li>${text("setup.name.others")}</li>
          <li>${text("setup.name.expiry")}</li>
        </ul>
        <button type="submit" ?disabled=${this.isSending}>${text("setup.name.use")}</button>
      </form>
    `;
  }

  private said(): TemplateResult {
    if (this.error !== null) {
      return html`<p class="wrong">${text(this.error)}</p>`;
    }
    return this.typed?.kind === "name"
      ? html`<p>${text("setup.name.understood", { host: this.typed.host })}</p>`
      : html`<p class="quiet">${text("setup.name.hint")}</p>`;
  }
}

customElements.define("vilicus-setup-name", SetupName);
