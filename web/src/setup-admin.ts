import { html, type TemplateResult } from "lit";

import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { read, isInstanceState } from "./api/request.ts";
import { routes } from "./api/client-api.generated.ts";
import { makeAdministrator } from "./passkey.ts";
import { type AdministratorFailure, administratorErrorKey, isInDoubt } from "./setup.ts";
import { steps } from "./setup-style.ts";
import { type TextKey, text } from "./text.ts";

/** Has this browser make the passkey of the first administrator. It sends `made` once the instance has one. */
class SetupAdmin extends Component {
  static override properties = {
    error: { state: true },
    isMaking: { state: true },
  };

  static override styles = [controls, steps];

  /** What went wrong the last time. */
  declare private error: TextKey | null;
  declare private isMaking: boolean;

  constructor() {
    super();
    this.error = null;
    this.isMaking = false;
  }

  private readonly make = async (): Promise<void> => {
    if (this.isMaking) {
      return;
    }
    this.isMaking = true;
    this.error = null;
    this.error = await this.whatFailed();
    this.isMaking = false;
    if (this.error === null) {
      this.dispatchEvent(new Event("made"));
    }
  };

  /** Makes it. What went wrong, or `null`. */
  private async whatFailed(): Promise<TextKey | null> {
    const made = await makeAdministrator();
    if (made.kind === "answered") {
      return null;
    }
    return (await this.isStored(made)) ? null : administratorErrorKey(made);
  }

  /** Whether the instance has its administrator although this browser was not told so. The sign-in then says whose. */
  private async isStored(failure: AdministratorFailure): Promise<boolean> {
    const mayBe =
      failure.kind === "refused"
        ? isInDoubt(failure) || failure.error.code === "gateway.not_found"
        : failure.kind === "no_answer";
    if (!mayBe) {
      return false;
    }
    const instance = await read(routes.instance, isInstanceState);
    return instance.kind === "answered" && instance.answer.bootstrap_complete;
  }

  protected override render(): TemplateResult {
    return html`
      <h2>${text("setup.admin.before")}</h2>
      <ul>
        <li>${text("setup.admin.browser")}</li>
        <li>${text("setup.admin.device")}</li>
        <li>${text("setup.admin.server")}</li>
      </ul>
      <div class="said" role="status">${this.said()}</div>
      <button type="button" ?disabled=${this.isMaking} @click=${this.make}>${text("setup.admin.make")}</button>
    `;
  }

  private said(): TemplateResult {
    if (this.isMaking) {
      return html`<p class="quiet">${text("passkey.asking")}</p>`;
    }
    return this.error === null ? html`` : html`<p class="wrong">${text(this.error)}</p>`;
  }
}

customElements.define("vilicus-setup-admin", SetupAdmin);
