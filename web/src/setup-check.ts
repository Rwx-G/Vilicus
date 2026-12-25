import { html, nothing, type TemplateResult } from "lit";

import type { CertificateFinding, ChosenName } from "./api/client-api.generated.ts";
import { routes } from "./api/client-api.generated.ts";
import { change, isSetupMark, isSetupState, read, readAtName } from "./api/request.ts";
import { dateFromTimestamp } from "./api/values.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { markErrorKey, nameErrorKey } from "./setup.ts";
import { isAskingAllowed } from "./setup-policy.ts";
import { steps } from "./setup-style.ts";
import { type TextKey, text } from "./text.ts";

/** `[ASSUMPTION]`. A browser that is slower has the page say that it did not reach the name, and the next check loads it again. */
const TOLD_MS = 200;

/** What the operator is told of what the server has for the name they chose. */
const FINDINGS = {
  behind_proxy: "setup.finding.behind_proxy",
  ready: "setup.finding.ready",
  missing: "setup.finding.missing",
  incomplete: "setup.finding.incomplete",
  unreadable: "setup.finding.unreadable",
  other_key: "setup.finding.other_key",
  other_name: "setup.finding.other_name",
  expired: "setup.finding.expired",
  not_yet_valid: "setup.finding.not_yet_valid",
  chain_incomplete: "setup.finding.chain_incomplete",
  refused: "setup.finding.refused",
} as const satisfies Record<CertificateFinding["kind"], string>;

/**
 * Says what the server needs for the name that was chosen, and has this browser go there: it reaches Vilicus under it
 * only with a certificate it takes. It sends `named` once the instance has the name, and `renaming` for another one.
 */
class SetupCheck extends Component {
  static override properties = {
    chosen: { attribute: false },
    error: { state: true },
    isChecking: { state: true },
  };

  static override styles = [controls, steps];

  declare chosen: ChosenName;
  /** What came of the last check. */
  declare private error: TextKey | null;
  declare private isChecking: boolean;
  /** The policy of this page kept it from asking. */
  private isStopped = false;

  constructor() {
    super();
    this.error = null;
    this.isChecking = false;
  }

  override connectedCallback(): void {
    super.connectedCallback();
    document.addEventListener("securitypolicyviolation", this.stopped);
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    document.removeEventListener("securitypolicyviolation", this.stopped);
  }

  private readonly stopped = (): void => {
    this.isStopped = true;
  };

  /** The browser says that it stopped a request after it failed it, and in no order that is declared. */
  private stopIsTold(): Promise<void> {
    return new Promise((resolve) => {
      setTimeout(() => {
        resolve();
      }, TOLD_MS);
    });
  }

  private readonly rename = (): void => {
    this.dispatchEvent(new Event("renaming"));
  };

  private readonly runCheck = async (): Promise<void> => {
    if (this.isChecking) {
      return;
    }
    this.isChecking = true;
    this.error = null;
    this.error = await this.takeName();
    this.isChecking = false;
    if (this.error === null) {
      this.dispatchEvent(new Event("named"));
    }
  };

  /** Checks the name, and gives it to the instance if this browser reaches it so. What went wrong, or `null`. */
  private async takeName(): Promise<TextKey | null> {
    const setup = await read(routes.setup, isSetupState);
    if (setup.kind !== "answered") {
      return nameErrorKey(setup);
    }
    const { answer } = setup;
    if (answer.kind !== "name_chosen") {
      return answer.kind === "named" ? null : "error.setup.session_ended";
    }
    this.chosen = answer.value;
    const { name: host, can_be_checked: canBeChecked } = this.chosen;
    if (!canBeChecked || !(await isAskingAllowed(host))) {
      return "setup.check.not_yet";
    }
    const reached = await readAtName(host, routes.setupMark, isSetupMark);
    if (reached.kind !== "answered") {
      await this.stopIsTold();
      if (this.isStopped) {
        // The page is older than the name. The one that comes instead may ask it.
        location.reload();
      }
      return markErrorKey(reached);
    }
    const { mark } = reached.answer;
    const confirmed = await change(routes.confirmName, { name: host, mark }, isSetupState);
    return confirmed.kind === "answered" ? null : nameErrorKey(confirmed);
  }

  protected override render(): TemplateResult {
    const { name: host, certificate_source: source, certificate } = this.chosen;
    return html`
      <p><strong>${text("setup.address", { host })}</strong></p>
      <button type="button" class="other" ?disabled=${this.isChecking} @click=${this.rename}>
        ${text("setup.name.another")}
      </button>
      <h2>${text("setup.certificate")}</h2>
      ${source === "proxy" ? this.proxySteps() : this.fileSteps()}
      <div class="said" role="status">${certificate ? this.finding(certificate) : nothing}</div>
      <h2>${text("setup.check")}</h2>
      <p>${text("setup.check.explanation")}</p>
      ${source === "proxy" ? html`<p>${text("setup.check.proxy")}</p>` : nothing}
      <p>${text("setup.check.browser")}</p>
      <p>${text("setup.check.device", { host })}</p>
      <div class="said" role="status">${this.said()}</div>
      <button type="button" ?disabled=${this.isChecking} @click=${this.runCheck}>${text("setup.check.run")}</button>
    `;
  }

  private fileSteps(): TemplateResult {
    return html`
      <p>${text("setup.files.explanation")}</p>
      <ol>
        <li>${text("setup.files.certificate")} <code>${text("setup.command.certificate")}</code></li>
        <li>${text("setup.files.key")} <code>${text("setup.command.key")}</code></li>
        <li>${text("setup.files.restart")} <code>${text("setup.command.gateway")}</code></li>
      </ol>
      <p>${text("setup.files.renewal")}</p>
    `;
  }

  private proxySteps(): TemplateResult {
    return html`
      <ul>
        <li>${text("setup.proxy.ports")}</li>
        <li>${text("setup.proxy.host")}</li>
        <li>${text("setup.proxy.closed")}</li>
      </ul>
      <p>${text("setup.proxy.guide")}</p>
    `;
  }

  private finding(finding: CertificateFinding): TemplateResult {
    if (finding.kind !== "ready") {
      const mood = finding.kind === "behind_proxy" ? "quiet" : "wrong";
      return html`<p class=${mood}>${text(FINDINGS[finding.kind])}</p>`;
    }
    const { valid_until: until, has_own_authority: isOwn } = finding.value;
    return html`
      <p>${text("setup.finding.ready", { until: dateFromTimestamp(until) })}</p>
      ${isOwn ? html`<p>${text("setup.finding.own_authority")}</p>` : nothing}
    `;
  }

  private said(): TemplateResult {
    if (this.isChecking) {
      return html`<p class="quiet">${text("setup.checking")}</p>`;
    }
    return this.error === null ? html`` : html`<p class="wrong">${text(this.error)}</p>`;
  }
}

customElements.define("vilicus-setup-check", SetupCheck);
