import { css, html, nothing, type PropertyValues, type TemplateResult } from "lit";

import type { Foreign } from "./api/cbor.ts";
import {
  type AuditedAction,
  type AuditedServer,
  type AuditView,
  type Id,
  routes,
  type SinkTaking,
} from "./api/client-api.generated.ts";
import { isAuditView, type Outcome, read } from "./api/request.ts";
import { isKnown, whoOf } from "./audit-who.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import "./foreign.ts";
import { errorTextKey, type TextKey, text, unsignedTextKey } from "./text.ts";

/**
 * What the words are for each action of the product. The tests of `vilicus-core` hold it to the actions there are. One it
 * has not, as a module or a plugin may have, is shown as a text of somebody else.
 */
const ACTIONS: Readonly<Record<string, TextKey>> = {
  "member.unlock": "audit.did.member.unlock",
  "member.unlock_from_host": "audit.did.member.unlock_from_host",
  "member.extend_unlock": "audit.did.member.extend_unlock",
  "member.extend_unlock_from_host": "audit.did.member.extend_unlock_from_host",
  "member.unlock_at_host": "audit.did.member.unlock_at_host",
  "member.find": "audit.did.member.find",
  "member.list": "audit.did.member.list",
  "member.may_add_adult": "audit.did.member.may_add_adult",
  "member.add_adult": "audit.did.member.add_adult",
  "member.authorize_addition": "audit.did.member.authorize_addition",
  "member.cancel_addition": "audit.did.member.cancel_addition",
  "member.refuse_addition": "audit.did.member.refuse_addition",
  "member.take_over_addition": "audit.did.member.take_over_addition",
  "member.admitted": "audit.did.member.admitted",
  "member.may_refuse_adult": "audit.did.member.may_refuse_adult",
  "member.refuse_adult": "audit.did.member.refuse_adult",
  "member.authorize_refusal": "audit.did.member.authorize_refusal",
  "member.sign_added_out": "audit.did.member.sign_added_out",
  "member.added_signed_in": "audit.did.member.added_signed_in",
  "member.lock": "audit.did.member.lock",
  "member.suspend": "audit.did.member.suspend",
  "member.unlock_ended": "audit.did.member.unlock_ended",
  "member.recover": "audit.did.member.recover",
  "member.login": "audit.did.member.login",
  "member.logout": "audit.did.member.logout",
  "member.step_up": "audit.did.member.step_up",
  "member.add_passkey": "audit.did.member.add_passkey",
  "member.remove_passkey": "audit.did.member.remove_passkey",
  "member.change_passphrase": "audit.did.member.change_passphrase",
  "member.destination": "audit.did.member.destination",
  "member.change_destination": "audit.did.member.change_destination",
  "member.use_session": "audit.did.member.use_session",
  "member.prove_session": "audit.did.member.prove_session",
  "member.enroll": "audit.did.member.enroll",
  "member.enroll_from_host": "audit.did.member.enroll_from_host",
  "member.may_enroll_first": "audit.did.member.may_enroll_first",
  "member.enroll_first": "audit.did.member.enroll_first",
  "member.sign_first_out": "audit.did.member.sign_first_out",
  "member.first_signed_in": "audit.did.member.first_signed_in",
  "member.open_enrollment": "audit.did.member.open_enrollment",
  "member.add_device": "audit.did.member.add_device",
  "member.open_pairing": "audit.did.member.open_pairing",
  "member.add_device_from_host": "audit.did.member.add_device_from_host",
  "member.remove_device": "audit.did.member.remove_device",
  "member.authorize_reenrollment": "audit.did.member.authorize_reenrollment",
  "member.open_reenrollment": "audit.did.member.open_reenrollment",
  "member.reenroll": "audit.did.member.reenroll",
  "member.begin_reenrollment": "audit.did.member.begin_reenrollment",
  "member.reenrollment": "audit.did.member.reenrollment",
  "member.end_reenrollment": "audit.did.member.end_reenrollment",
  "device.pair": "audit.did.device.pair",
  "device.confirm_pairing": "audit.did.device.confirm_pairing",
  "device.end_pairing": "audit.did.device.end_pairing",
  "device.to_check": "audit.did.device.to_check",
  "device.sign_paired_out": "audit.did.device.sign_paired_out",
  "device.paired_signed_in": "audit.did.device.paired_signed_in",
  "device.remove_paired": "audit.did.device.remove_paired",
  "bootstrap.open": "audit.did.bootstrap.open",
  "bootstrap.name": "audit.did.bootstrap.name",
  "bootstrap.token": "audit.did.bootstrap.token",
  "bootstrap.restart": "audit.did.bootstrap.restart",
  "bootstrap.finish": "audit.did.bootstrap.finish",
  "administrator.create": "audit.did.administrator.create",
  "administrator.open_recovery": "audit.did.administrator.open_recovery",
  "administrator.recover": "audit.did.administrator.recover",
  "administrator.recovered": "audit.did.administrator.recovered",
  "administrator.check_passkey": "audit.did.administrator.check_passkey",
  "administrator.code": "audit.did.administrator.code",
  "administrator.code_kept": "audit.did.administrator.code_kept",
  "administrator.pass_over_check": "audit.did.administrator.pass_over_check",
  "administrator.check_refused": "audit.did.administrator.check_refused",
  "administrator.signed_in": "audit.did.administrator.signed_in",
  "administrator.pass_over_sign_in": "audit.did.administrator.pass_over_sign_in",
  "administrator.destination": "audit.did.administrator.destination",
  "administrator.change_destination": "audit.did.administrator.change_destination",
  "administrator.replace_code": "audit.did.administrator.replace_code",
  "administrator.enroll_member": "audit.did.administrator.enroll_member",
  "backup.secret": "audit.did.backup.secret",
  "instance.create": "audit.did.instance.create",
  "instance.name": "audit.did.instance.name",
  "instance.status": "audit.did.instance.status",
  "instance.set_audit_sink": "audit.did.instance.set_audit_sink",
  "instance.remove_audit_sink": "audit.did.instance.remove_audit_sink",
  "instance.name_private_destination": "audit.did.instance.name_private_destination",
  "instance.remove_private_destination": "audit.did.instance.remove_private_destination",
  "instance.listen": "audit.did.instance.listen",
  "host.acknowledge_swap": "audit.did.host.acknowledge_swap",
  "clock.acknowledge_jump": "audit.did.clock.acknowledge_jump",
  "clock.acknowledge": "audit.did.clock.acknowledge",
  "clock.state": "audit.did.clock.state",
  "kill_switch.trigger": "audit.did.kill_switch.trigger",
  "kill_switch.resume": "audit.did.kill_switch.resume",
  "audit.verify": "audit.did.audit.verify",
  "audit.loss": "audit.did.audit.loss",
  "audit.acknowledge": "audit.did.audit.acknowledge",
  "audit.open_sink_records": "audit.did.audit.open_sink_records",
  "audit.compare_sink": "audit.did.audit.compare_sink",
  "notification.send": "audit.did.notification.send",
  "socket.connect": "audit.did.socket.connect",
  "egress.connect": "audit.did.egress.connect",
  "tool.list": "audit.did.tool.list",
  "tool.call": "audit.did.tool.call",
  "tool.request": "audit.did.tool.request",
  "plugin.state": "audit.did.plugin.state",
  "events.replay": "audit.did.events.replay",
};

const TIERS = {
  "0": "audit.tier.0",
  "1": "audit.tier.1",
  "2": "audit.tier.2",
  H: "audit.tier.H",
} as const satisfies Record<AuditedAction["tier"], TextKey>;

/** What a person is told of an answer that is not the one they wait for. */
function reasonOf(outcome: Exclude<Outcome<never>, { kind: "answered" }>): TextKey {
  switch (outcome.kind) {
    case "refused":
      return errorTextKey(outcome.error);
    case "unsigned":
      return unsignedTextKey(outcome);
    case "no_answer":
      return "error.audit_log.unread";
  }
}

/**
 * What a member may read of the audit log (Story 11.10), the last entries first, and what comes before them page by page.
 * The Core says which entries these are: the page shows whatever it is given.
 */
class AuditLog extends Component {
  static override properties = {
    member: { attribute: false },
    entries: { state: true },
    last: { state: true },
    error: { state: true },
    isReading: { state: true },
  };

  static override styles = [
    controls,
    css`
      :host {
        display: block;
      }
      ol {
        margin: 1.25rem 0 0;
        padding: 0;
        list-style: none;
      }
      li {
        padding-block: 0.875rem;
        border-top: 1px solid var(--line);
      }
      li p {
        margin: 0;
      }
      .action {
        font-weight: 600;
      }
      vilicus-foreign-text {
        margin-top: 0.375rem;
      }
      h2 {
        margin: 2rem 0 0.5rem;
        font-size: 1.25rem;
      }
      summary {
        min-height: 1.5rem;
        cursor: pointer;
      }
      code {
        overflow-wrap: anywhere;
      }
      .wrong {
        margin: 0.75rem 0 0;
        color: var(--accent-text);
      }
    `,
  ];

  /** The member this is shown to; the administrator has none. */
  declare member: Id | undefined;
  declare private entries: ReadonlyArray<AuditedAction>;
  /** The last page that came, or `null` before the first one. */
  declare private last: AuditView | null;
  declare private error: TextKey | null;
  declare private isReading: boolean;

  constructor() {
    super();
    this.member = undefined;
    this.entries = [];
    this.last = null;
    this.error = null;
    this.isReading = false;
  }

  override connectedCallback(): void {
    super.connectedCallback();
    void this.readLatest();
  }

  /** Nothing of one account stays for another, who may have signed in from another tab. */
  protected override willUpdate(changed: PropertyValues<this>): void {
    if (changed.has("member") && this.hasUpdated) {
      this.entries = [];
      this.last = null;
      this.error = null;
      void this.readLatest();
    }
  }

  /** Reads one page, after those there are or in their place. */
  private async readPage(reading: () => Promise<Outcome<AuditView>>, isNext: boolean): Promise<void> {
    if (this.isReading) {
      return;
    }
    const { member } = this;
    this.isReading = true;
    const outcome = await reading();
    this.isReading = false;
    // It may be of the account before.
    if (member !== this.member) {
      await this.readLatest();
      return;
    }
    if (outcome.kind === "answered") {
      const { entries } = outcome.answer;
      this.entries = isNext ? [...this.entries, ...entries] : entries;
      this.last = outcome.answer;
      this.error = null;
    } else {
      this.error = reasonOf(outcome);
    }
  }

  private readonly readLatest = (): Promise<void> => this.readPage(() => read(routes.auditLog, isAuditView), false);

  private readonly readEarlier = async (): Promise<void> => {
    const before = this.last?.before;
    if (before !== undefined) {
      await this.readPage(() => read(routes.auditLogBefore, isAuditView, before), true);
    }
  };

  protected override render(): TemplateResult {
    const { last } = this;
    const hasMore = last?.before !== undefined;
    return html`
      <h1 tabindex="-1">${text("audit.title")}</h1>
      <p>${text("audit.explanation")}</p>
      <ol>${this.entries.map((entry) => this.shownEntry(entry))}</ol>
      <div role="status">
        ${this.isReading ? html`<p class="quiet">${text("audit.reading")}</p>` : nothing}
        ${this.error === null ? nothing : html`<p class="wrong">${text(this.error)}</p>`}
        ${last === null || last.entries.length > 0 || this.isReading
          ? nothing
          : html`${hasMore ? html`<p>${text("audit.none_yet")}</p>` : this.entries.length === 0 ? html`<p>${text("audit.none")}</p>` : nothing}`}
      </div>
      ${hasMore
        ? html`<button type="button" ?disabled=${this.isReading} @click=${this.readEarlier}>${text("audit.earlier")}</button>`
        : nothing}
      <button type="button" class="other" ?disabled=${this.isReading} @click=${this.readLatest}>${text("audit.latest")}</button>
      ${last === null ? nothing : this.ofTheLog(last)}
    `;
  }

  private shownEntry(entry: AuditedAction): TemplateResult {
    const { at, outcome, parameters_hash: parametersHash, server, tier } = entry;
    const words = isKnown(ACTIONS, entry.name) ? ACTIONS[entry.name] : undefined;
    return html`<li>
      ${words === undefined
        ? html`<p>${text("audit.action.unknown")}</p>${this.foreign({ foreign: entry.name })}`
        : html`<p class="action">${text(words)}</p>`}
      <p>${text("audit.at", { when: new Date(at) })}</p>
      <p>${text("audit.by", { who: text(whoOf(entry)) })}</p>
      ${this.outcome(outcome)}
      ${isKnown(TIERS, tier) ? html`<p class="quiet">${text(TIERS[tier])}</p>` : nothing}
      ${server === undefined ? nothing : this.server(server)}
      ${parametersHash === undefined
        ? nothing
        : html`<details>
            <summary>${text("audit.parameters")}</summary>
            <p>${text("audit.parameters.explanation")}</p>
            <code>${text("text.foreign", { words: parametersHash })}</code>
          </details>`}
    </li>`;
  }

  private outcome(outcome: AuditedAction["outcome"]): TemplateResult {
    switch (outcome.kind) {
      case "done":
        return html`<p>${text("audit.done")}</p>`;
      case "refused":
        return html`<p>${text("audit.refused")} <code>${text("text.foreign", { words: outcome.value })}</code></p>`;
      case "failed":
        return html`<p>${text("audit.failed")} <code>${text("text.foreign", { words: outcome.value })}</code></p>`;
      case "unknown":
        return html`<p>${text("audit.unknown")}</p>`;
    }
  }

  /** The instance admin typed it. */
  private server({ host, port, range }: AuditedServer): TemplateResult {
    return html`
      ${this.foreign({ foreign: host })}
      <p>${text("private.port.is", { port: port.toString() })}</p>
      ${range === undefined ? nothing : html`<p>${text("audit.range")}</p>${this.foreign({ foreign: range })}`}
    `;
  }

  private foreign(foreign: Foreign): TemplateResult {
    return html`<vilicus-foreign-text .foreign=${foreign}></vilicus-foreign-text>`;
  }

  /** What is said of the log as a whole. */
  private ofTheLog({ head_hash: headHash, sink }: AuditView): TemplateResult {
    return html`
      <h2>${text("audit.sink.title")}</h2>
      ${this.sink(sink)}
      <h2>${text("audit.head.title")}</h2>
      <p>${text("audit.head.explanation")}</p>
      <p><code>${text("text.foreign", { words: headHash })}</code></p>
      <p>${text("audit.head.information")}</p>
    `;
  }

  private sink(sink: SinkTaking): TemplateResult {
    switch (sink.kind) {
      case "absent":
        return html`<p>${text("audit.sink.absent")}</p>`;
      case "not_yet":
        return html`<p>${text("audit.sink.not_yet")}</p>`;
      case "takes":
        return html`<p>${text("audit.sink.takes", { when: new Date(sink.value) })}</p>`;
      case "takes_nothing":
        return html`<p class="wrong">${text("audit.sink.takes_nothing", { when: new Date(sink.value) })}</p>`;
    }
  }
}
customElements.define("vilicus-audit-log", AuditLog);
