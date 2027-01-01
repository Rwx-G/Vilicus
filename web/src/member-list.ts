import { css, html, nothing, type TemplateResult } from "lit";

import { type ListedMember, routes } from "./api/client-api.generated.ts";
import { isMemberList, read, readAgain } from "./api/request.ts";
import { whenChanged } from "./changes.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import "./foreign.ts";
import { errorTextKey, type TextKey, text, unsignedTextKey } from "./text.ts";

/** The members and how their accounts stand, for the instance admin (Story 11.8). It changes nothing. */
class MemberList extends Component {
  static override properties = {
    members: { state: true },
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
      li p {
        margin: 0.25rem 0 0;
      }
      .apart {
        color: var(--accent-text);
        font-weight: 600;
      }
      .wrong {
        margin: 0.75rem 0 0;
        color: var(--accent-text);
      }
    `,
  ];

  /** `null` until they were told. */
  declare private members: ReadonlyArray<ListedMember> | null;
  declare private error: TextKey | null;
  declare private isTrying: boolean;
  private stopListening: (() => void) | undefined;
  private gone = new AbortController();
  /** Counts the readings: an answer that another one overtook is not shown. */
  private readings = 0;

  constructor() {
    super();
    this.members = null;
    this.error = null;
    this.isTrying = false;
  }

  override connectedCallback(): void {
    super.connectedCallback();
    this.gone = new AbortController();
    // The one record that the instance admin is told of is this list.
    this.stopListening = whenChanged(() => void this.readAgain());
    void this.readThem();
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    this.stopListening?.();
    this.gone.abort();
  }

  private readonly readThem = async (): Promise<void> => {
    if (this.isTrying) {
      return;
    }
    this.readings += 1;
    const { readings } = this;
    this.isTrying = true;
    const outcome = await read(routes.members, isMemberList);
    this.isTrying = false;
    if (readings !== this.readings) {
      return;
    }
    switch (outcome.kind) {
      case "answered":
        this.members = outcome.answer.members;
        this.error = null;
        break;
      case "refused":
        this.error = errorTextKey(outcome.error);
        break;
      case "unsigned":
        this.error = unsignedTextKey(outcome);
        break;
      case "no_answer":
        this.error = "error.retryable";
    }
  };

  /** Reads them by itself. Where no answer comes, what is on the screen stays. */
  private async readAgain(): Promise<void> {
    const outcome = await readAgain(this.gone.signal, routes.members, isMemberList);
    if (outcome.kind === "answered") {
      this.readings += 1;
      this.members = outcome.answer.members;
      this.error = null;
    }
  }

  protected override render(): TemplateResult {
    return html`
      <h1 tabindex="-1">${text("members.title")}</h1>
      <p>${text("members.explanation")}</p>
      ${this.members === null ? nothing : this.listed(this.members)}
      <div role="status">${this.error === null ? nothing : html`<p class="wrong">${text(this.error)}</p>`}</div>
      ${this.error === null
        ? nothing
        : html`<button type="button" ?disabled=${this.isTrying} @click=${this.readThem}>${text("action.again")}</button>`}
    `;
  }

  private listed(members: ReadonlyArray<ListedMember>): TemplateResult {
    if (members.length === 0) {
      return html`<p>${text("members.none")}</p>`;
    }
    return html`<ul>
      ${members.map(
        (one) => html`<li>
          <vilicus-foreign-text .foreign=${{ foreign: one.name }}></vilicus-foreign-text>
          <p>${text(one.is_unlocked ? "members.unlocked" : "members.locked")}</p>
          ${one.is_waiting ? html`<p>${text("members.waiting")}</p>` : nothing}
          <p class=${one.is_suspended ? "apart" : ""}>${text(one.is_suspended ? "members.suspended" : "members.active")}</p>
        </li>`,
      )}
    </ul>`;
  }
}
customElements.define("vilicus-member-list", MemberList);
