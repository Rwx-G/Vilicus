import { css, html, nothing, type TemplateResult } from "lit";

import type { AccountNotice } from "./api/client-api.generated.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { type TextKey, text } from "./text.ts";

/** What is said of each. */
const TEXTS = {
  no_destination: { title: "notice.no_destination", button: "notice.no_destination.go" },
  one_passkey: { title: "notice.one_passkey", button: "notice.one_passkey.go" },
} as const satisfies Record<AccountNotice["kind"], Record<"title" | "button", TextKey>>;

/** Why a second passkey is good: what is left without one is not the same for the administrator and for a member. */
export const whyAnotherPasskey = (isAdmin: boolean): TextKey =>
  isAdmin ? "notice.one_passkey.why.administrator" : "notice.one_passkey.why";

/**
 * Says on every page what is wrong with the account of whoever is signed in, and leads to where they put it right (FR-10,
 * FR-56; Story 9.9). Nothing takes it away but that. It sends `going` when they want to go there.
 */
class AccountNotices extends Component {
  static override properties = {
    notices: { attribute: false },
    isAdmin: { attribute: false },
  };

  static override styles = [
    controls,
    css`
      :host {
        display: block;
      }
      section {
        margin: 0 0 2rem;
        padding: 1rem;
        border: 0.125rem solid var(--accent);
        border-radius: 0.375rem;
        background: var(--surface);
      }
      h2 {
        margin: 0 0 0.75rem;
        font-size: 1.25rem;
        line-height: 1.3;
        overflow-wrap: anywhere;
      }
    `,
  ];

  declare notices: ReadonlyArray<AccountNotice>;
  /** Whether it is the administrator who is there. */
  declare isAdmin: boolean;

  constructor() {
    super();
    this.notices = [];
    this.isAdmin = false;
  }

  private readonly toProfile = (): void => {
    this.dispatchEvent(new Event("going"));
  };

  protected override render(): TemplateResult {
    // One at a time: the Core gives the one that matters most first.
    const [notice] = this.notices;
    return html`<div role="status">${notice === undefined ? nothing : this.shown(notice)}</div>`;
  }

  private shown({ kind }: AccountNotice): TemplateResult {
    const { title, button } = TEXTS[kind];
    const why = kind === "one_passkey" ? whyAnotherPasskey(this.isAdmin) : "notice.no_destination.why";
    return html`<section>
      <h2>${text(title)}</h2>
      <p>${text(why)}</p>
      <button type="button" class="other" @click=${this.toProfile}>${text(button)}</button>
    </section>`;
  }
}
customElements.define("vilicus-account-notice", AccountNotices);
