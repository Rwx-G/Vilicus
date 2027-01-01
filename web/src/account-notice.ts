import { css, html, nothing, type TemplateResult } from "lit";

import type { AccountNotice } from "./api/client-api.generated.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { type TextKey, text } from "./text.ts";

/** What is said of each. */
const TEXTS = {
  no_destination: { title: "notice.no_destination", why: "notice.no_destination.why", button: "notice.no_destination.go" },
  one_passkey: { title: "notice.one_passkey", why: "notice.one_passkey.why", button: "notice.one_passkey.go" },
} as const satisfies Record<AccountNotice["kind"], Record<"title" | "why" | "button", TextKey>>;

/**
 * Says on every page what is wrong with the account of whoever is signed in, and leads to where they put it right (FR-10,
 * FR-56; Story 9.9). Nothing takes it away but that. It sends `going` when they want to go there.
 */
class AccountNotices extends Component {
  static override properties = {
    notices: { attribute: false },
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

  constructor() {
    super();
    this.notices = [];
  }

  private readonly toProfile = (): void => {
    this.dispatchEvent(new Event("going"));
  };

  protected override render(): TemplateResult {
    // One at a time: the Core gives the one that matters most first.
    const [notice] = this.notices;
    return html`<div role="status">${notice === undefined ? nothing : this.shown(TEXTS[notice.kind])}</div>`;
  }

  private shown({ title, why, button }: (typeof TEXTS)[AccountNotice["kind"]]): TemplateResult {
    return html`<section>
      <h2>${text(title)}</h2>
      <p>${text(why)}</p>
      <button type="button" class="other" @click=${this.toProfile}>${text(button)}</button>
    </section>`;
  }
}
customElements.define("vilicus-account-notice", AccountNotices);
