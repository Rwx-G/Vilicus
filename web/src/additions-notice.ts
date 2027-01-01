import { css, html, nothing, type TemplateResult } from "lit";

import { stateOf, WaitingAdditions } from "./additions.ts";
import type { PendingAddition } from "./api/client-api.generated.ts";
import { controls } from "./controls.ts";
import "./foreign.ts";
import { text } from "./text.ts";

/**
 * Says on every page of an adult that somebody was added and waits, who added them, until when they can be refused, and
 * where (Story 9.6, D212). It is there for as long as the addition is, whatever became of the alert: nothing on it puts it
 * away. Whoever waits reads the same about themselves, in words of their own, and of nobody else.
 */
class AdditionsNotice extends WaitingAdditions {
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
      .part {
        margin: 0.75rem 0 0;
        font-weight: 600;
      }
    `,
  ];

  protected override readFirst(): Promise<void> {
    return this.readAgain();
  }

  protected override render(): TemplateResult {
    // What comes into a region that is there already is read out.
    return html`<div role="status">${(this.waiting ?? []).map((one) => this.shown(one))}</div>`;
  }

  private shown(one: PendingAddition): TemplateResult {
    if (!one.may_refuse) {
      return html`<section>
        <h2>${text("additions.yours")}</h2>
        <p>${stateOf(one)}</p>
      </section>`;
    }
    return html`<section>
      <h2>${text("additions.notice")}</h2>
      <vilicus-foreign-text .foreign=${{ foreign: one.name }}></vilicus-foreign-text>
      ${one.is_own ? html`<p>${text("additions.by_you")}</p>` : nothing}
      ${one.is_own || one.added_by === undefined
        ? nothing
        : html`<p class="part">${text("additions.by")}</p>
            <vilicus-foreign-text .foreign=${{ foreign: one.added_by }}></vilicus-foreign-text>`}
      <p>${stateOf(one)}</p>
      <p><a href="/additions">${text("additions.notice.look")}</a></p>
    </section>`;
  }
}
customElements.define("vilicus-additions-notice", AdditionsNotice);
