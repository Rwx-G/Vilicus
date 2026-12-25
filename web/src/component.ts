import { LitElement } from "lit";

/** What every component of the client is made from: it writes its texts again when the language of the page changes. */
export class Component extends LitElement {
  private readonly relabel = new MutationObserver(() => {
    this.requestUpdate();
  });

  override connectedCallback(): void {
    super.connectedCallback();
    this.relabel.observe(document.documentElement, { attributeFilter: ["lang"] });
    // The language may have changed while the component was in no page.
    this.requestUpdate();
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    this.relabel.disconnect();
  }
}
