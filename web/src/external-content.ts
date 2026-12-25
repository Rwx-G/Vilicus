import { css, html, LitElement, nothing, type PropertyValues, type TemplateResult } from "lit";

import { type ExternalLinks, type Id, routes } from "./api/client-api.generated.ts";
import { externalContent } from "./api/external-content.generated.ts";
import { type Outcome, read } from "./api/request.ts";
import { isExternalLinks, type LinkView, linkViewOf } from "./links.ts";
import { errorTextKey, text } from "./text.ts";

/**
 * Content from outside the household (AD-19, D182): in a frame of its own origin, where nothing runs and no link can
 * be followed, and beneath it where each link leads. No page shows it yet, so no build of the client has it: the
 * first that does comes with the session it needs (Story 7.6).
 */
class ExternalContent extends LitElement {
  static override properties = {
    record: { attribute: false },
    links: { state: true },
  };

  static override styles = css`
    :host {
      display: block;
    }
    iframe {
      box-sizing: border-box;
      width: 100%;
      height: 60vh;
      min-height: 12rem;
      border: 1px solid var(--line);
      border-radius: 0.375rem;
      /* The content brings no colours, and a browser gives it dark text. */
      background: white;
      color-scheme: light;
    }
    h2 {
      margin: 1.5rem 0 0.25rem;
      font-size: 1.125rem;
    }
    p {
      margin: 0 0 0.75rem;
    }
    ol {
      margin: 0;
      padding-inline-start: 2rem;
    }
    li {
      margin-bottom: 1rem;
      overflow-wrap: anywhere;
    }
    li p {
      margin: 0;
    }
    .quiet {
      color: var(--quiet);
    }
    .warning {
      color: var(--accent-text);
      font-weight: 600;
    }
  `;

  /** The record whose content is shown. */
  declare record: Id | undefined;
  /** What is known of its links; nothing before an answer. */
  declare private links: Outcome<ExternalLinks> | undefined;

  protected override willUpdate(changed: PropertyValues<this>): void {
    if (changed.has("record")) {
      this.links = undefined;
      void this.ask(this.record);
    }
  }

  private async ask(record: Id | undefined): Promise<void> {
    if (record === undefined) {
      return;
    }
    const links = await read(routes.external_links, isExternalLinks, record);
    // Another record may have come meanwhile.
    if (record === this.record) {
      this.links = links;
    }
  }

  protected override render(): TemplateResult | typeof nothing {
    if (this.record === undefined) {
      return nothing;
    }
    switch (this.links?.kind) {
      case undefined:
        return html`<p role="status">${text("content.asking")}</p>`;
      case "answered":
        return this.frameAnd(this.record, this.links.answer);
      case "refused":
        return html`<p role="status">${text(errorTextKey(this.links.error))}</p>`;
      case "no_answer":
        return html`<p role="status">${text("instance.unreachable")}</p>`;
    }
  }

  private frameAnd(record: Id, { links, is_whole }: ExternalLinks): TemplateResult {
    const { port, path } = externalContent;
    const address = `https://${location.hostname}:${port}${path}/${record}`;
    return html`
      ${is_whole ? nothing : html`<p role="status">${text("content.cut")}</p>`}
      <iframe sandbox="" src=${address} title=${text("content.frame")}></iframe>
      ${links.length === 0
        ? nothing
        : html`
            <h2>${text("content.links")}</h2>
            <p class="quiet">${text("content.links.explanation")}</p>
            <ol>
              ${links.map((link) => this.toldOf(linkViewOf(link)))}
            </ol>
          `}
    `;
  }

  /** Nothing of it is a link: a member who wants to go there copies the address, having read it. */
  private toldOf({ shown, address, host, what, warnings }: LinkView): TemplateResult {
    return html`
      <li>
        <p>${shown === "" ? text("content.link.no_text") : html`<bdi>${shown}</bdi>`}</p>
        <p class="quiet">${text(what)}${host === null ? nothing : html`: <bdi dir="ltr"><strong>${host}</strong></bdi>`}</p>
        ${address === null ? nothing : html`<p><bdi dir="ltr"><code>${address}</code></bdi></p>`}
        ${warnings.map((warning) => html`<p class="warning">${text(warning)}</p>`)}
      </li>
    `;
  }
}

customElements.define("vilicus-external-content", ExternalContent);
