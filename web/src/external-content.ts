import { css, html, nothing, type PropertyValues, type TemplateResult } from "lit";

import { type ExternalLinks, type Id, routes } from "./api/client-api.generated.ts";
import { externalContent } from "./api/external-content.generated.ts";
import { type Outcome, readUntil } from "./api/request.ts";
import { Component } from "./component.ts";
import { type Host, isExternalLinks, type LinkView, linkViewOf } from "./links.ts";
import { errorTextKey, text, unsignedTextKey } from "./text.ts";

/**
 * Content from outside the household (AD-19, D182): in a frame of its own origin, where nothing runs and no link can
 * be followed, and beneath it where each link leads. What says who wrote it is above the frame, in the client's own
 * page: the content has no way to change or to move that. No page shows it yet, so no build of the client has it: the
 * first that does comes with the first record that has some.
 */
class ExternalContent extends Component {
  static override properties = {
    record: { attribute: false },
    links: { state: true },
    copied: { state: true },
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
      border-radius: 0 0 0.375rem 0.375rem;
      /* The content brings no colours, and a browser gives it dark text. */
      background: white;
      color-scheme: light;
    }
    .stranger {
      margin: 0;
      padding: 0.5rem 0.75rem;
      border: 1px solid var(--line);
      border-bottom: 0;
      border-radius: 0.375rem 0.375rem 0 0;
      background: var(--surface);
      font-weight: 600;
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
    strong {
      color: var(--ink);
    }
    /* One click or one touch takes the whole of it, and nothing around it. Its spaces are shown as they are copied. */
    code {
      white-space: pre-wrap;
      -webkit-user-select: all;
      user-select: all;
    }
    button {
      min-height: 2.75rem;
      margin-block: 0.25rem;
      padding: 0.5rem 1rem;
      border: 1px solid var(--line);
      border-radius: 0.375rem;
      background: var(--surface);
      color: var(--ink);
      font: inherit;
      cursor: pointer;
    }
    button:focus-visible {
      outline: 0.1875rem solid var(--focus);
      outline-offset: 0.1875rem;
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
  /** The address a member asked to copy last, by its place in the list, and whether it was. */
  declare private copied: { readonly inList: number; readonly isDone: boolean } | undefined;

  /** Takes back the question for the links. */
  private asking = new AbortController();

  override connectedCallback(): void {
    super.connectedCallback();
    if (this.hasUpdated) {
      this.showAgain();
    }
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    this.asking.abort();
    // The browser asks again for a frame that is put back into the page, and its ticket was good once.
    this.links = undefined;
  }

  private readonly showAgain = (): void => {
    this.links = undefined;
    void this.ask(this.record);
  };

  protected override willUpdate(changed: PropertyValues<this>): void {
    if (changed.has("record")) {
      this.links = undefined;
      this.copied = undefined;
      void this.ask(this.record);
    }
  }

  private async ask(record: Id | undefined): Promise<void> {
    this.asking.abort();
    if (record === undefined) {
      return;
    }
    this.asking = new AbortController();
    const { signal } = this.asking;
    const links = await readUntil(signal, routes.externalLinks, isExternalLinks, record);
    // Another record may have come meanwhile.
    if (!signal.aborted) {
      this.links = links;
    }
  }

  private async copyAddress(index: number, address: string): Promise<void> {
    const links = this.links;
    // What a reader hears comes after the click, the second time too.
    this.copied = undefined;
    let isDone = true;
    try {
      await navigator.clipboard.writeText(address);
    } catch {
      isDone = false;
    }
    if (links === this.links) {
      this.copied = { inList: index, isDone };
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
      case "unsigned":
        return html`<p role="status">${text(unsignedTextKey(this.links))}</p>`;
      case "no_answer":
        return html`<p role="status">${text("instance.unreachable")}</p>`;
    }
  }

  private frameAnd(record: Id, { links, is_whole, has_all_links, frame_ticket }: ExternalLinks): TemplateResult {
    const { port, path } = externalContent;
    // The browser makes the request of the frame, and signs nothing: the ticket stands for the request that was.
    const address = `https://${location.hostname}:${port}${path}/${record}/${frame_ticket}`;
    return html`
      ${is_whole ? nothing : html`<p role="status">${text("content.cut")}</p>`}
      ${frame_ticket !== undefined
        ? html`
            <p class="stranger">${text("content.stranger")}</p>
            <iframe sandbox="" src=${address} title=${text("content.frame")}></iframe>
            <p class="quiet">${text("content.frame_empty")}</p>
            <button type="button" @click=${this.showAgain}>${text("action.show_again")}</button>
          `
        : html`<p role="status">${text("content.no_frame")}</p>`}
      ${links.length === 0
        ? nothing
        : html`
            <h2>${text("content.links")}</h2>
            <p class="quiet">${text("content.links.explanation")}</p>
            ${has_all_links ? nothing : html`<p>${text("content.links.missing")}</p>`}
            <ol>
              ${links.map((link, index) => this.toldOf(linkViewOf(link), index))}
            </ol>
          `}
    `;
  }

  /** Nothing of it is a link: a member who wants to go there copies the address, having read it. */
  private toldOf({ shown, address, host, what, warnings, isToCopy }: LinkView, index: number): TemplateResult {
    return html`
      <li>
        ${shown === ""
          ? html`<p>${text("content.link.no_text")}</p>`
          : html`<p><span class="quiet">${text("content.link.says")}</span> <bdi>${text("content.link.words", { words: shown })}</bdi></p>`}
        <p class="quiet" id=${`link-${index}`}>${text(what)} ${host === null ? nothing : this.nameOf(host)}</p>
        ${warnings.map((warning) => html`<p class="warning">${text(warning)}</p>`)}
        ${address === null
          ? nothing
          : html`<p><bdi dir="ltr"><code>${text("content.link.words", { words: address })}</code></bdi></p>`}
        ${address === null || !isToCopy
          ? nothing
          : html`
              <button type="button" aria-describedby=${`link-${index}`} @click=${() => this.copyAddress(index, address)}>
                ${text("content.link.copy")}
              </button>
              <span role="status">${this.copied?.inList === index ? text(this.copied.isDone ? "content.link.copied" : "content.link.not_copied") : nothing}</span>
            `}
      </li>
    `;
  }

  private nameOf({ beginning, ending }: Host): TemplateResult {
    return html`<bdi dir="ltr">${text("content.link.words", { words: beginning })}<strong>${text("content.link.words", { words: ending })}</strong></bdi>`;
  }
}

customElements.define("vilicus-external-content", ExternalContent);
