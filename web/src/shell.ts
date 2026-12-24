import { css, html, LitElement, nothing, type TemplateResult } from "lit";

import logoDark from "../../doc/assets/logo-dark.svg";
import logo from "../../doc/assets/logo.svg";
import { routes } from "./api/client-api.generated.ts";
import { isInstanceState, read } from "./api/request.ts";
import { AGAIN_MS, asking, type InstanceView, viewOf } from "./instance.ts";
import { type Page, pageAt } from "./pages.ts";
import { text } from "./text.ts";

/** The frame every page is shown in, and what it shows while nobody is signed in. */
class Shell extends LitElement {
  static override properties = {
    page: { state: true },
    instance: { state: true },
    isTrying: { state: true },
  };

  static override styles = css`
    :host {
      display: flex;
      flex-direction: column;
      min-height: 100dvh;
    }
    header {
      border-top: 0.25rem solid var(--accent);
      border-bottom: 1px solid var(--line);
      background: var(--surface);
    }
    header a {
      display: inline-flex;
      align-items: center;
      gap: 0.75rem;
      min-height: 3.5rem;
      margin-inline: var(--margin);
      color: var(--ink);
      font-size: 1.25rem;
      font-weight: 600;
      text-decoration: none;
    }
    img {
      display: block;
      width: 2rem;
      height: 2rem;
    }
    main {
      flex: 1;
      box-sizing: border-box;
      width: 100%;
      max-width: 38rem;
      margin-inline: auto;
      padding: clamp(2rem, 12vh, 7rem) var(--margin) 3rem;
    }
    h1 {
      margin: 0 0 0.75rem;
      font-size: clamp(1.625rem, 1.3rem + 1.6vw, 2.25rem);
      line-height: 1.2;
      text-wrap: balance;
    }
    p {
      margin: 0 0 0.75rem;
      overflow-wrap: break-word;
    }
    .quiet {
      color: var(--quiet);
    }
    main a {
      color: var(--accent-text);
    }
    button {
      min-height: 2.75rem;
      margin-top: 0.75rem;
      padding: 0.5rem 1.25rem;
      border: 1px solid transparent;
      border-radius: 0.375rem;
      background: var(--accent);
      color: var(--on-accent);
      font: inherit;
      font-weight: 600;
      cursor: pointer;
    }
    button:hover {
      background: var(--accent-hover);
    }
    h1:focus {
      outline: none;
    }
    a:focus-visible,
    button:focus-visible {
      outline: 0.1875rem solid var(--focus);
      outline-offset: 0.1875rem;
    }
  `;

  declare private page: Page;
  declare private instance: InstanceView;
  /** The member asked, and waits for the answer. */
  declare private isTrying: boolean;
  private isAsking = false;
  private next: number | undefined;

  constructor() {
    super();
    this.page = pageAt(location.pathname);
    this.instance = asking;
    this.isTrying = false;
  }

  override connectedCallback(): void {
    super.connectedCallback();
    addEventListener("popstate", this.showPage);
    addEventListener("online", this.ask);
    void this.ask();
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    removeEventListener("popstate", this.showPage);
    removeEventListener("online", this.ask);
    clearTimeout(this.next);
  }

  private readonly ask = async (): Promise<void> => {
    if (this.isAsking) {
      return;
    }
    clearTimeout(this.next);
    this.isAsking = true;
    this.instance = viewOf(await read(routes.instance, isInstanceState));
    this.isAsking = false;
    this.isTrying = false;
    if (this.instance.again === "by_itself" && this.isConnected) {
      this.next = setTimeout(this.ask, AGAIN_MS);
    }
  };

  private readonly tryAgain = (): void => {
    this.isTrying = true;
    void this.ask();
  };

  private readonly showPage = (): void => {
    this.page = pageAt(location.pathname);
  };

  /** Follows a link to a page of the client without loading the document again. */
  private readonly follow = async (event: MouseEvent): Promise<void> => {
    const link = event.composedPath().find((target) => target instanceof HTMLAnchorElement);
    const isPlain =
      event.button === 0 && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey;
    if (!link || link.origin !== location.origin || link.target !== "" || !isPlain) {
      return;
    }
    event.preventDefault();
    if (link.href !== location.href) {
      history.pushState(null, "", link.href);
    }
    this.showPage();
    await this.updateComplete;
    // As after a load: a reader starts at the title of the page, not where the link was.
    this.renderRoot.querySelector("h1")?.focus();
  };

  protected override updated(): void {
    const title = this.page === "home" ? this.instance.title : "page.not_found";
    document.title = `${text(title)} - ${text("name")}`;
  }

  protected override render(): TemplateResult {
    return html`
      <header>
        <a href="/" @click=${this.follow}>
          <picture>
            <source media="(prefers-color-scheme: dark)" srcset=${logoDark} />
            <img src=${logo} alt="" width="32" height="32" />
          </picture>
          ${text("name")}
        </a>
      </header>
      <main>${this.page === "home" ? this.home() : this.notFound()}</main>
    `;
  }

  private home(): TemplateResult {
    const { title, explanation, again } = this.instance;
    return html`
      <div role="status">
        <h1 tabindex="-1">${text(title)}</h1>
        <p>${text(explanation)}</p>
      </div>
      ${again === "by_itself" ? html`<p class="quiet">${text("instance.asks_again")}</p>` : nothing}
      ${again === "never"
        ? nothing
        : html`<button type="button" @click=${this.tryAgain}>
            ${text(this.isTrying ? "action.again.busy" : "action.again")}
          </button>`}
    `;
  }

  private notFound(): TemplateResult {
    return html`
      <h1 tabindex="-1">${text("page.not_found")}</h1>
      <p>${text("not_found.explanation")}</p>
      <p><a href="/" @click=${this.follow}>${text("not_found.home")}</a></p>
    `;
  }
}

customElements.define("vilicus-shell", Shell);
