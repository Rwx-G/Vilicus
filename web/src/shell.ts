import { css, html, nothing, type TemplateResult } from "lit";

import logoDark from "../../doc/assets/logo-dark.svg";
import logo from "../../doc/assets/logo.svg";
import { routes } from "./api/client-api.generated.ts";
import { isInstanceState, read } from "./api/request.ts";
import { Component } from "./component.ts";
import { AGAIN_MS, asking, type InstanceView, SILENCE_MS, viewOf } from "./instance.ts";
import { type Page, pageAt } from "./pages.ts";
import { text } from "./text.ts";

/** The frame every page is shown in, and what it shows while nobody is signed in. */
class Shell extends Component {
  static override properties = {
    page: { state: true },
    instance: { state: true },
    isTrying: { state: true },
    isSilent: { state: true },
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
    /* A word may be longer than a small screen with large letters is wide. Not every browser hyphenates one that
       begins with a capital, so titles and buttons are sized to hold theirs. */
    h1,
    p,
    a,
    button {
      overflow-wrap: anywhere;
    }
    p {
      hyphens: auto;
    }
    h1 {
      margin: 0 0 0.75rem;
      font-size: min(14vw, clamp(1.625rem, 1.3rem + 1.6vw, 2.25rem));
      line-height: 1.2;
      text-wrap: balance;
    }
    p {
      margin: 0 0 0.75rem;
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
      padding: 0.5rem min(1.25rem, 6vw);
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
  /**
   * No answer came yet, and it may bring the language of the member. Words of the browser's language would only flash
   * before those, so there are none for a while. A script that comes late finds the sentence of the document already
   * there, and is not silent after it.
   */
  declare private isSilent: boolean;
  private isAsking = false;
  private next: number | undefined;

  constructor() {
    super();
    this.page = pageAt(location.pathname);
    this.instance = asking;
    this.isTrying = false;
    this.isSilent = this.page === "home" && performance.now() <= SILENCE_MS;
  }

  override connectedCallback(): void {
    super.connectedCallback();
    addEventListener("popstate", this.arrive);
    addEventListener("online", this.wake);
    addEventListener("visibilitychange", this.wake);
    this.wake();
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    removeEventListener("popstate", this.arrive);
    removeEventListener("online", this.wake);
    removeEventListener("visibilitychange", this.wake);
    clearTimeout(this.next);
  }

  /**
   * Whichever answer says who the member is calls this, once it has set the language. That of the instance does as long
   * as no other is waited for.
   */
  readonly endSilence = (): void => {
    this.isSilent = false;
  };

  /** Asks for the state of the instance if somebody looks at it, and it is not known or may be over. */
  private readonly wake = (): void => {
    const isOpen = this.instance === asking || this.instance.again === "by_itself";
    if (isOpen && this.page === "home" && !document.hidden) {
      void this.ask();
    }
  };

  private async ask(): Promise<void> {
    if (this.isAsking) {
      return;
    }
    clearTimeout(this.next);
    this.isAsking = true;
    if (this.isSilent) {
      setTimeout(this.endSilence, SILENCE_MS);
    }
    this.instance = viewOf(await read(routes.instance, isInstanceState));
    this.endSilence();
    this.isAsking = false;
    if (this.instance.again === "by_itself" && this.isConnected) {
      this.next = setTimeout(this.wake, AGAIN_MS);
    }
    if (this.isTrying) {
      this.isTrying = false;
      await this.updateComplete;
      // The button may be gone, and the focus with it.
      if (!this.shadowRoot?.activeElement) {
        this.focusTitle();
      }
    }
  }

  private readonly tryAgain = (): void => {
    this.isTrying = true;
    void this.ask();
  };

  /** Shows the page of the address. As after a load, a reader starts at its title, not where the link was. */
  private readonly arrive = async (): Promise<void> => {
    this.page = pageAt(location.pathname);
    this.endSilence();
    this.wake();
    await this.updateComplete;
    this.focusTitle();
  };

  private focusTitle(): void {
    this.renderRoot.querySelector("h1")?.focus();
  }

  /** Follows a link to a page of the client without loading the document again. */
  private readonly follow = (click: MouseEvent): void => {
    const link = click.composedPath().find((target) => target instanceof HTMLAnchorElement);
    const isPlain =
      click.button === 0 && !click.ctrlKey && !click.metaKey && !click.shiftKey && !click.altKey;
    if (!link || link.origin !== location.origin || link.target !== "" || !isPlain) {
      return;
    }
    click.preventDefault();
    if (link.href !== location.href) {
      history.pushState(null, "", link.href);
    }
    void this.arrive();
  };

  protected override updated(): void {
    const title = this.page === "home" ? this.instance.title : "page.not_found";
    document.title = this.isSilent ? text("name") : text("page.title", { page: text(title) });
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
    // What comes into a region that is there already is read out.
    if (this.isSilent) {
      return html`<div role="status"></div>`;
    }
    const { title, explanation, again } = this.instance;
    return html`
      <div role="status">
        <h1 tabindex="-1">${text(title)}</h1>
        <p>${text(explanation)}</p>
        ${this.isTrying || again === "by_itself" ? this.following() : nothing}
      </div>
      ${again === "never"
        ? nothing
        : html`<button type="button" @click=${this.tryAgain}>
            ${text("action.again")}
          </button>`}
    `;
  }

  /** What happens next without the member. */
  private following(): TemplateResult {
    return html`<p class="quiet">
      ${this.isTrying ? text("action.again.busy") : text("instance.asks_again", { seconds: AGAIN_MS / 1000 })}
    </p>`;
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
