import { css, html, nothing, type TemplateResult } from "lit";

import logoDark from "../../doc/assets/logo-dark.svg";
import logo from "../../doc/assets/logo.svg";
import { type Changed, routes, type SessionState } from "./api/client-api.generated.ts";
import { change, isInstanceState, isLogoutScope, isSessionState, type Outcome, read, readAgain } from "./api/request.ts";
import { followChanges, whenChanged } from "./changes.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { AGAIN_MS, asking, type InstanceView, SILENCE_MS, viewOf } from "./instance.ts";
import { type Page, pageAt } from "./pages.ts";
import { proveSession, signIn } from "./passkey.ts";
import { proofView, sessionView, signedOut, signInView } from "./session.ts";
import { text } from "./text.ts";

/** What the button says for each thing a member can do. */
const OFFERS = { sign_in: "action.sign_in", sign_out: "action.sign_out", prove: "action.prove" } as const;

/** The frame every page is shown in, and what it shows while nobody is signed in. */
class Shell extends Component {
  static override properties = {
    page: { state: true },
    instance: { state: true },
    isTrying: { state: true },
    isSigning: { state: true },
    isSilent: { state: true },
  };

  static override styles = [
    controls,
    css`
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
      a {
        overflow-wrap: anywhere;
      }
      main a {
        color: var(--accent-text);
      }
      a:focus-visible {
        outline: 0.1875rem solid var(--focus);
        outline-offset: 0.1875rem;
      }
    `,
  ];

  declare private page: Page;
  declare private instance: InstanceView;
  /** The member asked, and waits for the answer. */
  declare private isTrying: boolean;
  /** The browser asks the member for their passkey. */
  declare private isSigning: boolean;
  /**
   * No answer came yet, and it may bring the language of the member. Words of the browser's language would only flash
   * before those, so there are none for a while. A script that comes late finds the sentence of the document already
   * there, and is not silent after it.
   */
  declare private isSilent: boolean;
  /** How often the member began to sign in or out, or to show who they are. */
  private signings = 0;
  private isAsking = false;
  private next: number | undefined;
  private stopListening: (() => void) | undefined;
  private gone = new AbortController();

  constructor() {
    super();
    this.page = pageAt(location.pathname);
    this.instance = asking;
    this.isTrying = false;
    this.isSigning = false;
    this.isSilent = this.page === "home" && performance.now() <= SILENCE_MS;
  }

  override connectedCallback(): void {
    super.connectedCallback();
    addEventListener("popstate", this.arrive);
    addEventListener("online", this.wakeByItself);
    addEventListener("visibilitychange", this.wake);
    this.gone = new AbortController();
    this.stopListening = whenChanged(this.lookAgain);
    this.wake();
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    removeEventListener("popstate", this.arrive);
    removeEventListener("online", this.wakeByItself);
    removeEventListener("visibilitychange", this.wake);
    clearTimeout(this.next);
    this.stopListening?.();
    this.gone.abort();
    followChanges(false);
  }

  /**
   * Whichever answer says who the member is calls this, once it has set the language. That of the instance does as long
   * as no other is waited for.
   */
  readonly endSilence = (): void => {
    this.isSilent = false;
  };

  private readonly wake = (): void => {
    this.look(false);
  };

  /** The same, without the member: it does not make their session last. */
  private readonly wakeByItself = (): void => {
    this.look(true);
  };

  /** Asks for the state of the instance if somebody looks at it, and it is not known or may be over. */
  private look(isByItself: boolean): void {
    const { again } = this.instance;
    const isOpen = this.instance === asking || again === "by_itself" || again === "when_seen";
    if (isOpen && !this.isSigning && this.page === "home" && !document.hidden) {
      void this.ask(isByItself);
    }
  }

  private async ask(isByItself: boolean): Promise<void> {
    if (this.isAsking) {
      return;
    }
    clearTimeout(this.next);
    this.isAsking = true;
    if (this.isSilent) {
      setTimeout(this.endSilence, SILENCE_MS);
    }
    const { signings } = this;
    const view =
      viewOf(await read(routes.instance, isInstanceState)) ??
      sessionView(await (isByItself ? this.readSessionAgain() : read(routes.session, isSessionState)));
    // What the member did meanwhile says more than an answer from before it.
    if (signings === this.signings) {
      this.instance = view;
    }
    this.endSilence();
    this.isAsking = false;
    if (this.instance.again === "by_itself" && this.isConnected) {
      this.next = setTimeout(this.wakeByItself, AGAIN_MS);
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

  /**
   * The session may have ended, in another tab for example. When nothing says so, the page stays as it is: a Gateway
   * that is away for a moment takes nothing from the screen.
   */
  private readonly lookAgain = async ({ everything }: Changed): Promise<void> => {
    if (!everything || this.isSigning || this.isAsking) {
      return;
    }
    const { signings } = this;
    const view = sessionView(await this.readSessionAgain());
    if (signings === this.signings && !this.isAsking && view.again === "when_seen") {
      this.instance = view;
    }
  };

  private readSessionAgain(): Promise<Outcome<SessionState>> {
    return readAgain(this.gone.signal, routes.session, isSessionState);
  }

  private readonly tryAgain = (): void => {
    this.isTrying = true;
    void this.ask(false);
  };

  /** Signs in or out, or proves who is there, and shows what came of it, from its title. */
  private async runSigning(act: () => Promise<InstanceView>): Promise<void> {
    if (this.isSigning) {
      return;
    }
    clearTimeout(this.next);
    this.signings += 1;
    this.isSigning = true;
    this.instance = await act();
    this.isSigning = false;
    if (this.instance.again === "by_itself" && this.isConnected) {
      this.next = setTimeout(this.wakeByItself, AGAIN_MS);
    }
    await this.updateComplete;
    this.focusTitle();
  }

  private readonly signIn = (): Promise<void> => this.runSigning(async () => signInView(await signIn()));

  private readonly prove = (): Promise<void> => this.runSigning(async () => proofView(await proveSession()));

  private readonly signOut = (): Promise<void> =>
    this.runSigning(async () => {
      const ended = await change(routes.logout, { kind: "this_session" }, isLogoutScope);
      return ended.kind === "answered" ? signedOut : sessionView(ended);
    });

  private readonly runOffer = (): Promise<void> => {
    switch (this.instance.offer) {
      case "sign_out":
        return this.signOut();
      case "prove":
        return this.prove();
      default:
        return this.signIn();
    }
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
    followChanges(this.isConnected && this.instance.offer === "sign_out");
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
    const { title, explanation, again, offer, proofMinutes } = this.instance;
    return html`
      <div role="status">
        <h1 tabindex="-1">${text(title)}</h1>
        <p>${text(explanation)}</p>
        ${proofMinutes === undefined
          ? nothing
          : html`<p class="quiet">${proofMinutes % 60 === 0
              ? text("session.proof_every.hours", { hours: proofMinutes / 60 })
              : text("session.proof_every", { minutes: proofMinutes })}</p>`}
        ${this.isSigning || this.isTrying || again === "by_itself" ? this.following() : nothing}
      </div>
      ${offer
        ? html`<button type="button" @click=${this.runOffer}>${text(OFFERS[offer])}</button>`
        : nothing}
      ${again === "never" || again === "when_seen"
        ? nothing
        : html`<button type="button" @click=${this.tryAgain}>
            ${text("action.again")}
          </button>`}
    `;
  }

  /** What the page waits for, or does next without the member. */
  private following(): TemplateResult {
    if (this.isSigning) {
      return html`<p class="quiet">${text("passkey.asking")}</p>`;
    }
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
