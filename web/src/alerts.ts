import { css, html, nothing, type PropertyValues, type TemplateResult } from "lit";

import { leadOf, wordsOf } from "./alert-words.ts";
import { type AlertList, routes, type ShownAlert, type UnseenAlerts } from "./api/client-api.generated.ts";
import { change, isAlertList, isUnseenAlerts, type Outcome, read, readAgain } from "./api/request.ts";
import { whenChanged } from "./changes.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { errorTextKey, type TextKey, text, unsignedTextKey } from "./text.ts";

/**
 * The alerts of whoever is signed in (Story 9.16): a push says only that there is one, and this page says what it is
 * about. It needs nothing unlocked.
 *
 * To mark an alert as seen takes it out of the count, for this account alone. It acknowledges nothing.
 */

/** What a person is told of an answer that is not the one they wait for. */
function reasonOf(outcome: Exclude<Outcome<never>, { kind: "answered" }>): TextKey {
  switch (outcome.kind) {
    case "refused":
      return errorTextKey(outcome.error);
    case "unsigned":
      return unsignedTextKey(outcome);
    case "no_answer":
      // To mark the same alert twice does what once does.
      return "error.retryable";
  }
}

/** An alert as it was drawn: another one once it is raised again. */
const isSame = (one: ShownAlert, other: ShownAlert): boolean => one.id === other.id && one.times === other.times;

class Alerts extends Component {
  static override properties = {
    account: { attribute: false },
    isAdmin: { attribute: false },
    follow: { attribute: false },
    alertList: { state: true },
    drawn: { state: true },
    error: { state: true },
    isOld: { state: true },
    isTrying: { state: true },
  };

  static override styles = [
    controls,
    css`
      :host {
        display: block;
      }
      button {
        margin-bottom: 0.75rem;
      }
      ul {
        margin: 1.25rem 0;
        padding: 0;
        list-style: none;
      }
      li {
        margin-bottom: 1.25rem;
        padding: 1rem;
        border: 1px solid var(--line);
        border-radius: 0.375rem;
        background: var(--surface);
      }
      li.new {
        border-color: var(--accent);
        border-inline-start-width: 0.375rem;
      }
      h2 {
        margin: 0 0 0.5rem;
        font-size: 1.1875rem;
        line-height: 1.3;
        overflow-wrap: anywhere;
      }
      h2:focus {
        outline: none;
      }
      .state {
        margin: 0 0 0.25rem;
        font-weight: 600;
      }
      .wrong {
        color: var(--accent-text);
      }
      a {
        color: var(--accent-text);
        overflow-wrap: anywhere;
      }
      a:focus-visible {
        outline: 0.1875rem solid var(--focus);
        outline-offset: 0.1875rem;
      }
    `,
  ];

  /** Whose alerts they are. Those of one account are gone from the screen before the next one sees it. */
  declare account: string | undefined;
  /** Whether it is for the instance admin, who has pages of their own to go to. */
  declare isAdmin: boolean;
  /** Follows a link inside the client. */
  declare follow: ((click: MouseEvent) => void) | undefined;
  /** `null` until they were told. */
  declare private alertList: AlertList | null;
  /**
   * Those on the screen. While one of them can be marked, what comes meanwhile waits for a button: it would move the
   * others under a finger, or be marked by who did not read it.
   */
  declare private drawn: ReadonlyArray<ShownAlert>;
  declare private error: TextKey | null;
  /** The last reading failed, and what is shown is from before it. */
  declare private isOld: boolean;
  declare private isTrying: boolean;
  private stopListening: (() => void) | undefined;
  private gone = new AbortController();
  /** Counts what was asked: an answer that comes after that to a later question is not shown. */
  private asked = 0;

  constructor() {
    super();
    this.account = undefined;
    this.isAdmin = false;
    this.follow = undefined;
    this.alertList = null;
    this.drawn = [];
    this.error = null;
    this.isOld = false;
    this.isTrying = false;
  }

  protected override willUpdate(changed: PropertyValues<this>): void {
    if (changed.get("account") !== undefined) {
      this.alertList = null;
      this.drawn = [];
      this.error = null;
      this.isOld = false;
      void this.receive(readAgain(this.gone.signal, routes.alerts, isAlertList));
    }
  }

  override connectedCallback(): void {
    super.connectedCallback();
    this.gone = new AbortController();
    this.stopListening = whenChanged(({ everything }) => {
      if (everything) {
        void this.receive(readAgain(this.gone.signal, routes.alerts, isAlertList));
      }
    });
    void this.receive(read(routes.alerts, isAlertList));
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    this.stopListening?.();
    this.gone.abort();
  }

  private async receive(asking: Promise<Outcome<AlertList>>, marked: ReadonlyArray<ShownAlert> = []): Promise<void> {
    this.asked += 1;
    const { asked } = this;
    const outcome = await asking;
    if (asked !== this.asked || !this.isConnected) {
      return;
    }
    if (outcome.kind === "answered") {
      this.showList(outcome.answer, marked);
      this.error = null;
      this.isOld = false;
    } else {
      this.error = reasonOf(outcome);
      this.isOld = true;
    }
  }

  /** Shows `list`, and lets what is new wait while something on the screen can be marked. `marked` was just now. */
  private showList(list: AlertList, marked: ReadonlyArray<ShownAlert>): void {
    const isHeld = this.drawn.some((one) => !one.is_seen);
    this.alertList = list;
    this.drawn = isHeld
      ? this.drawn.flatMap((old) => {
          const now = list.alerts.find((one) => one.id === old.id);
          if (now === undefined) {
            return [];
          }
          const isSeen = marked.some((one) => isSame(one, old));
          return [isSame(now, old) ? now : { ...old, is_seen: old.is_seen || isSeen }];
        })
      : list.alerts;
  }

  /** How many new ones are not on the screen yet. */
  private get late(): number {
    const isNew = (one: ShownAlert) => !one.is_seen && !this.drawn.some((old) => isSame(one, old));
    return this.alertList?.alerts.filter(isNew).length ?? 0;
  }

  private readonly drawAll = async (): Promise<void> => {
    this.drawn = this.alertList?.alerts ?? [];
    await this.updateComplete;
    this.renderRoot.querySelector<HTMLElement>("h1")?.focus();
  };

  private readonly again = (): void => {
    void this.receive(read(routes.alerts, isAlertList));
  };

  /** Says of `seen` how often each had been raised as it was read, so that one that came again stays new. */
  private async mark(seen: ReadonlyArray<ShownAlert>): Promise<void> {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    const alerts = seen.map(({ id, times }) => ({ id, times }));
    await this.receive(change(routes.markAlertsSeen, { alerts }, isAlertList), seen);
    this.isTrying = false;
    await this.updateComplete;
    // The button is gone, and the focus with it.
    const [first] = seen;
    this.renderRoot.querySelector<HTMLElement>(seen.length === 1 ? `#alert-${first?.id}` : "h1")?.focus();
  }

  protected override render(): TemplateResult {
    const { alertList: list, drawn, late } = this;
    const unseen = drawn.filter((one) => !one.is_seen);
    return html`
      <h1 tabindex="-1">${text("alerts.list.title")}</h1>
      <p>${text("alerts.list.explanation")}</p>
      <div role="status">${this.standing()}</div>
      ${this.isOld ? html`<button type="button" @click=${this.again}>${text("action.again")}</button>` : nothing}
      ${list?.is_waiting ? html`<p>${text("alerts.waiting")}</p>` : nothing}
      ${late === 0
        ? nothing
        : html`<button type="button" @click=${this.drawAll}>${text("alerts.show_new", { all: late })}</button>`}
      ${list === null ? nothing : this.leftOut(list)}
      ${unseen.length === 0
        ? nothing
        : html`<p class="quiet">${text("alerts.list.seen_means")}</p>
            ${unseen.length === 1
              ? nothing
              : html`<button type="button" class="other" ?disabled=${this.isTrying} @click=${() => this.mark(unseen)}>
                  ${text("alerts.mark_all")}
                </button>`}`}
      ${drawn.length === 0
        ? nothing
        : html`<ul>
            ${drawn.map((one) => this.shown(one))}
          </ul>`}
      ${list === null ? nothing : this.waysIn(list)}
    `;
  }

  /** What comes into a region that is there already is read out. */
  private standing(): TemplateResult {
    if (this.error !== null) {
      return html`<p class="wrong">${text(this.error)}</p>
        <p>${text(this.alertList === null ? "alerts.list.failed" : "alerts.list.old")}</p>`;
    }
    if (this.alertList === null) {
      return html`<p class="quiet">${text("alerts.list.asking")}</p>`;
    }
    return this.alertList.alerts.length === 0 ? html`<p>${text("alerts.list.none")}</p>` : html``;
  }

  private leftOut({ left_out: leftOut, left_out_seen: seen }: AlertList): TemplateResult {
    const [all, security] = [Number(leftOut.all), Number(leftOut.security)];
    return html`
      ${all === 0 ? nothing : html`<p><strong>${text("alerts.left_out", { all })}</strong></p>`}
      ${security === 0 ? nothing : html`<p><strong>${text("alerts.left_out.security", { security })}</strong></p>`}
      ${Number(seen) === 0 ? nothing : html`<p class="quiet">${text("alerts.left_out.seen", { seen: Number(seen) })}</p>`}
    `;
  }

  private shown(one: ShownAlert): TemplateResult {
    const words = wordsOf(one.subject);
    const lead = this.isAdmin ? leadOf(one.subject) : undefined;
    const times = Number(one.times);
    return html`<li class=${one.is_seen ? "" : "new"}>
      <p class="state">${text(one.is_seen ? "alerts.seen" : "alerts.new")}</p>
      ${one.is_security ? html`<p class="state">${text("alerts.security")}</p>` : nothing}
      <h2 id="alert-${one.id}" tabindex="-1">${text(words.title)}</h2>
      <p class="quiet">${text("alerts.raised", { when: new Date(one.last_raised_at) })}</p>
      ${times === 1
        ? nothing
        : html`<p class="quiet">
            ${text("alerts.times", { times })} ${text("alerts.raised.first", { when: new Date(one.raised_at) })}
          </p>`}
      ${one.over_at === undefined ? nothing : html`<p>${text("alerts.over", { when: new Date(one.over_at) })}</p>`}
      <vilicus-alert-parts .about=${one.subject}></vilicus-alert-parts>
      <p>${text(words.toDo)}</p>
      ${lead === undefined ? nothing : html`<p><a href=${lead.path} @click=${this.follow}>${text(lead.title)}</a></p>`}
      ${one.is_seen
        ? nothing
        : html`<button
            type="button"
            class="other"
            ?disabled=${this.isTrying}
            aria-describedby="alert-${one.id}"
            @click=${() => this.mark([one])}
          >
            ${text("alerts.mark")}
          </button>`}
    </li>`;
  }

  /** What there is now, beside the alerts of a way in that is new. */
  private waysIn({ passkeys, devices }: AlertList): TemplateResult {
    return html`
      <h2>${text("alerts.own")}</h2>
      <p>${text("alerts.passkeys", { count: Number(passkeys) })}</p>
      <p>${text("alerts.devices", { count: Number(devices) })}</p>
      <p class="quiet">${text("alerts.own.explanation")}</p>
    `;
  }
}
customElements.define("vilicus-alerts", Alerts);

/** How many alerts are new, on every page of somebody who is signed in. It leads to them. */
class AlertCount extends Component {
  static override properties = {
    account: { attribute: false },
    follow: { attribute: false },
    unseen: { state: true },
    isUnread: { state: true },
  };

  static override styles = css`
    a {
      display: inline-flex;
      align-items: center;
      min-height: 2.75rem;
      color: var(--ink);
      overflow-wrap: anywhere;
    }
    a.new {
      color: var(--accent-text);
      font-weight: 600;
    }
    a:focus-visible {
      outline: 0.1875rem solid var(--focus);
      outline-offset: 0.1875rem;
    }
  `;

  /** Whose alerts are counted. */
  declare account: string | undefined;
  declare follow: ((click: MouseEvent) => void) | undefined;
  /** `null` while it is not known: the link is there all the same. */
  declare private unseen: UnseenAlerts | null;
  /** It could not be read, and nothing is known of it: that is not the same as none. */
  declare private isUnread: boolean;
  private stopListening: (() => void) | undefined;
  private gone = new AbortController();
  private asked = 0;

  constructor() {
    super();
    this.account = undefined;
    this.follow = undefined;
    this.unseen = null;
    this.isUnread = false;
  }

  protected override willUpdate(changed: PropertyValues<this>): void {
    if (changed.get("account") !== undefined) {
      this.unseen = null;
      this.isUnread = false;
      void this.readIt();
    }
  }

  override connectedCallback(): void {
    super.connectedCallback();
    this.gone = new AbortController();
    this.stopListening = whenChanged(({ everything }) => {
      if (everything) {
        void this.readIt();
      }
    });
    void this.readIt();
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    this.stopListening?.();
    this.gone.abort();
  }

  /** Where no answer comes, what is on the screen stays: the next notice has it read again. */
  private async readIt(): Promise<void> {
    this.asked += 1;
    const { asked } = this;
    const outcome = await readAgain(this.gone.signal, routes.unseenAlerts, isUnseenAlerts);
    if (asked !== this.asked || !this.isConnected) {
      return;
    }
    if (outcome.kind === "answered") {
      this.unseen = outcome.answer;
    }
    this.isUnread = this.unseen === null;
  }

  private words(all: number): TemplateResult {
    if (this.isUnread) {
      return html`${text("alerts.unread")}`;
    }
    if (all === 0) {
      return html`${text("alerts.list.title")}`;
    }
    return Number(this.unseen?.security) === 0
      ? html`${text("alerts.unseen", { all })}`
      : html`${text("alerts.unseen.security", { all })}`;
  }

  protected override render(): TemplateResult {
    const all = Number(this.unseen?.all ?? 0);
    return html`<span role="status"
      ><a href="/alerts" class=${all > 0 ? "new" : ""} @click=${this.follow}>${this.words(all)}</a></span
    >`;
  }
}
customElements.define("vilicus-alert-count", AlertCount);
