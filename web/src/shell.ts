import { css, html, nothing, type TemplateResult } from "lit";

import logoDark from "../../doc/assets/logo-dark.svg";
import logo from "../../doc/assets/logo.svg";
import { type Changed, routes, type SessionState } from "./api/client-api.generated.ts";
import {
  change,
  isInstanceState,
  isLogoutScope,
  isSessionState,
  isSetupState,
  type Outcome,
  read,
  readAgain,
} from "./api/request.ts";
import { followChanges, whenChanged } from "./changes.ts";
import "./clock-notice.ts";
import "./account-notice.ts";
import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import "./devices.ts";
import { AGAIN_MS, asking, type InstanceView, notSetUp, SILENCE_MS, viewOf } from "./instance.ts";
import { type Page, pageAt, type pages } from "./pages.ts";
import { forgetMember, memberIsEnrolled, type OwnDevices, type Owner, ownDevices, ownSession } from "./device.ts";
import "./enroll.ts";
import "./enroll-from-host.ts";
import "./enroll-passphrase.ts";
import { proveSession, signIn } from "./passkey.ts";
import { newMember, otherDestination, proofView, replaceCode, sessionView, signedOut, signInView, triesUsed, unproven } from "./session.ts";
import { administratorBack, administratorMade, firstSignInView, named, otherName, setupView } from "./setup.ts";
import "./additions.ts";
import "./admin-recovery.ts";
import "./alerts.ts";
import "./audit-log.ts";
import "./audit-sink.ts";
import type { KillSwitchNotice } from "./kill-switch.ts";
import "./kill-switch.ts";
import "./member-list.ts";
import "./pair.ts";
import "./reenroll.ts";
import "./passkey-check.ts";
import "./private-destinations.ts";
import type { OwnAccount } from "./profile.ts";
import "./profile.ts";
import "./replace-code.ts";
import "./setup-admin.ts";
import "./setup-check.ts";
import "./setup-code.ts";
import "./setup-destination.ts";
import "./setup-name.ts";
import "./setup-secret.ts";
import type { Told } from "./stop-everything.ts";
import "./stop-everything.ts";
import { setLanguage } from "./set-language.ts";
import { type TextKey, text } from "./text.ts";
import "./time-left.ts";
import "./unlock.ts";
import "./unlocked.ts";
import { leftUntil } from "./window.ts";

/** What the button says for each thing a member can do. */
const OFFERS = { sign_out: "action.sign_out", prove: "action.prove" } as const;

/** What the page shows of somebody who is signed in and has nothing to finish: it follows what changes. */
const FOLLOWING: ReadonlyArray<InstanceView["offer"]> = [
  "unlock", "unlocked", "finished", "administers", "destination_again",
];

/** Where the kill switch is offered: to whoever is signed in, also while their session waits for a passkey. */
const STOPPING: ReadonlyArray<InstanceView["offer"]> = [
  "unlock", "unlocked", "finished", "administers", "destination_again", "prove",
];

/** The accounts a browser may have, the one it signs in with first. */
const OWNERS = ["member", "administrator"] as const satisfies ReadonlyArray<Owner>;

const SIGN_IN = { member: "action.sign_in", administrator: "action.administer" } as const satisfies Record<Owner, TextKey>;

/** Those this browser has a key for. As long as nobody said that its member is enrolled, the administration is first. */
function ownersOf({ administrator, member }: OwnDevices): ReadonlyArray<Owner> {
  if (administrator !== undefined && member?.isUnsettled) {
    return ["administrator", "member"];
  }
  return OWNERS.filter((owner) => (owner === "member" ? member : administrator) !== undefined);
}

/** The titles of the pages of the instance admin, each of which is an element that shows it whole. */
const ADMIN_PAGES = { members: "members.title", private_destinations: "private.title", audit_sink: "sink.title" } as const;

/** The frame every page is shown in, and what it shows while nobody is signed in. */
class Shell extends Component {
  static override properties = {
    page: { state: true },
    instance: { state: true },
    isTrying: { state: true },
    isSigning: { state: true },
    isSilent: { state: true },
    owners: { state: true },
    windowEnd: { state: true },
    isLockedHere: { state: true },
    isChanging: { state: true },
    told: { state: true },
    isOvertaken: { state: true },
  };

  static override styles = [
    controls,
    css`
      :host {
        display: flex;
        flex-direction: column;
        min-height: 100dvh;
      }
      .leaving {
        margin-top: 2.5rem;
      }
      header {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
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
      header vilicus-alert-count {
        margin-inline: var(--margin);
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
      .number {
        font: 600 2.5rem / 1.3 ui-monospace, monospace;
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
  /** The accounts this browser has a key for. */
  declare private owners: ReadonlyArray<Owner>;
  /** This browser does not know that its member was enrolled in the end. */
  private isUnsettled = false;
  /**
   * When the data of the member locks by itself. `null` when it may be unlocked and the page cannot know, since the
   * session waits for a passkey, and `undefined` when it is locked or nobody is signed in.
   */
  declare private windowEnd: number | null | undefined;
  /** The member locked it on this page, and the session that waits for a passkey told nothing since. */
  declare private isLockedHere: boolean;
  /** The member sets another end to it. */
  declare private isChanging: boolean;
  /** What the notice of the kill switch heard last, as long as it is there. */
  declare private told: Told | undefined;
  /** A lock came before what the member asked for last. The form that says so may be another one than they used. */
  declare private isOvertaken: boolean;
  /** How often the member began to sign in or out, or to show who they are, or opened the setup. */
  private signings = 0;
  /** Counts the views that were to be shown: one that comes late is not. */
  private views = 0;
  /** Root did not confirm yet that the administrator is the operator. */
  private isUnconfirmed = false;
  private isAsking = false;
  private next: number | undefined;
  private stopListening: (() => void) | undefined;
  private gone = new AbortController();
  /** Ends what the page reads by itself once it is one that has nothing of the instance. */
  private elsewhere = new AbortController();

  constructor() {
    super();
    this.page = pageAt(location.pathname);
    this.instance = asking;
    this.isTrying = false;
    this.isSigning = false;
    this.owners = [];
    this.windowEnd = undefined;
    this.isLockedHere = false;
    this.isChanging = false;
    this.told = undefined;
    this.isOvertaken = false;
    this.isSilent = this.isOfInstance && performance.now() <= SILENCE_MS;
  }

  /** What was said of the kill switch goes with the notice that heard it. */
  protected override willUpdate(): void {
    if (!this.isSignedIn) {
      this.told = undefined;
    }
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

  /** Whether the page has something of the instance, which is asked nothing for another one. */
  private get isOfInstance(): boolean {
    return !["admin_recovery", "enroll_from_host", "pair", "reenroll", "check", "not_found"].includes(this.page);
  }

  /** Asks for the state of the instance if somebody looks at it, and it is not known or may be over. */
  private look(isByItself: boolean): void {
    const { again } = this.instance;
    const isOpen = this.instance === asking || again === "by_itself" || again === "when_seen";
    if (!isOpen || this.isSigning || document.hidden) {
      return;
    }
    if (this.isOfInstance) {
      void this.ask(isByItself);
    } else if (this.page === "not_found" && !isByItself) {
      void this.askWhatIsUnlocked();
    }
  }

  /** The page that is not there shows of all this only what is unlocked: a member alone has something that may be. */
  private async askWhatIsUnlocked(): Promise<void> {
    const session = await ownSession();
    if (session?.owner === "member" && this.page === "not_found" && this.isConnected) {
      await this.ask(false);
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
    const view = await this.viewNow(isByItself);
    // What the member did meanwhile says more than an answer from before it.
    if (signings === this.signings && !this.wouldInterrupt(view)) {
      await this.present(view);
    }
    this.endSilence();
    this.isAsking = false;
    if (this.instance.again === "by_itself" && this.isConnected && this.isOfInstance) {
      this.next = setTimeout(this.wakeByItself, AGAIN_MS);
    }
    if (this.isTrying) {
      this.isTrying = false;
      await this.updateComplete;
      // The button may be gone, and the focus with it.
      if (!this.shadowRoot?.activeElement) {
        await this.focusTitle();
      }
    }
  }

  /**
   * Whether `view` would take a change of the account from the screen, with what is typed or half on paper, although nobody
   * said that it is over: Vilicus is away for a moment, or asks for a passkey. What the member does next is told either.
   */
  private wouldInterrupt({ again, offer }: InstanceView): boolean {
    const isUnderWay = this.renderRoot.querySelector<OwnAccount>("vilicus-profile")?.isUnderWay === true;
    return isUnderWay && (again !== "when_seen" || offer === "prove");
  }

  /**
   * What there is to show: of the instance, or once it is known, of the setup or of the session. Nothing but a session
   * has a time that a request of the page itself must not prolong.
   */
  private async viewNow(isByItself: boolean): Promise<InstanceView> {
    const instance = await read(routes.instance, isInstanceState);
    if (instance.kind === "answered") {
      this.isUnconfirmed = instance.answer.is_unconfirmed === true;
    }
    const view = viewOf(instance);
    if (view === notSetUp) {
      const setup = setupView(await read(routes.setup, isSetupState));
      const isSilent = instance.kind === "answered" && instance.answer.is_proxy_silent === true;
      return isSilent ? { ...setup, advice: "setup.proxy_silent" } : setup;
    }
    return view ?? sessionView(await (isByItself ? this.readSessionAgain() : read(routes.session, isSessionState)));
  }

  /**
   * The session may have ended, in another tab for example, and what is unlocked may be locked. When nothing says so,
   * the page stays as it is: a Gateway that is away for a moment takes nothing from the screen.
   */
  private readonly lookAgain = async ({ everything, records }: Changed): Promise<void> => {
    const { own } = this.instance;
    const isOwn = own !== undefined && records.some(({ id }) => id === own);
    if (!(everything || isOwn) || this.isSigning) {
      return;
    }
    const { signings } = this;
    const signal = AbortSignal.any([this.gone.signal, this.elsewhere.signal]);
    const view = sessionView(await readAgain(signal, routes.session, isSessionState));
    if (signings === this.signings && view.again === "when_seen" && !this.wouldInterrupt(view)) {
      await this.present(view);
    }
  };

  private readSessionAgain(): Promise<Outcome<SessionState>> {
    return readAgain(this.gone.signal, routes.session, isSessionState);
  }

  /** What is unlocked is over, or may be, as far as the page knows. The same for an enrollment, which stays when it is not. */
  private readonly timeIsOver = (): void => {
    void this.lookAgain({ everything: true, records: [] });
  };

  /** It is locked. What the page shows else is read, unless the session waits for a passkey and tells nothing. */
  private readonly hasLocked = (): void => {
    this.isLockedHere = true;
    this.windowEnd = this.instance.offer === "prove" ? null : undefined;
    this.timeIsOver();
  };

  private readonly hearStopped = async (told: Told): Promise<void> => {
    const button = this.renderRoot.querySelector("vilicus-stop-everything");
    const isAtButton = button !== null && this.shadowRoot?.activeElement === button;
    this.told = told;
    if (told.isStopped && isAtButton) {
      // What had the focus gives place to the notice.
      await this.updateComplete;
      await this.renderRoot.querySelector<KillSwitchNotice>("vilicus-kill-switch-notice")?.focusTitle();
    }
  };

  /** Everything was stopped here, and what the member unlocked is locked with it. */
  private readonly hasStopped = (): void => {
    if (this.windowEnd !== undefined) {
      this.hasLocked();
    }
  };

  /** What was asked for is refused, as the member was locked meanwhile. */
  private readonly wasOvertaken = (): void => {
    this.isOvertaken = true;
    this.timeIsOver();
  };

  private readonly changeEnd = async (): Promise<void> => {
    this.isChanging = !this.isChanging;
    await this.updateComplete;
    this.renderRoot.querySelector("h2")?.focus();
  };

  /**
   * It is unlocked, or has another end: the answer says all that there is to show. It may be older than a lock from
   * another browser that the page heard of before it, so the page looks once more.
   */
  private readonly hasUnlocked = async (answer: SessionState): Promise<void> => {
    this.isChanging = false;
    await this.showSetup(async () => sessionView({ kind: "answered", answer }));
    this.timeIsOver();
  };

  private readonly passkeyIsDue = (): Promise<void> => this.showSetup(async () => unproven);

  private readonly triesAreUsed = (): Promise<void> => this.showSetup(async () => triesUsed);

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
    await this.present(await act());
    this.isSigning = false;
    if (this.instance.again === "by_itself" && this.isConnected) {
      this.next = setTimeout(this.wakeByItself, AGAIN_MS);
    }
    await this.updateComplete;
    await this.focusTitle();
  }

  /** Shows `view`, in the language it is told in, and nothing of it before that. */
  private async present(view: InstanceView): Promise<void> {
    this.views += 1;
    const { views } = this;
    if (view.offer === "sign_in") {
      const own = await ownDevices();
      this.owners = own.kind === "read" ? ownersOf(own.devices) : [];
      this.isUnsettled = own.kind === "read" && own.devices.member?.isUnsettled === true;
    }
    if (view.offer === "unlock" || view.offer === "unlocked") {
      await memberIsEnrolled();
    }
    if (view.offer === "finished") {
      // There is no member yet, so a key for one is of somebody who was not enrolled in the end.
      await forgetMember();
    }
    const isUnproven = view.offer === "prove";
    const isOfMember = isUnproven && (await ownSession())?.owner === "member";
    // The browser took its time, and the member went on to something else.
    if (views !== this.views) {
      return;
    }
    if (isUnproven) {
      this.windowEnd = isOfMember ? this.endStillKnown() : undefined;
    } else {
      this.windowEnd = view.unlockedUntil?.getTime();
      this.isLockedHere = false;
    }
    // Why the passkey is due was said already.
    if (view === unproven && this.instance.offer === "prove") {
      return;
    }
    if (view.offer !== "unlocked") {
      this.isChanging = false;
    }
    if (view.offer !== "unlock") {
      this.isOvertaken = false;
    }
    if (view.language !== undefined) {
      setLanguage(view.language === "of_browser" ? undefined : view.language);
    }
    this.instance = view;
  }

  /**
   * What is known of the end once the session waits for a passkey, and tells nothing any more. The end that was told is
   * good until it comes: another browser may have set a later one, or unlocked what was locked.
   */
  private endStillKnown(): number | null {
    const { windowEnd } = this;
    return typeof windowEnd === "number" && leftUntil(windowEnd, Date.now()) !== null ? windowEnd : null;
  }

  private signInAs(owner: Owner): Promise<void> {
    const viewOfIt = this.isUnconfirmed ? firstSignInView : signInView;
    return this.runSigning(async () => {
      const view = viewOfIt(await signIn(owner));
      // The other account may be known all the same.
      const isOneOfTwo = view.offer === undefined && this.owners.length === OWNERS.length;
      return isOneOfTwo ? { ...view, offer: "sign_in" } : view;
    });
  }

  private readonly signInFirst = (): Promise<void> => this.signInAs(this.owners[0] ?? "member");

  private readonly signInOther = (): Promise<void> => this.signInAs(this.owners[1] ?? "administrator");

  private readonly prove = (): Promise<void> => this.runSigning(async () => proofView(await proveSession()));

  private readonly signOut = (): Promise<void> =>
    this.runSigning(async () => {
      const ended = await change(routes.logout, { kind: "this_session" }, isLogoutScope);
      return ended.kind === "answered" ? signedOut : sessionView(ended);
    });

  /** A step of the setup is done: the setup says which one is next. */
  private readonly setupWentOn = (): Promise<void> =>
    this.showSetup(async () => setupView(await read(routes.setup, isSetupState)));

  private readonly renameSetup = (): Promise<void> => this.showSetup(async () => otherName);

  /** The instance has its name, and the page at the address may be gone already: nothing is asked of it. */
  private readonly setupMoved = (): Promise<void> => {
    const { chosen } = this.instance;
    return this.showSetup(async () => (chosen ? named(chosen.name) : this.instance));
  };

  private readonly administratorIsMade = (): Promise<void> => this.showSetup(async () => administratorMade);

  /** The page of the recovery is done, and what comes next is that of the instance. */
  private readonly administratorIsBack = (): Promise<void> => {
    history.pushState(null, "", "/");
    this.page = "home";
    return this.showSetup(async () => administratorBack);
  };

  /**
   * The passkey of a new member is made, this browser is paired, or it is no more: what comes next, the instance says.
   */
  private readonly startAgain = (): void => {
    history.pushState(null, "", "/");
    this.page = "home";
    // What was asked before says what is no longer so, and a question that is under way would be the last one.
    void this.runSigning(() => this.viewNow(false));
  };

  private readonly replaceCode = (): Promise<void> => this.showSetup(async () => replaceCode);

  private readonly changeDestination = (): Promise<void> => this.showSetup(async () => otherDestination);

  private readonly enroll = (): Promise<void> => this.showSetup(async () => newMember);

  private async showSetup(next: () => Promise<InstanceView>): Promise<void> {
    this.signings += 1;
    await this.present(await next());
    await this.updateComplete;
    await this.focusTitle();
  }

  private readonly runOffer = (): Promise<void> => {
    switch (this.instance.offer) {
      case "sign_out":
        return this.signOut();
      case "prove":
        return this.prove();
      default:
        return this.signInFirst();
    }
  };

  /** Shows the page of the address. As after a load, a reader starts at its title, not where the link was. */
  private readonly arrive = async (): Promise<void> => {
    this.page = pageAt(location.pathname);
    if (!this.isOfInstance) {
      // What waits for its turn behind other requests would be asked from here.
      this.elsewhere.abort();
      this.elsewhere = new AbortController();
    }
    this.endSilence();
    this.wake();
    await this.updateComplete;
    await this.focusTitle();
  };

  private async focusTitle(): Promise<void> {
    const pages =
      "vilicus-member-list, vilicus-private-destinations, vilicus-audit-sink, vilicus-audit-log, vilicus-additions, vilicus-alerts, vilicus-profile, vilicus-devices";
    const page = this.renderRoot.querySelector<Component>(pages);
    await page?.updateComplete;
    (page ?? this).renderRoot.querySelector("h1")?.focus();
  }

  /**
   * What the page of the address is for who is there: that of the instance admin once the setup is done, and that of a
   * member. It is none for the other of the two, and for anybody else what the home page says, until it says who they are.
   */
  private get shown(): Page {
    if (this.page === "devices") {
      return this.isAdmin ? "not_found" : this.isOfMember ? this.page : "home";
    }
    if (this.page === "profile") {
      return this.isSignedIn ? "profile" : "home";
    }
    if (this.page === "alerts") {
      return this.isAdmin || this.isOfMember ? "alerts" : "home";
    }
    const isOfAdmin = Object.hasOwn(ADMIN_PAGES, this.page);
    // The audit log is there for both.
    const isOfMember = this.page === "additions" || (this.page === "audit_log" && !this.isAdmin);
    if ((isOfAdmin && this.isOfMember) || (isOfMember && this.isAdmin)) {
      return "not_found";
    }
    return (isOfAdmin && !this.isAdmin) || (isOfMember && !this.isOfMember) ? "home" : this.page;
  }

  /** Whether it is the instance admin who is there, with the setup done. */
  private get isAdmin(): boolean {
    const { offer } = this.instance;
    return (
      offer === "finished" ||
      offer === "administers" ||
      offer === "destination_again" ||
      offer === "change_destination" ||
      offer === "replace_code"
    );
  }

  /**
   * Whether the pages of a member are there, of whom an adult has to see that the clock of the server is in doubt. Those
   * of an enrollment are not: nobody is a member there who could confirm anything, and its session asks for nothing else.
   * Whoever finished it sees the notice on the next page.
   */
  private get isSignedIn(): boolean {
    return this.isOfInstance && (this.isAdmin || this.isOfMember);
  }

  /**
   * Whether the page says how many alerts there are: on every one of somebody who is signed in, also on the one that is
   * not there, which knows of them what is unlocked.
   */
  private get hasAlerts(): boolean {
    return this.isSignedIn || (this.page === "not_found" && this.isOfMember);
  }

  /** Whose session it is. The administrator is no member. */
  private get account(): string {
    return this.instance.own ?? "administrator";
  }

  /** Whether the page knows of a member what is unlocked. */
  private get isOfMember(): boolean {
    const { offer } = this.instance;
    return offer === "unlock" || offer === "unlocked";
  }

  private get titleKey(): TextKey {
    switch (this.shown) {
      case "home":
        return this.instance.title;
      case "admin_recovery":
        return "recovery.title";
      case "enroll_from_host":
        return "enroll_host.title";
      case "pair":
        return "pair.title";
      case "reenroll":
        return "reenroll.title";
      case "check":
        return "check.title";
      case "profile":
        return "profile.title";
      case "not_found":
        return "page.not_found";
      case "additions":
        return "additions.title";
      case "alerts":
        return "alerts.list.title";
      case "audit_log":
        return "audit.title";
      case "devices":
        return "devices.title";
      default:
        return ADMIN_PAGES[this.shown];
    }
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

  private readonly goToProfile = (): void => {
    history.pushState(null, "", "/profile");
    void this.arrive();
  };

  /** What the Core said of the session as the language changed. Whoever chose it stays at their choice. */
  private readonly hasTold = async (answer: SessionState): Promise<void> => {
    this.signings += 1;
    await this.present(sessionView({ kind: "answered", answer }));
  };

  protected override updated(): void {
    const { offer } = this.instance;
    const isFollowing = this.isOfInstance ? FOLLOWING.includes(offer) : this.page === "not_found" && this.isOfMember;
    followChanges(this.isConnected && isFollowing);
    document.title = this.isSilent ? text("name") : text("page.title", { page: text(this.titleKey) });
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
        ${this.hasAlerts ? html`<vilicus-alert-count .account=${this.account} .follow=${this.follow}></vilicus-alert-count>` : nothing}
      </header>
      ${this.windowEnd === undefined
        ? nothing
        : html`<vilicus-unlocked
            .windowEnd=${this.windowEnd}
            .isLockedHere=${this.isLockedHere}
            @locked=${this.hasLocked}
            @over=${this.timeIsOver}
          ></vilicus-unlocked>`}
      <main>
        ${this.isSignedIn
          ? html`<vilicus-kill-switch-notice
                .isAdmin=${this.isAdmin}
                .whenTold=${this.hearStopped}
              ></vilicus-kill-switch-notice>
              <vilicus-clock-notice .isAdmin=${this.isAdmin}></vilicus-clock-notice>`
          : nothing}
        ${this.isOfMember && (this.isOfInstance || this.page === "not_found") && this.shown !== "additions"
          ? html`<vilicus-additions-notice .member=${this.instance.own} @click=${this.follow}></vilicus-additions-notice>`
          : nothing}
        ${this.isSignedIn && this.shown !== "profile"
          ? html`<vilicus-account-notice
              .notices=${this.instance.notices ?? []}
              .isAdmin=${this.isAdmin}
              @going=${this.goToProfile}
            ></vilicus-account-notice>`
          : nothing}
        ${this.pageShown()}
      </main>
    `;
  }

  /** It says nothing of the instance, which is asked nothing before somebody brings a token. */
  private recovery(): TemplateResult {
    return html`
      <h1 tabindex="-1">${text("recovery.title")}</h1>
      <p>${text("recovery.explanation")}</p>
      <vilicus-admin-recovery @made=${this.administratorIsBack}></vilicus-admin-recovery>
    `;
  }

  /** Nor does this one, for the same reason. */
  private enrollingFromHost(): TemplateResult {
    return html`
      <h1 tabindex="-1">${text("enroll_host.title")}</h1>
      <p>${text("enroll_host.explanation")}</p>
      <vilicus-enroll-from-host @made=${this.startAgain}></vilicus-enroll-from-host>
    `;
  }

  /** Nor this one: whether a pairing is under way is not said either. */
  private pairing(): TemplateResult {
    return html`
      <h1 tabindex="-1">${text("pair.title")}</h1>
      <p>${text("pair.explanation")}</p>
      <vilicus-pair @made=${this.startAgain}></vilicus-pair>
    `;
  }

  /** Nor this one. */
  private comingBack(): TemplateResult {
    return html`
      <h1 tabindex="-1">${text("reenroll.title")}</h1>
      <p>${text("reenroll.explanation")}</p>
      <vilicus-reenroll @made=${this.startAgain}></vilicus-reenroll>
    `;
  }

  /** It asks nothing before the operator uses their passkey, and says nothing of whether the command runs. */
  private checking(): TemplateResult {
    return html`
      <h1 tabindex="-1">${text("check.title")}</h1>
      <p>${text("check.explanation")}</p>
      <vilicus-passkey-check></vilicus-passkey-check>
    `;
  }

  private pageShown(): TemplateResult {
    switch (this.shown) {
      case "home":
        return this.home();
      case "admin_recovery":
        return this.recovery();
      case "enroll_from_host":
        return this.enrollingFromHost();
      case "pair":
        return this.pairing();
      case "reenroll":
        return this.comingBack();
      case "check":
        return this.checking();
      case "not_found":
        return this.notFound();
      case "profile":
        return html`
          <vilicus-profile
            .member=${this.instance.member}
            .own=${this.instance.own}
            .whenTold=${this.hasTold}
            .follow=${this.follow}
            @changed=${this.timeIsOver}
            @unproven=${this.passkeyIsDue}
            @exhausted=${this.triesAreUsed}
            @over=${this.timeIsOver}
          ></vilicus-profile>
          <p>${this.linkTo("/", "not_found.home")}</p>
        `;
      case "members":
        return html`
          <vilicus-member-list></vilicus-member-list>
          ${this.stopping()}
          <p>${this.linkTo("/", "not_found.home")}</p>
        `;
      case "private_destinations":
        return html`
          <vilicus-private-destinations></vilicus-private-destinations>
          <p>${this.linkTo("/", "not_found.home")}</p>
        `;
      case "alerts":
        return html`
          <vilicus-alerts .account=${this.account} .isAdmin=${this.isAdmin} .follow=${this.follow}></vilicus-alerts>
          <p>${this.linkTo("/", "not_found.home")}</p>
        `;
      case "audit_sink":
        return html`
          <vilicus-audit-sink></vilicus-audit-sink>
          <p>${this.linkTo("/", "not_found.home")}</p>
        `;
      case "additions":
        return html`
          <vilicus-additions .member=${this.instance.own}></vilicus-additions>
          <p>${this.linkTo("/", "not_found.home")}</p>
        `;
      case "audit_log":
        return this.auditLog();
      case "devices":
        return html`
          <vilicus-devices @removed=${this.startAgain} @unproven=${this.passkeyIsDue} @over=${this.timeIsOver}></vilicus-devices>
          <p>${this.linkTo("/", "not_found.home")}</p>
        `;
    }
  }

  /** What a member did is locked with their data, and leaves the page with it. */
  private auditLog(): TemplateResult {
    return html`
      ${this.instance.offer === "unlock"
        ? html`<h1 tabindex="-1">${text("audit.title")}</h1><p>${text("audit.locked")}</p>`
        : html`<vilicus-audit-log .member=${this.instance.own}></vilicus-audit-log>`}
      <p>${this.linkTo("/", "not_found.home")}</p>
    `;
  }

  private linkTo(path: keyof typeof pages, words: TextKey): TemplateResult {
    return html`<a href=${path} @click=${this.follow}>${text(words)}</a>`;
  }

  private home(): TemplateResult {
    // What comes into a region that is there already is read out.
    if (this.isSilent) {
      return html`<div role="status"></div>`;
    }
    const { title, explanation, again, offer, proofMinutes, number, advice, unlockedUntil, overAt } = this.instance;
    return html`
      <div role="status">
        <h1 tabindex="-1">${text(title)}</h1>
        <p>${text(explanation)}</p>
        ${number === undefined ? nothing : html`<p class="number">${text("setup.number.words", { number })}</p>`}
        ${unlockedUntil === undefined ? nothing : html`<p>${text("member.unlocked.until", { until: unlockedUntil })}</p>`}
        ${advice === undefined ? nothing : html`<p>${text(advice)}</p>`}
        ${this.instance.warning === undefined ? nothing : html`<p>${text(this.instance.warning)}</p>`}
        ${proofMinutes === undefined
          ? nothing
          : html`<p class="quiet">${proofMinutes % 60 === 0
              ? text("session.proof_every.hours", { hours: proofMinutes / 60 })
              : text("session.proof_every", { minutes: proofMinutes })}</p>`}
        ${this.isSigning || this.isTrying || again === "by_itself" ? this.following() : nothing}
      </div>
      ${offer !== undefined && STOPPING.includes(offer) ? this.stopping() : nothing}
      ${overAt === undefined ? nothing : html`<vilicus-time-left .overAt=${overAt} @over=${this.timeIsOver}></vilicus-time-left>`}
      ${offer ? this.offered(offer) : nothing}
      ${again === "never" || again === "when_seen"
        ? nothing
        : html`<button type="button" @click=${this.tryAgain}>
            ${text("action.again")}
          </button>`}
    `;
  }

  private stopping(): TemplateResult {
    return html`<vilicus-stop-everything
      .told=${this.isSignedIn ? this.told : undefined}
      @locked=${this.hasStopped}
    ></vilicus-stop-everything>`;
  }

  private linksOfAdmin(): TemplateResult {
    return html`
      <ul>
        <li>${this.linkTo("/profile", "profile.title")}</li>
        <li>${this.linkTo("/members", ADMIN_PAGES.members)}</li>
        <li>${this.linkTo("/private-destinations", ADMIN_PAGES.private_destinations)}</li>
        <li>${this.linkTo("/audit-sink", ADMIN_PAGES.audit_sink)}</li>
        <li>${this.linkTo("/audit-log", "audit.title")}</li>
      </ul>
    `;
  }

  private offered(offer: NonNullable<InstanceView["offer"]>): TemplateResult {
    const { chosen, host } = this.instance;
    switch (offer) {
      case "setup_code":
        return html`<vilicus-setup-code @opened=${this.setupWentOn}></vilicus-setup-code>`;
      case "setup_name":
        return html`<vilicus-setup-name @chosen=${this.setupWentOn}></vilicus-setup-name>`;
      case "setup_check":
        return html`<vilicus-setup-check
          .chosen=${chosen}
          @renaming=${this.renameSetup}
          @named=${this.setupMoved}
        ></vilicus-setup-check>`;
      case "setup_moved":
        return this.moved(host ?? "");
      case "setup_admin":
        return html`<vilicus-setup-admin @made=${this.administratorIsMade}></vilicus-setup-admin>`;
      case "setup_made":
        return this.made();
      case "setup_server":
        return this.atServer();
      case "setup_secret":
        return html`<vilicus-setup-secret @kept=${this.tryAgain}></vilicus-setup-secret>`;
      case "enroll":
        return html`
          <vilicus-enroll @made=${this.tryAgain}></vilicus-enroll>
          <button type="button" class="other" @click=${this.tryAgain}>${text("enroll.not_now")}</button>
        `;
      case "enroll_passphrase":
        return html`<vilicus-enroll-passphrase @kept=${this.tryAgain}></vilicus-enroll-passphrase>${this.leave()}`;
      case "enroll_secret":
        return html`
          <vilicus-setup-secret .member=${this.instance.member?.name} @kept=${this.tryAgain}></vilicus-setup-secret>
          ${this.leave()}
        `;
      case "enroll_destination":
        return html`
          <vilicus-setup-destination
            .isEnrolling=${true}
            .offered=${this.instance.server}
            @kept=${this.tryAgain}
          ></vilicus-setup-destination>
          ${this.leave()}
        `;
      case "sign_in":
        return this.signingIn();
      case "setup_destination":
        return html`
          <vilicus-setup-destination @kept=${this.tryAgain}></vilicus-setup-destination>
          <button type="button" class="other" @click=${this.signOut}>${text("action.sign_out")}</button>
        `;
      case "destination_again":
        return html`
          <vilicus-setup-destination .isAgain=${true} @kept=${this.tryAgain}></vilicus-setup-destination>
          <h2>${text("setup.destination_again.else")}</h2>
          ${this.linksOfAdmin()}
          <button type="button" class="other" @click=${this.replaceCode}>${text("replace.open")}</button>
          <button type="button" class="other" @click=${this.signOut}>${text("action.sign_out")}</button>
        `;
      case "change_destination":
        return html`
          <vilicus-setup-destination @kept=${this.tryAgain}></vilicus-setup-destination>
          <button type="button" class="other" @click=${this.tryAgain}>${text("alerts.keep")}</button>
        `;
      case "replace_code":
        return html`
          <vilicus-replace-code @kept=${this.tryAgain}></vilicus-replace-code>
          <button type="button" class="other" @click=${this.tryAgain}>${text("replace.keep")}</button>
        `;
      case "finished":
        return html`
          <button type="button" @click=${this.enroll}>${text("enroll.start")}</button>
          ${this.administering()}
        `;
      case "administers":
        return this.administering();
      case "unlock":
        return html`${this.unlocking(false)}<p>${this.linkTo("/profile", "profile.title")}</p>${this.leavingSession()}`;
      case "unlocked":
        return html`
          ${this.isChanging ? html`<h2 tabindex="-1">${text("unlock.another")}</h2>${this.unlocking(true)}` : nothing}
          <button type="button" class=${this.isChanging ? "other" : ""} @click=${this.changeEnd}>
            ${this.isChanging ? text("unlock.keep") : text("unlock.another")}
          </button>
          <p>${this.linkTo("/profile", "profile.title")}</p>
          <p>${this.linkTo("/audit-log", "audit.title")}</p>
          <p class="quiet leaving">${text("unlock.sign_out")}</p>
          ${this.leavingSession()}
        `;
      default:
        return html`<button type="button" @click=${this.runOffer}>${text(OFFERS[offer])}</button>`;
    }
  }

  /** The page is that of a member. Whoever set the instance up in this browser finds its administration beside it. */
  private signingIn(): TemplateResult {
    const [first, other] = this.owners;
    if (first === undefined || other === undefined) {
      return html`${this.isUnsettled ? html`<p>${text("sign_in.unsettled_alone")}</p>` : ""}<button type="button" @click=${this.signInFirst}>${text("action.sign_in")}</button>`;
    }
    return html`
      ${first === "administrator"
        ? html`<p>${text("sign_in.unsettled")}</p>`
        : html`<p class="quiet">${text("sign_in.two")}</p>`}
      <button type="button" @click=${this.signInFirst}>${text(SIGN_IN[first])}</button>
      <button type="button" class="other" @click=${this.signInOther}>${text(SIGN_IN[other])}</button>
    `;
  }

  private unlocking(isUnlocked: boolean): TemplateResult {
    return html`<vilicus-unlock
      .proposed=${this.instance.member?.window_minutes}
      .isUnlocked=${isUnlocked}
      .isOvertaken=${this.isOvertaken}
      .whenUnlocked=${this.hasUnlocked}
      @unproven=${this.passkeyIsDue}
      @exhausted=${this.triesAreUsed}
      @overtaken=${this.wasOvertaken}
    ></vilicus-unlock>`;
  }

  private leavingSession(): TemplateResult {
    return html`
      <p>${this.linkTo("/additions", "additions.title")}</p>
      <button type="button" class="other" @click=${this.signOut}>${text("action.sign_out")}</button>
    `;
  }

  /** What the administrator can do besides. */
  private administering(): TemplateResult {
    return html`
      ${this.linksOfAdmin()}
      <p>${text("alerts.lost_phone")}</p>
      <button type="button" class="other" @click=${this.changeDestination}>${text("alerts.change")}</button>
      <button type="button" class="other" @click=${this.replaceCode}>${text("replace.open")}</button>
      <button type="button" class="other" @click=${this.signOut}>${text("action.sign_out")}</button>
    `;
  }

  /** The end of an enrollment that is not finished. */
  private leave(): TemplateResult {
    return html`
      <p class="quiet leaving">${text("enroll.leave.explanation")}</p>
      <button type="button" class="other" @click=${this.signOut}>${text("enroll.leave")}</button>
    `;
  }

  /** Where the setup goes on, and what is needed there. */
  private moved(host: string): TemplateResult {
    return html`
      <ol>
        <li>${text("setup.moved.code")} <code>${text("setup.command.token")}</code></li>
        <li>${text("setup.moved.open")} <a href=${`https://${host}/`}>${text("setup.address", { host })}</a></li>
      </ol>
      <p>${text("setup.moved.devices")}</p>
      <p class="quiet">${text("setup.moved.lost")} <code>${text("setup.command.restart")}</code></p>
    `;
  }

  /** What the operator does on the host before anything else, and here. */
  private made(): TemplateResult {
    return html`
      <ol>
        <li>${text("setup.step.command")} <code>${text("setup.command.finish")}</code></li>
        <li>${text("setup.made.sign_in")}</li>
      </ol>
    `;
  }

  /** The step that is done at the server, while this page waits. */
  private atServer(): TemplateResult {
    return html`
      ${this.instance.number === undefined
        ? html`<p>${text("setup.step.command")} <code>${text("setup.command.finish")}</code></p>`
        : html`<p>${text("setup.number.not_asked")}</p>`}
      <button type="button" class="other" @click=${this.signOut}>${text("action.sign_out")}</button>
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
      <p>${this.linkTo("/", "not_found.home")}</p>
    `;
  }
}

customElements.define("vilicus-shell", Shell);
