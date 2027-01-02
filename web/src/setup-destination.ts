import { html, nothing, type TemplateResult } from "lit";

import { type Cbor, fieldsOf, type Foreign, textOf } from "./api/cbor.ts";
import { type DestinationNext, type PushDestination, type PushServer, type ReenrollmentTest, routes, type StepUpPrompt } from "./api/client-api.generated.ts";
import { change, isDestinationNext, isReenrollment, isSessionState, type Outcome, read } from "./api/request.ts";
import { Component } from "./component.ts";
import { Confirm } from "./confirm.ts";
import { controls } from "./controls.ts";
import type { Owner } from "./device.ts";
import "./foreign.ts";
import { language } from "./language.ts";
import "./private-destinations.ts";
import { alertsErrorKey, enrollStepErrorKey, type Failure, isInDoubt, newTopic, understood } from "./setup.ts";
import { steps } from "./setup-style.ts";
import { reenrollErrorKey } from "./recovery.ts";
import { type TextKey, text } from "./text.ts";

/** The server that the app asks unless it is told another. */
const HOST = "ntfy.sh";
const PORT = 443;

/**
 * What this tab keeps until the test arrived. A phone may drop the page while its owner is in the app, and the topic
 * they subscribed to there has to be the same when they are back.
 */
const TOPICS = { administrator: "vilicus-topic", member: "vilicus-topic-member" } as const;
const SENT = { administrator: "vilicus-test-sent", member: "vilicus-test-sent-member" } as const;
/** What it says of a test to a place that was chosen, and of one to the place there is. */
const ELSEWHERE = "";
const THERE = "there";

function keptTopic(owner: Owner): string {
  const kept = sessionStorage.getItem(TOPICS[owner]);
  if (kept !== null) {
    return kept;
  }
  const topic = newTopic();
  sessionStorage.setItem(TOPICS[owner], topic);
  return topic;
}

/**
 * Forgets the topic of `owner` and the test that went there. Whoever begins an enrollment may not be the one who stopped
 * here before, whose phone has that topic.
 */
export function forgetTest(owner: Owner): void {
  sessionStorage.removeItem(TOPICS[owner]);
  sessionStorage.removeItem(SENT[owner]);
}

/** Where the alerts would go, as the Core has it. */
interface Where {
  readonly host: Foreign;
  readonly port: string;
  readonly topic: Foreign;
  readonly hasToken: boolean;
}

/** Asks the administrator to confirm that the alerts go to another place. */
class ConfirmDestination extends Confirm<Where> {
  protected override readonly actionName: string = "administrator.change_destination";

  protected override understand(parameters: Cbor): Where {
    const hasToken = parameters instanceof Map && parameters.has("token");
    const field = fieldsOf(parameters, ["host", "port", "topic", "language", ...(hasToken ? ["token"] : [])]);
    const port = field("port");
    if (typeof port !== "bigint") {
      throw new RangeError("no port");
    }
    textOf(field("language"));
    return { host: textOf(field("host")), port: port.toString(), topic: textOf(field("topic")), hasToken };
  }

  protected override describe({ host, port, topic, hasToken }: Where): TemplateResult {
    return html`
      <p>${text("alerts.confirm")}</p>
      <p>${text("alerts.host")}</p>
      <vilicus-foreign-text .foreign=${host}></vilicus-foreign-text>
      <p>${text("private.port.is", { port })}</p>
      <p>${text("alerts.topic")}</p>
      <vilicus-foreign-text .foreign=${topic}></vilicus-foreign-text>
      ${hasToken ? html`<p>${text("alerts.confirm.token")}</p>` : nothing}
    `;
  }
}
customElements.define("vilicus-confirm-destination", ConfirmDestination);

/** The same for a member. */
class ConfirmOwnDestination extends ConfirmDestination {
  protected override readonly actionName: string = "member.change_destination";
}
customElements.define("vilicus-confirm-own-destination", ConfirmOwnDestination);

/**
 * Has the administrator, a new member, or a member who is there, say where Vilicus alerts them when no page is open, and type what a test
 * showed there. It sends `kept` once Vilicus has it. A new member is offered the server of the administrator, and so is one
 * who comes back, for whom it sends `over` when that is.
 */
class SetupDestination extends Component {
  static override properties = {
    isEnrolling: {},
    ofMember: { attribute: false },
    isComingBack: { attribute: false },
    isOnAccount: { attribute: false },
    offered: {},
    isAgain: { attribute: false },
    isElsewhere: { state: true },
    isSent: { state: true },
    asked: { state: true },
    isNaming: { state: true },
    server: { state: true },
    error: { state: true },
    isTrying: { state: true },
  };

  static override styles = [controls, steps];

  /** A new member, who cannot name the servers of the network and has nothing to confirm. */
  declare isEnrolling: boolean;
  /** A member who is enrolled. They cannot name those servers either. */
  declare ofMember: boolean;
  /** A member who lost every passkey (Story 9.12). They cannot name them either, and have nothing to confirm. */
  declare isComingBack: boolean;
  /** The page around it is that of the account, which says since when alerts go where they go. */
  declare isOnAccount: boolean;
  /** The server that the administrator uses. */
  declare offered: PushServer | undefined;
  /** There is a place already, and whoever came back has to say whether it is still theirs. */
  declare isAgain: boolean;
  /** They choose another. */
  declare private isElsewhere: boolean;
  private topic = "";
  /** A test went, or may have. */
  declare private isSent: boolean;
  /** What is to be confirmed before a test goes: there is a destination already. */
  declare private asked: StepUpPrompt | null;
  /** The administrator names the servers of their own network. */
  declare private isNaming: boolean;
  /**
   * Whose server it is, once they said it: that one of the internet carries the alerts is their choice. One at home is
   * asked about here, since the Core does not say why a test did not go.
   */
  declare private server: "offered" | "home" | "own" | "app" | null;
  declare private error: TextKey | null;
  declare private isTrying: boolean;

  constructor() {
    super();
    this.isEnrolling = false;
    this.ofMember = false;
    this.isComingBack = false;
    this.isOnAccount = false;
    this.isAgain = false;
    this.isElsewhere = false;
    this.isSent = false;
    this.asked = null;
    this.isNaming = false;
    this.server = null;
    this.error = null;
    this.isTrying = false;
  }

  override connectedCallback(): void {
    super.connectedCallback();
    this.topic = keptTopic(this.owner());
    const sent = sessionStorage.getItem(SENT[this.owner()]);
    this.isSent = sent !== null;
    this.isElsewhere = sent === ELSEWHERE;
  }

  private owner(): Owner {
    return this.isEnrolling || this.ofMember || this.isComingBack ? "member" : "administrator";
  }

  private typed(id: string): string {
    return this.renderRoot.querySelector<HTMLInputElement>(`#${id}`)?.value.trim() ?? "";
  }

  /** What is typed, or that of the app. A port that is none is refused as one that there is not. */
  private place(): PushDestination {
    const common = { topic: this.topic, language: language() };
    if (this.server === "app") {
      return { host: HOST, port: PORT, ...common };
    }
    if (this.server === "offered" && this.offered !== undefined) {
      return { host: this.offered.host, port: this.offered.port, ...common, ...this.token() };
    }
    const host = understood(this.typed("host"));
    const port = Number(this.typed("port") || PORT);
    return {
      // What is no name goes as it is typed, and the Core says so.
      host: host.kind === "name" ? host.host : this.typed("host"),
      port: Number.isInteger(port) && port > 0 && port <= 65_535 ? port : 0,
      ...common,
      ...this.token(),
    };
  }

  private token(): Pick<PushDestination, "token"> {
    const token = this.typed("token");
    return token === "" ? {} : { token };
  }

  private readonly sendTest = async (submit: Event): Promise<void> => {
    submit.preventDefault();
    if (this.isComingBack) {
      await this.test(() => this.testBefore({ kind: "another", value: this.place() }));
      return;
    }
    const route = this.isEnrolling ? routes.testMemberDestination : routes.testDestination;
    await this.test(() => change(route, this.place(), isDestinationNext));
  };

  private readonly sendThere = async (): Promise<void> => {
    await this.test(() =>
      this.isComingBack ? this.testBefore({ kind: "stored" }) : read(routes.testDestinationAgain, isDestinationNext),
    );
  };

  /** The test of a member who comes back. */
  private async testBefore(asked: ReenrollmentTest): Promise<Outcome<DestinationNext>> {
    const outcome = await change(routes.testReenrollmentDestination, asked, isReenrollment);
    return outcome.kind === "answered" ? { kind: "answered", answer: { kind: "typed" } } : outcome;
  }

  private async test(send: () => Promise<Outcome<DestinationNext>>): Promise<void> {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.error = null;
    const outcome = await send();
    this.isTrying = false;
    if (outcome.kind === "answered") {
      if (outcome.answer.kind === "confirmed") {
        this.asked = outcome.answer.value;
        await this.updateComplete;
        const step = this.renderRoot.querySelector<ConfirmDestination>("vilicus-confirm-own-destination, vilicus-confirm-destination");
        await step?.focusTitle();
      } else {
        await this.testWent();
      }
      return;
    }
    if (isInDoubt(outcome)) {
      // It may have arrived all the same, and then its reference is good.
      this.error = "alerts.sent_in_doubt";
      await this.testWent();
      return;
    }
    this.fail(outcome);
  }

  private fail(outcome: Failure): void {
    this.error = this.errorKey(outcome);
    if (this.isComingBack && outcome.kind === "refused" && outcome.error.code === "setup.session_ended") {
      this.dispatchEvent(new Event("over"));
    }
  }

  private errorKey(outcome: Failure): TextKey {
    if (this.isComingBack) {
      return reenrollErrorKey(outcome);
    }
    return this.isEnrolling ? enrollStepErrorKey(outcome) : alertsErrorKey(outcome);
  }

  private readonly testWent = async (): Promise<void> => {
    sessionStorage.setItem(SENT[this.owner()], this.asksWhere() ? THERE : ELSEWHERE);
    this.asked = null;
    this.isSent = true;
    await this.showFrom("input");
  };

  private readonly startAgain = async (): Promise<void> => {
    sessionStorage.removeItem(SENT[this.owner()]);
    this.asked = null;
    this.isNaming = false;
    this.isSent = false;
    this.error = null;
    this.isElsewhere = false;
    await this.showFrom("h2");
  };

  private readonly chooseAnother = async (): Promise<void> => {
    this.error = null;
    this.isElsewhere = true;
    await this.showFrom("h2");
  };

  private readonly nameServers = (): void => {
    this.isNaming = true;
  };

  private readonly takeOffered = (): void => {
    this.server = "offered";
  };

  private readonly takeHome = (): void => {
    this.server = "home";
  };

  private readonly takeOwn = (): void => {
    this.server = "own";
  };

  private readonly takeApp = (): void => {
    this.server = "app";
  };

  private async showFrom(selector: string): Promise<void> {
    await this.updateComplete;
    this.renderRoot.querySelector<HTMLElement>(selector)?.focus();
  }

  private readonly giveReference = async (submit: Event): Promise<void> => {
    submit.preventDefault();
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.error = null;
    const typed = { reference: this.typed("reference") };
    const route = this.isEnrolling ? routes.finishEnrollment : routes.confirmDestination;
    const outcome = this.isComingBack
      ? await change(routes.confirmReenrollmentDestination, typed, isReenrollment)
      : await change(route, typed, isSessionState);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      forgetTest(this.owner());
      this.dispatchEvent(new Event("kept"));
      return;
    }
    if (outcome.kind === "refused" && outcome.error.code === "push.over") {
      await this.startAgain();
    }
    const inDoubt = this.isOnAccount ? "alerts.changed_in_doubt" : "alerts.kept_in_doubt";
    if (isInDoubt(outcome)) {
      this.error = inDoubt;
    } else {
      this.fail(outcome);
    }
    await this.showFrom("input");
  };

  protected override render(): TemplateResult {
    if (this.isNaming) {
      return html`
        <vilicus-private-destinations></vilicus-private-destinations>
        <button type="button" class="other" @click=${this.startAgain}>${text("alerts.back")}</button>
      `;
    }
    if (this.asked !== null) {
      return html`
        ${this.ofMember
          ? html`<vilicus-confirm-own-destination .asked=${this.asked} @confirmed=${this.testWent}></vilicus-confirm-own-destination>`
          : html`<vilicus-confirm-destination .asked=${this.asked} @confirmed=${this.testWent}></vilicus-confirm-destination>`}
        <button type="button" class="other" @click=${this.startAgain}>${text("alerts.back")}</button>
      `;
    }
    return html`
      ${this.isSent ? this.received() : this.asksWhere() ? this.there() : this.given()}
      <div class="said" role="status">${this.said()}</div>
      ${this.isSent ? this.nothingCame() : nothing}
    `;
  }

  private asksWhere(): boolean {
    return this.isAgain && !this.isElsewhere;
  }

  /** The place there is, for who came back. */
  private there(): TemplateResult {
    return html`
      <h2 tabindex="-1">${text("alerts.there")}</h2>
      <p>${text("alerts.there.explanation")}</p>
      <button type="button" ?disabled=${this.isTrying} @click=${this.sendThere}>${text("alerts.there.send")}</button>
      <button type="button" class="other" ?disabled=${this.isTrying} @click=${this.chooseAnother}>
        ${text("alerts.there.other")}
      </button>
    `;
  }

  private given(): TemplateResult {
    return html`
      <form @submit=${this.sendTest}>
        <h2 tabindex="-1">${text("alerts.server")}</h2>
        <fieldset>
          <legend>${text("alerts.server.explanation")}</legend>
          ${this.offered === undefined || this.offered.host === HOST ? nothing : this.asAdministrator(this.offered)}
          <label class="choice" for="home">
            <input id="home" type="radio" name="server" ?checked=${this.server === "home"} @change=${this.takeHome} />
            <span>${text("alerts.server.home")}</span>
          </label>
          <label class="choice" for="own">
            <input id="own" type="radio" name="server" ?checked=${this.server === "own"} @change=${this.takeOwn} />
            <span>${text("alerts.server.own")}</span>
          </label>
          <p class="quiet">${text("alerts.server.own.explanation")}</p>
          <label class="choice" for="app">
            <input id="app" type="radio" name="server" ?checked=${this.server === "app"} @change=${this.takeApp} />
            <span>${text("alerts.server.app")}</span>
          </label>
          <p class="quiet">${text("alerts.server.app.explanation")}</p>
        </fieldset>
        ${this.server === "home" ? (this.owner() === "member" ? this.namedByAdministrator() : this.home()) : nothing}
        ${this.server === null ? nothing : this.onPhone(this.server !== "app")}
      </form>
      ${this.isAgain
        ? html`<button type="button" class="other" @click=${this.startAgain}>${text("alerts.back")}</button>`
        : nothing}
    `;
  }

  private onPhone(isOwn: boolean): TemplateResult {
    return html`
      ${isOwn ? this.own(this.server === "offered") : nothing}
      <h2>${text("alerts.app")}</h2>
      <ol>
        <li>${text("alerts.app.install")}</li>
        <li>
          ${text(isOwn ? "alerts.app.subscribe.own" : "alerts.app.subscribe")}
          <code translate="no">${text("alerts.topic.words", { topic: this.topic })}</code>
        </li>
        <li>${text("alerts.app.allow")}</li>
      </ol>
      <p>${text("alerts.topic.secret")}</p>
      <button ?disabled=${this.isTrying}>${text("alerts.send")}</button>
    `;
  }

  /** The server that the administrator uses, which a new member need not type. */
  private asAdministrator({ host }: PushServer): TemplateResult {
    return html`
      <label class="choice" for="offered">
        <input id="offered" type="radio" name="server" ?checked=${this.server === "offered"} @change=${this.takeOffered} />
        <span>${text("alerts.server.offered")}</span>
      </label>
      <p class="quiet">${text("alerts.server.offered.explanation", { host })}</p>
    `;
  }

  private namedByAdministrator(): TemplateResult {
    return html`<p>${text("alerts.home.by_administrator")}</p>`;
  }

  private address(): TemplateResult {
    return html`
      <p>
        <label for="host">${text("alerts.host")}</label>
        <input id="host" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" />
      </p>
      <p>
        <label for="port">${text("private.port")}</label>
        <input id="port" type="text" autocomplete="off" aria-describedby="port-hint" />
      </p>
      <p id="port-hint" class="quiet">${text("private.port.hint")}</p>
    `;
  }

  private own(isKnown: boolean): TemplateResult {
    return html`
      ${isKnown ? nothing : this.address()}
      <p>
        <label for="token">${text("alerts.token")}</label>
        <input id="token" type="text" autocomplete="off" autocapitalize="none" spellcheck="false" />
      </p>
    `;
  }

  /** What comes before all else for a server at home. */
  private home(): TemplateResult {
    return html`
      <h2>${text("alerts.home")}</h2>
      <p>${text("alerts.home.explanation")}</p>
      <button type="button" class="other" @click=${this.nameServers}>${text("alerts.home.name")}</button>
    `;
  }

  private received(): TemplateResult {
    return html`
      <form @submit=${this.giveReference}>
        <h2>${text("alerts.arrived")}</h2>
        <p>${text("alerts.arrived.explanation")}</p>
        <p>
          <label for="reference">${text("alerts.reference")}</label>
          <input id="reference" type="text" required autocomplete="off" autocapitalize="characters" spellcheck="false" />
        </p>
        <button ?disabled=${this.isTrying}>${text("alerts.check")}</button>
      </form>
    `;
  }

  private nothingCame(): TemplateResult {
    return html`
      <h2>${text("alerts.nothing")}</h2>
      <p>${text(this.asksWhere() ? (this.isComingBack ? "reenroll.there.nothing" : "alerts.there.nothing") : "alerts.nothing.explanation")}</p>
      <button type="button" class="other" @click=${this.startAgain}>${text("alerts.nothing.back")}</button>
    `;
  }

  private said(): TemplateResult {
    if (this.isTrying) {
      return html`<p class="quiet">${text("alerts.trying")}</p>`;
    }
    return this.error === null ? html`` : html`<p class="wrong">${text(this.error)}</p>`;
  }
}
customElements.define("vilicus-setup-destination", SetupDestination);
