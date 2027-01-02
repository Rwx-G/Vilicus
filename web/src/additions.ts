import { css, html, nothing, type TemplateResult } from "lit";

import { type Cbor, fieldsOf, type Foreign, textOf } from "./api/cbor.ts";
import { type Id, type PendingAddition, routes, type StepUpPrompt } from "./api/client-api.generated.ts";
import { change, isPendingAdditions, isStepUpPrompt, type Outcome, read, readAgain } from "./api/request.ts";
import { whenChanged } from "./changes.ts";
import { Component } from "./component.ts";
import { Confirm } from "./confirm.ts";
import type { End } from "./confirmation.ts";
import { controls } from "./controls.ts";
import "./foreign.ts";
import { errorTextKey, type TextKey, text, unsignedTextKey } from "./text.ts";

/**
 * The adults who were added and have nothing of the household yet, and how an adult refuses one (Story 9.6). It is read
 * from what is stored, and not from the alert of it. Somebody who waits finds themselves here, and nobody else.
 */

interface Refusal {
  readonly added: Foreign;
  readonly isOwn: boolean;
}

/** What an end means. Who was admitted meanwhile has what the household shares, and is not out. */
const REFUSED: Readonly<Record<End, TextKey>> = {
  done: "additions.refused.done",
  not_done: "additions.refused.not_done",
  in_doubt: "additions.refused.in_doubt",
};

const TAKEN_OVER: Readonly<Record<End, TextKey>> = {
  done: "additions.taken_over.done",
  not_done: "additions.taken_over.not_done",
  in_doubt: "additions.taken_over.in_doubt",
};

/** Asks an adult to confirm that somebody who was added is refused. */
class ConfirmRefusal extends Confirm<Refusal> {
  protected override readonly actionName: string = "member.refuse_addition";

  protected override understand(parameters: Cbor): Refusal {
    const field = fieldsOf(parameters, ["member", "name", "is_own"]);
    const isOwn = field("is_own");
    if (typeof isOwn !== "boolean") {
      throw new RangeError("no adult");
    }
    return { added: textOf(field("name")), isOwn };
  }

  protected override describe({ added, isOwn }: Refusal): TemplateResult {
    return html`<p>${text(isOwn ? "additions.confirm.own" : "additions.confirm")}</p>
      <vilicus-foreign-text .foreign=${added}></vilicus-foreign-text>
      <p>${text("additions.confirm.lost")}</p>
      <p>${text("additions.confirm.keys")}</p>
      <p>${text("additions.confirm.told")}</p>`;
  }

  protected override describeEnd({ added }: Refusal, end: End): TemplateResult {
    return html`<vilicus-foreign-text .foreign=${added}></vilicus-foreign-text>
      <p>${text(REFUSED[end])}</p>`;
  }
}
customElements.define("vilicus-confirm-refusal", ConfirmRefusal);

/** Asks an adult to confirm that they answer for somebody whom no adult answers for since a suspension. */
class ConfirmTakingOver extends Confirm<Foreign> {
  protected override readonly actionName: string = "member.take_over_addition";

  protected override understand(parameters: Cbor): Foreign {
    return textOf(fieldsOf(parameters, ["member", "name"])("name"));
  }

  protected override describe(added: Foreign): TemplateResult {
    return html`<p>${text("additions.confirm.over")}</p>
      <vilicus-foreign-text .foreign=${added}></vilicus-foreign-text>
      <p>${text("additions.confirm.over.next")}</p>
      <p>${text("additions.confirm.told")}</p>`;
  }

  protected override describeEnd(added: Foreign, end: End): TemplateResult {
    return html`<vilicus-foreign-text .foreign=${added}></vilicus-foreign-text>
      <p>${text(TAKEN_OVER[end])}</p>`;
  }
}
customElements.define("vilicus-confirm-taking-over", ConfirmTakingOver);

/** What is asked of the adult now. */
interface Asked {
  readonly given: StepUpPrompt;
  readonly isRefusal: boolean;
}

/** What a person is told of an answer that is not the one they wait for. */
function reasonOf(outcome: Exclude<Outcome<never>, { kind: "answered" }>): TextKey {
  switch (outcome.kind) {
    case "refused":
      return errorTextKey(outcome.error);
    case "unsigned":
      return unsignedTextKey(outcome);
    case "no_answer":
      // Nothing is done before it is confirmed.
      return "error.retryable";
  }
}

/** The least time between two readings that no notice of a change brought. */
const AGAIN_MS = 60_000;

/**
 * Has the additions that wait, as the Core has them: they are read again at each change, as soon as one of the times that
 * it told is over, and after a while where no answer came.
 */
export abstract class WaitingAdditions extends Component {
  static override properties = {
    member: { attribute: false },
    told: { state: true },
  };

  /** The member this is shown to. */
  declare member: Id | undefined;

  /** `null` until they were told. */
  declare protected told: ReadonlyArray<PendingAddition> | null;
  private stopListening: (() => void) | undefined;
  private gone = new AbortController();
  private next: number | undefined;

  constructor() {
    super();
    this.member = undefined;
    this.told = null;
  }

  protected override willUpdate(changed: ReadonlyMap<PropertyKey, unknown>): void {
    // Somebody else signed in: what the one before was told is not for them, nor an answer that comes still.
    if (changed.has("member") && this.hasUpdated) {
      this.gone.abort();
      this.gone = new AbortController();
      this.startOver();
      void this.readFirst();
    }
  }

  /** Has nothing on the screen of what was told. */
  protected startOver(): void {
    this.told = null;
  }

  override connectedCallback(): void {
    super.connectedCallback();
    this.gone = new AbortController();
    this.stopListening = whenChanged(({ everything }) => {
      if (everything) {
        void this.readAgain();
      }
    });
    void this.readFirst();
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    this.stopListening?.();
    clearTimeout(this.next);
    this.gone.abort();
  }

  /** How far the addition is, to whoever may refuse it and, in words of their own, to the one who waits. */
  protected howFar({ state, may_refuse: mayRefuse }: PendingAddition): TemplateResult {
    switch (state.kind) {
      case "delay":
        return html`${text(mayRefuse ? "additions.delay" : "additions.delay.yours", { until: new Date(state.value.ends_at) })}`;
      case "unreached":
        return html`${text("additions.unreached", { until: new Date(state.value.ends_at) })}`;
      case "adult_suspended":
        return html`${text("additions.adult_suspended", { until: new Date(state.value.ends_at) })}`;
      case "suspended":
        return html`${text("additions.suspended")}`;
      case "orphaned":
        return html`${text(mayRefuse ? "additions.orphaned" : "additions.orphaned.yours")}`;
      case "unchecked":
        return html`${text(mayRefuse ? "additions.unchecked" : "additions.unchecked.yours")}`;
      case "due":
        return html`${text(mayRefuse ? "additions.due" : "additions.due.yours")}`;
    }
  }

  /** Who was added, and which adult answers for them, if one does. */
  protected whoOf(one: PendingAddition): TemplateResult {
    if (one.state.kind === "orphaned") {
      return html`<vilicus-foreign-text .foreign=${{ foreign: one.name }}></vilicus-foreign-text>`;
    }
    return html`<vilicus-foreign-text .foreign=${{ foreign: one.name }}></vilicus-foreign-text>
      ${one.is_own ? html`<p>${text("additions.by_you")}</p>` : nothing}
      ${one.is_own || one.added_by === undefined
        ? nothing
        : html`<p class="part">${text("additions.by")}</p>
            <vilicus-foreign-text .foreign=${{ foreign: one.added_by }}></vilicus-foreign-text>`}`;
  }

  protected abstract readFirst(): Promise<void>;

  protected hasTold(told: ReadonlyArray<PendingAddition>): void {
    this.told = told;
    this.plan();
  }

  /** Reads them by the page itself. Where no answer comes, what is on the screen stays. */
  protected async readAgain(): Promise<void> {
    const { member } = this;
    const outcome = await readAgain(this.gone.signal, routes.pendingAdditions, isPendingAdditions);
    if (member !== this.member) {
      return;
    }
    if (outcome.kind === "answered") {
      this.hasTold(outcome.answer.additions);
    } else {
      this.plan();
    }
  }

  /** The Core tells nobody that a time is over: it is asked then, and until it says so too. */
  protected plan(): void {
    clearTimeout(this.next);
    const ends = (this.told ?? []).map(({ state }) =>
      "value" in state ? new Date(state.value.ends_at).getTime() : null,
    );
    const [first] = ends.filter((end) => end !== null).sort((one, other) => one - other);
    if (this.isConnected && (first !== undefined || this.told === null)) {
      const left = (first ?? 0) - Date.now();
      this.next = setTimeout(() => void this.readAgain(), left > AGAIN_MS ? left : AGAIN_MS);
    }
  }
}

class Additions extends WaitingAdditions {
  static override properties = {
    ...WaitingAdditions.properties,
    asked: { state: true },
    answer: { state: true },
    unread: { state: true },
    isTrying: { state: true },
  };

  static override styles = [
    controls,
    css`
      :host {
        display: block;
      }
      ul {
        margin: 1.25rem 0;
        padding: 0;
        list-style: none;
      }
      li {
        margin-bottom: 2rem;
      }
      .part {
        margin: 0.75rem 0 0;
        font-weight: 600;
      }
      .wrong {
        color: var(--accent-text);
      }
    `,
  ];

  declare private asked: Asked | null;
  /** What came of the last press. It stays until the next one: the list may be read again at any time. */
  declare private answer: TextKey | null;
  /** Why the list could not be read. */
  declare private unread: TextKey | null;
  declare private isTrying: boolean;

  constructor() {
    super();
    this.asked = null;
    this.answer = null;
    this.unread = null;
    this.isTrying = false;
  }

  protected override startOver(): void {
    super.startOver();
    this.asked = null;
    this.answer = null;
    this.unread = null;
  }

  private readonly tryAgain = (): Promise<void> => this.readFirst();

  protected override async readFirst(): Promise<void> {
    const { member } = this;
    const outcome = await read(routes.pendingAdditions, isPendingAdditions);
    if (member !== this.member) {
      return;
    }
    if (outcome.kind === "answered") {
      this.hasTold(outcome.answer.additions);
    } else {
      this.unread = reasonOf(outcome);
      this.plan();
    }
  }

  protected override hasTold(told: ReadonlyArray<PendingAddition>): void {
    super.hasTold(told);
    this.unread = null;
  }

  private readonly begin = async ({ member }: PendingAddition, isRefusal: boolean): Promise<void> => {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.answer = null;
    const outcome = await change(isRefusal ? routes.refuseAddition : routes.takeOverAddition, { member }, isStepUpPrompt);
    if (outcome.kind === "answered") {
      this.asked = { given: outcome.answer, isRefusal };
      await this.updateComplete;
      await this.renderRoot.querySelector<Confirm<unknown>>("vilicus-confirm-refusal, vilicus-confirm-taking-over")?.focusTitle();
    } else {
      // They may have been admitted by now, or refused.
      await this.readAgain();
      this.answer = reasonOf(outcome);
    }
    this.isTrying = false;
  };

  /** Goes back to the list, which says what there is now. */
  private readonly goBack = async (): Promise<void> => {
    this.asked = null;
    await this.updateComplete;
    this.renderRoot.querySelector("h1")?.focus();
    await this.readFirst();
  };

  protected override render(): TemplateResult {
    if (this.asked !== null) {
      const { given, isRefusal } = this.asked;
      return html`
        ${isRefusal
          ? html`<vilicus-confirm-refusal .asked=${given}></vilicus-confirm-refusal>`
          : html`<vilicus-confirm-taking-over .asked=${given}></vilicus-confirm-taking-over>`}
        <button type="button" @click=${this.goBack}>${text("private.back")}</button>
      `;
    }
    const wrong = this.answer ?? this.unread;
    return html`
      <h1 tabindex="-1">${text("additions.title")}</h1>
      <p>${text("additions.explanation")}</p>
      <div role="status">${wrong === null ? nothing : html`<p class="wrong">${text(wrong)}</p>`}</div>
      ${this.told === null && this.unread !== null
        ? html`<button type="button" @click=${this.tryAgain}>${text("action.again")}</button>`
        : nothing}
      ${this.told === null ? nothing : this.listed(this.told)}
    `;
  }

  private listed(told: ReadonlyArray<PendingAddition>): TemplateResult {
    if (told.length === 0) {
      return html`<p>${text("additions.none")}</p>`;
    }
    return html`<ul>
      ${told.map((one) => html`<li>${this.shown(one)}</li>`)}
    </ul>`;
  }

  private shown(one: PendingAddition): TemplateResult {
    return html`
      ${this.whoOf(one)}
      <p class="quiet">${text("additions.since", { when: new Date(one.enrolled_at) })}</p>
      <p>${this.howFar(one)}</p>
      ${one.is_checked || one.state.kind === "unchecked" ? nothing : html`<p>${text("additions.not_checked")}</p>`}
      ${one.may_refuse && one.state.kind === "orphaned"
        ? html`<button type="button" class="other" ?disabled=${this.isTrying} @click=${() => this.begin(one, false)}>
            ${text("additions.take_over")}
          </button>`
        : nothing}
      ${one.may_refuse
        ? html`<button type="button" ?disabled=${this.isTrying} @click=${() => this.begin(one, true)}>
            ${text(one.is_own ? "additions.take_back" : "additions.refuse")}
          </button>`
        : nothing}
    `;
  }
}
customElements.define("vilicus-additions", Additions);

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
      a {
        color: var(--accent-text);
        overflow-wrap: anywhere;
      }
      a:focus-visible {
        outline: 0.1875rem solid var(--focus);
        outline-offset: 0.1875rem;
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
    return html`<div role="status">${(this.told ?? []).map((one) => this.shown(one))}</div>`;
  }

  private shown(one: PendingAddition): TemplateResult {
    if (!one.may_refuse) {
      return html`<section>
        <h2>${text("additions.yours")}</h2>
        <p>${this.howFar(one)}</p>
      </section>`;
    }
    return html`<section>
      <h2>${text("additions.notice")}</h2>
      ${this.whoOf(one)}
      <p>${this.howFar(one)}</p>
      <p><a href="/additions">${text("additions.notice.look")}</a></p>
    </section>`;
  }
}
customElements.define("vilicus-additions-notice", AdditionsNotice);
