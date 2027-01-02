import { css, html, nothing, type TemplateResult } from "lit";

import { bytesOf, type Cbor, fieldsOf } from "./api/cbor.ts";
import {
  type Id,
  type MemberAccount,
  type OwnDestination,
  type OwnPasskey,
  type Changed,
  type Profile,
  routes,
  type SessionState,
  type StepUpPrompt,
} from "./api/client-api.generated.ts";
import { whyAnotherPasskey } from "./account-notice.ts";
import { change, isProfile, isSessionState, isStepUpPrompt, read, readAgain } from "./api/request.ts";
import { base64UrlFromBytes } from "./api/values.ts";
import { whenChanged } from "./changes.ts";
import "./change-passphrase.ts";
import { Component } from "./component.ts";
import { Confirm } from "./confirm.ts";
import type { End } from "./confirmation.ts";
import { controls } from "./controls.ts";
import "./foreign.ts";
import { type Language, language, languages } from "./language.ts";
import { type AnotherFailure, makeAnother } from "./passkey.ts";
import "./setup-destination.ts";
import { isInDoubt } from "./setup.ts";
import { steps } from "./setup-style.ts";
import { errorTextKey, type TextKey, text, unsignedTextKey } from "./text.ts";

/** What the page calls each language. */
const LANGUAGES = { fr: "enroll.language.french", en: "enroll.language.english" } as const satisfies Record<Language, TextKey>;

/** Whether whoever keeps a passkey may copy it, which says where to look for it. */
const kindOf = (isSynced: boolean): TextKey => (isSynced ? "profile.passkey.synced" : "profile.passkey.bound");


interface Added {
  readonly isSynced: boolean;
}

/** What each end means for the passkey that is on the device of whoever confirmed. */
const ADDED = {
  done: "profile.add.done",
  not_done: "profile.add.not_done",
  in_doubt: "profile.add.in_doubt",
} as const satisfies Record<End, TextKey>;

const REMOVED = {
  done: "profile.remove.done",
  not_done: "profile.remove.not_done",
  in_doubt: "profile.remove.in_doubt",
} as const satisfies Record<End, TextKey>;

/**
 * Asks whoever is signed in to confirm that a passkey is theirs, with one that they had before. It has to be the one that was
 * `made` here.
 */
class ConfirmPasskey extends Confirm<Added> {
  static override properties = {
    ...Confirm.properties,
    made: { attribute: false },
  };

  declare made: string | undefined;

  protected override readonly actionName: string = "member.add_passkey";

  constructor() {
    super();
    this.made = undefined;
  }

  protected override understand(parameters: Cbor): Added {
    const field = fieldsOf(parameters, ["credential", "public_key", "user_handle", "sign_count", "backup_eligible", "backed_up"]);
    const isSynced = field("backup_eligible");
    if (typeof isSynced !== "boolean" || base64UrlFromBytes(bytesOf(field("credential"))) !== this.made) {
      throw new RangeError("it is not the passkey that was made");
    }
    return { isSynced };
  }

  protected override describe({ isSynced }: Added): TemplateResult {
    return html`
      <p>${text("profile.add.confirm")}</p>
      <p>${text(kindOf(isSynced))}</p>
      <p>${text("profile.add.confirm.with")}</p>
      <p>${text("private.confirm.told")}</p>
    `;
  }

  protected override describeEnd(_added: Added, end: End): TemplateResult {
    return html`<p>${text(ADDED[end])}</p>`;
  }
}
customElements.define("vilicus-confirm-passkey", ConfirmPasskey);

/** The same for the removal of one. Which one it is comes from what is signed, and what is said of it from the list. */
class ConfirmPasskeyRemoval extends Confirm<OwnPasskey> {
  static override properties = {
    ...Confirm.properties,
    held: { attribute: false },
  };

  declare held: ReadonlyArray<OwnPasskey> | undefined;

  protected override readonly actionName: string = "member.remove_passkey";

  constructor() {
    super();
    this.held = undefined;
  }

  protected override understand(parameters: Cbor): OwnPasskey {
    const credential = base64UrlFromBytes(bytesOf(fieldsOf(parameters, ["credential"])("credential")));
    const one = this.held?.find((held) => held.credential === credential);
    if (one === undefined) {
      throw new RangeError("it is none of the passkeys that were shown");
    }
    return one;
  }

  protected override describeEnd(_one: OwnPasskey, end: End): TemplateResult {
    return html`<p>${text(REMOVED[end])}</p>`;
  }

  protected override describe(one: OwnPasskey): TemplateResult {
    return html`
      <p>${text("profile.remove.confirm")}</p>
      <p><strong>${text("profile.passkey.since", { when: new Date(one.registered_at) })}</strong></p>
      <p>
        ${one.signed_in_at === undefined
          ? text("profile.passkey.unused")
          : text("profile.passkey.used", { when: new Date(one.signed_in_at) })}
      </p>
      <p>${text("profile.remove.confirm.sessions")}</p>
      <p>${text("profile.remove.confirm.with")}</p>
      <p>${text("private.confirm.told")}</p>
    `;
  }
}
customElements.define("vilicus-confirm-passkey-removal", ConfirmPasskeyRemoval);

function reasonOf(outcome: AnotherFailure): TextKey {
  switch (outcome.kind) {
    case "refused":
      return errorTextKey(outcome.error);
    case "unsigned":
      return unsignedTextKey(outcome);
    case "no_answer":
      // Nothing is done before it is confirmed.
      return "error.retryable";
    case "held":
      return "profile.add.held";
    case "not_given":
      return "setup.admin.not_given";
    case "other_address":
      return "passkey.other_address";
    case "no_passkeys":
      return "passkey.none";
  }
}

/** What the page shows in the place of the account. */
type Doing =
  | { readonly kind: "adding"; readonly asked: StepUpPrompt; readonly made: string | undefined }
  | { readonly kind: "removing"; readonly asked: StepUpPrompt }
  | { readonly kind: "passphrase" }
  | { readonly kind: "destination" };

/** What of it waits for a passkey. */
type Asked = Extract<Doing, { readonly asked: StepUpPrompt }>;

/**
 * The account of whoever is signed in, a member or the administrator (Story 9.9): their passkeys, their passphrase, where they
 * are alerted and their language. It sends `changed` when what the other pages say of them may be another, `unproven` or
 * `exhausted` when a passkey is due first, and `over` when their data was locked.
 */
export class OwnAccount extends Component {
  static override properties = {
    member: { attribute: false },
    own: { attribute: false },
    whenTold: { attribute: false },
    follow: { attribute: false },
    profile: { state: true },
    doing: { state: true },
    error: { state: true },
    note: { state: true },
    isLeftOver: { state: true },
    isTrying: { state: true },
    chosen: { state: true },
  };

  static override styles = [
    controls,
    steps,
    css`
      ul.passkeys {
        padding: 0;
        list-style: none;
      }
      ul.passkeys li {
        margin-bottom: 1.25rem;
      }
    `,
  ];

  /** The member, or nothing for the administrator, who has neither a passphrase nor a language of their own. */
  declare member: MemberAccount | undefined;
  /** Their id, or that of the administrator, which the Core names when something of the account changed. */
  declare own: Id | undefined;
  /** Is given what the Core says of the session after a change of the language. */
  declare whenTold: (answer: SessionState) => Promise<void>;
  /** Follows a link within the client. */
  declare follow: ((click: MouseEvent) => void) | undefined;
  /** `null` until it was told. */
  declare private profile: Profile | null;
  declare private doing: Doing | null;
  declare private error: TextKey | null;
  /** What was done, where no confirmation says it. */
  declare private note: TextKey | null;
  /** The device has a passkey that came to nothing. */
  declare private isLeftOver: boolean;
  declare private isTrying: boolean;
  /** The language that was chosen, until the Core has it. */
  declare private chosen: Language | null;
  private stopListening: (() => void) | undefined;
  private gone = new AbortController();

  constructor() {
    super();
    this.member = undefined;
    this.own = undefined;
    this.whenTold = async () => undefined;
    this.follow = undefined;
    this.profile = null;
    this.doing = null;
    this.error = null;
    this.note = null;
    this.isLeftOver = false;
    this.isTrying = false;
    this.chosen = null;
  }

  override connectedCallback(): void {
    super.connectedCallback();
    this.gone = new AbortController();
    this.stopListening = whenChanged(this.hear);
    void this.readIt();
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    this.stopListening?.();
    this.gone.abort();
  }

  /** Whether something was begun that is lost if this goes: what is typed, or half on paper, or asked of a passkey. */
  get isUnderWay(): boolean {
    return this.doing !== null || this.isTrying;
  }

  private async readIt(): Promise<void> {
    const outcome = await read(routes.profile, isProfile);
    if (outcome.kind === "answered") {
      this.profile = outcome.answer;
    } else if (outcome.kind === "refused" && outcome.error.code === "session.unproven") {
      this.dispatchEvent(new Event("unproven"));
    } else {
      this.error = reasonOf(outcome);
    }
  }

  /** Another page changed something. What does not come leaves what is shown as it is. */
  private readonly hear = async ({ everything, records }: Changed): Promise<void> => {
    if (this.isUnderWay || !(everything || records.some(({ id }) => id === this.own))) {
      return;
    }
    const outcome = await readAgain(this.gone.signal, routes.profile, isProfile);
    if (outcome.kind === "answered" && !this.isUnderWay) {
      this.profile = outcome.answer;
    }
  };

  /** Asks for something that is to be confirmed then. */
  private async begin(ask: () => Promise<Asked | AnotherFailure>): Promise<void> {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.error = null;
    this.note = null;
    this.isLeftOver = false;
    const begun = await ask();
    this.isTrying = false;
    if ("asked" in begun) {
      await this.turnTo(begun);
      return;
    }
    this.error = reasonOf(begun);
    await this.updateComplete;
    // The button may be far below it.
    this.renderRoot.querySelector<HTMLElement>(".said")?.focus();
  }

  private readonly add = (): Promise<void> =>
    this.begin(async () => {
      const { outcome, credential } = await makeAnother(this.member?.name, this.gone.signal);
      if (outcome.kind === "answered") {
        return { kind: "adding", asked: outcome.answer, made: credential };
      }
      this.isLeftOver = credential !== undefined;
      return outcome;
    });

  private readonly takeAway = ({ credential }: OwnPasskey): Promise<void> =>
    this.begin(async () => {
      const outcome = await change(routes.removePasskey, { credential }, isStepUpPrompt);
      return outcome.kind === "answered" ? { kind: "removing", asked: outcome.answer } : outcome;
    });

  private readonly changePassphrase = (): Promise<void> => this.turnTo({ kind: "passphrase" });

  private readonly changeDestination = (): Promise<void> => this.turnTo({ kind: "destination" });

  private async turnTo(doing: Doing | null): Promise<void> {
    this.doing = doing;
    this.error = null;
    this.note = null;
    this.isLeftOver = false;
    await this.updateComplete;
    const step = this.renderRoot.querySelector<Component>(
      "vilicus-confirm-passkey, vilicus-confirm-passkey-removal, vilicus-change-passphrase",
    );
    await step?.updateComplete;
    (step ?? this).renderRoot.querySelector("h1")?.focus();
  }

  /** Back to the account, which says what there is now and nothing of what there was. */
  private readonly goBack = async (): Promise<void> => {
    this.profile = null;
    await this.turnTo(null);
    await this.readIt();
  };

  private readonly hasChanged = (): void => {
    this.dispatchEvent(new Event("changed"));
  };

  private readonly destinationIsKept = async (): Promise<void> => {
    this.hasChanged();
    await this.goBack();
    this.note = "profile.destination.changed";
  };

  /** The passphrase was wrong too often, and a passkey is due: that is for the page around this. */
  private readonly isExhausted = (): void => {
    this.doing = null;
    this.dispatchEvent(new Event("exhausted"));
  };

  /** So is one, since the member was away: what they typed has to be typed again. */
  private readonly isUnproven = (): void => {
    this.doing = null;
    this.dispatchEvent(new Event("unproven"));
  };

  private readonly isOver = async (why: TextKey): Promise<void> => {
    this.dispatchEvent(new Event("over"));
    await this.goBack();
    this.error = why;
  };

  private async setSpoken(chosen: Language): Promise<void> {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.chosen = chosen;
    this.error = null;
    this.note = null;
    const outcome = await change(routes.setLanguage, { language: chosen }, isSessionState);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      await this.whenTold(outcome.answer);
    } else {
      this.error = reasonOf(outcome);
      if (isInDoubt(outcome)) {
        // It may have been stored all the same: the session says it.
        this.hasChanged();
      }
    }
    this.chosen = null;
  }

  protected override render(): TemplateResult {
    return this.doing === null ? this.account() : this.done(this.doing);
  }

  private done(doing: Doing): TemplateResult {
    switch (doing.kind) {
      case "adding":
        return html`<vilicus-confirm-passkey .asked=${doing.asked} .made=${doing.made} @confirmed=${this.hasChanged}></vilicus-confirm-passkey>
          ${this.wayBack()}`;
      case "removing":
        return html`<vilicus-confirm-passkey-removal
            .asked=${doing.asked}
            .held=${this.profile?.passkeys}
            @confirmed=${this.hasChanged}
          ></vilicus-confirm-passkey-removal>
          ${this.wayBack()}`;
      case "passphrase":
        return html`<vilicus-change-passphrase
            .member=${this.member?.name ?? ""}
            .isLocked=${this.member?.unlocked_minutes === undefined}
            .whenOver=${this.isOver}
            @changed=${this.hasChanged}
            @unproven=${this.isUnproven}
            @exhausted=${this.isExhausted}
          ></vilicus-change-passphrase>
          ${this.wayBack()}`;
      case "destination":
        return html`<h1 tabindex="-1">${text("alerts.change")}</h1>
          <p>${text("alerts.change.explanation")}</p>
          <vilicus-setup-destination
            .ofMember=${this.member !== undefined}
            .isOnAccount=${true}
            @kept=${this.destinationIsKept}
          ></vilicus-setup-destination>
          ${this.wayBack()}`;
    }
  }

  private wayBack(): TemplateResult {
    return html`<button type="button" class="other" @click=${this.goBack}>${text("profile.back")}</button>`;
  }

  private account(): TemplateResult {
    const { profile, member } = this;
    return html`
      <h1 tabindex="-1">${text("profile.title")}</h1>
      <div class="said" role="status" tabindex="-1">
        ${this.isTrying ? html`<p class="quiet">${text("profile.trying")}</p>` : nothing}
        ${this.error === null ? nothing : html`<p class="wrong">${text(this.error)}</p>`}
        ${this.note === null ? nothing : html`<p>${text(this.note)}</p>`}
        ${this.isLeftOver ? html`<p>${text("profile.add.not_done")}</p>` : nothing}
      </div>
      ${profile === null
        ? nothing
        : html`${this.passkeys(profile)} ${member === undefined ? nothing : this.passphrase(member)}
          ${this.destination(profile.destination)}`}
      ${member === undefined ? nothing : this.spoken()}
    `;
  }

  private passkeys({ passkeys, devices }: Profile): TemplateResult {
    return html`
      <h2>${text("profile.passkeys")}</h2>
      ${passkeys.length === 1 ? html`<p><strong>${text("notice.one_passkey")}</strong></p><p>${text(whyAnotherPasskey(this.member === undefined))}</p>` : nothing}
      <ul class="passkeys">
        ${passkeys.map(
          (one, place) => html`<li>
            <strong id=${`passkey-${place}`}>${text("profile.passkey.since", { when: new Date(one.registered_at) })}</strong>
            <p>${text(kindOf(one.is_synced))}</p>
            <p class="quiet">
              ${one.signed_in_at === undefined
                ? text("profile.passkey.unused")
                : text("profile.passkey.used", { when: new Date(one.signed_in_at) })}
            </p>
            ${passkeys.length === 1
              ? nothing
              : html`<button
                  type="button"
                  class="other"
                  aria-describedby=${`passkey-${place}`}
                  ?disabled=${this.isTrying}
                  @click=${() => this.takeAway(one)}
                >
                  ${text("profile.passkey.remove")}
                </button>`}
          </li>`,
        )}
      </ul>
      <p>${text("profile.add.how")}</p>
      <button type="button" ?disabled=${this.isTrying} @click=${this.add}>${text("profile.add")}</button>
      <p class="quiet">${text("profile.devices", { devices })}</p>
      ${this.member === undefined ? nothing : html`<p><a href="/devices" @click=${this.follow}>${text("devices.title")}</a></p>`}
    `;
  }

  private passphrase({ unlocked_minutes, has_household }: MemberAccount): TemplateResult {
    if (!has_household) {
      return html`
        <h2>${text("enroll.passphrase.field")}</h2>
        <p>${text("profile.passphrase.not_admitted")}</p>
        <p>${text("profile.passphrase.not_admitted.meanwhile")}</p>
      `;
    }
    return html`
      <h2>${text("enroll.passphrase.field")}</h2>
      ${unlocked_minutes === undefined
        ? html`<p>${text("profile.passphrase.locked")}</p>`
        : html`<p>${text("profile.passphrase")}</p>
            <button type="button" class="other" @click=${this.changePassphrase}>${text("passphrase.title")}</button>`}
    `;
  }

  private destination(own: OwnDestination | undefined): TemplateResult {
    return html`
      <h2>${text("profile.destination")}</h2>
      ${own === undefined
        ? html`<p>${text("profile.destination.none")}</p>`
        : html`<p>${text("profile.destination.server")}</p>
            <vilicus-foreign-text .foreign=${{ foreign: own.host }}></vilicus-foreign-text>
            <p class="quiet">${text("profile.destination.since", { when: new Date(own.confirmed_at) })}</p>
            ${own.is_failing ? html`<p class="wrong">${text("profile.destination.failing")}</p>` : nothing}`}
      <button type="button" class="other" @click=${this.changeDestination}>${text("alerts.change")}</button>
    `;
  }

  private spoken(): TemplateResult {
    return html`
      <fieldset>
        <legend>${text("enroll.language")}</legend>
        ${languages.map(
          (one) => html`<label class="choice">
            <input
              type="radio"
              name="language"
              .checked=${one === (this.chosen ?? language())}
              ?disabled=${this.isTrying}
              @change=${() => this.setSpoken(one)}
            />
            <span>${text(LANGUAGES[one])}</span>
          </label>`,
        )}
      </fieldset>
      <p class="quiet">${text("profile.language.everywhere")}</p>
    `;
  }
}
customElements.define("vilicus-profile", OwnAccount);
