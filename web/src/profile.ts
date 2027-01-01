import { css, html, nothing, type TemplateResult } from "lit";

import { bytesOf, type Cbor, fieldsOf } from "./api/cbor.ts";
import {
  type MemberAccount,
  type OwnDestination,
  type OwnPasskey,
  type Profile,
  routes,
  type SessionState,
  type StepUpPrompt,
} from "./api/client-api.generated.ts";
import { change, isProfile, isSessionState, isStepUpPrompt, type Outcome, read } from "./api/request.ts";
import { base64UrlFromBytes } from "./api/values.ts";
import "./change-passphrase.ts";
import { Component } from "./component.ts";
import { Confirm } from "./confirm.ts";
import { controls } from "./controls.ts";
import "./foreign.ts";
import { type Language, language, languages } from "./language.ts";
import { type AnotherFailure, makeAnother } from "./passkey.ts";
import "./setup-destination.ts";
import { steps } from "./setup-style.ts";
import { errorTextKey, type TextKey, text, unsignedTextKey } from "./text.ts";

/** What the page calls each language. */
const LANGUAGES = { fr: "enroll.language.french", en: "enroll.language.english" } as const satisfies Record<Language, TextKey>;

/** Whether whoever keeps a passkey may copy it, which says where to look for it. */
const kindOf = (isSynced: boolean): TextKey => (isSynced ? "profile.passkey.synced" : "profile.passkey.bound");

interface Added {
  readonly isSynced: boolean;
}

/** Asks whoever is signed in to confirm that a passkey is theirs, with one that they had before. */
class ConfirmPasskey extends Confirm<Added> {
  protected override readonly actionName: string = "member.add_passkey";

  protected override understand(parameters: Cbor): Added {
    const field = fieldsOf(parameters, ["credential", "public_key", "user_handle", "sign_count", "backup_eligible", "backed_up"]);
    const isSynced = field("backup_eligible");
    if (typeof isSynced !== "boolean") {
      throw new RangeError("it does not say what passkey it is");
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
}
customElements.define("vilicus-confirm-passkey", ConfirmPasskey);

/** The same for the removal of one. Which one it is comes from what is signed, and what is said of it from the list. */
class ConfirmPasskeyRemoval extends Confirm<string> {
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

  protected override understand(parameters: Cbor): string {
    return base64UrlFromBytes(bytesOf(fieldsOf(parameters, ["credential"])("credential")));
  }

  protected override describe(credential: string): TemplateResult {
    const one = this.held?.find((held) => held.credential === credential);
    return html`
      <p>${text("profile.remove.confirm")}</p>
      ${one === undefined ? nothing : html`<p>${text("profile.passkey.since", { when: new Date(one.registered_at) })}</p>`}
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
  | { readonly kind: "adding"; readonly asked: StepUpPrompt }
  | { readonly kind: "removing"; readonly asked: StepUpPrompt }
  | { readonly kind: "passphrase" }
  | { readonly kind: "destination" };

/**
 * The account of whoever is signed in, a member or the administrator (Story 9.9): their passkeys, their passphrase, where they
 * are alerted and their language. It sends `changed` when what the other pages say of them may be another, and what
 * `<vilicus-change-passphrase>` sends when a passkey is due or their data is locked.
 */
class OwnAccount extends Component {
  static override properties = {
    member: { attribute: false },
    whenTold: { attribute: false },
    profile: { state: true },
    doing: { state: true },
    error: { state: true },
    isTrying: { state: true },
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
  /** Is given what the Core says of the session after a change of the language. */
  declare whenTold: (answer: SessionState) => void;
  /** `null` until it was told. */
  declare private profile: Profile | null;
  declare private doing: Doing | null;
  declare private error: TextKey | null;
  declare private isTrying: boolean;

  constructor() {
    super();
    this.member = undefined;
    this.whenTold = () => undefined;
    this.profile = null;
    this.doing = null;
    this.error = null;
    this.isTrying = false;
  }

  override connectedCallback(): void {
    super.connectedCallback();
    void this.readIt();
  }

  private async readIt(): Promise<void> {
    const outcome = await read(routes.profile, isProfile);
    if (outcome.kind === "answered") {
      this.profile = outcome.answer;
    } else {
      this.error = reasonOf(outcome);
    }
  }

  /** Asks for something that is to be confirmed then. */
  private async begin(kind: "adding" | "removing", ask: () => Promise<Outcome<StepUpPrompt> | AnotherFailure>): Promise<void> {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.error = null;
    const outcome = await ask();
    this.isTrying = false;
    if (outcome.kind === "answered") {
      this.doing = { kind, asked: outcome.answer };
    } else {
      this.error = reasonOf(outcome);
    }
  }

  private readonly add = (): Promise<void> => this.begin("adding", () => makeAnother(this.member?.name));

  private readonly takeAway = ({ credential }: OwnPasskey): Promise<void> =>
    this.begin("removing", () => change(routes.removePasskey, { credential }, isStepUpPrompt));

  private readonly changePassphrase = (): Promise<void> => this.turnTo({ kind: "passphrase" });

  private readonly changeDestination = (): Promise<void> => this.turnTo({ kind: "destination" });

  private async turnTo(doing: Doing | null): Promise<void> {
    this.doing = doing;
    this.error = null;
    await this.updateComplete;
    this.renderRoot.querySelector("h1")?.focus();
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
  };

  /** What the page of the passphrase cannot go on with is for the one around this. */
  private readonly isUnproven = (): void => this.passOn("unproven");

  private readonly isExhausted = (): void => this.passOn("exhausted");

  private readonly isOver = (): void => this.passOn("over");

  private passOn(what: "unproven" | "exhausted" | "over"): void {
    this.doing = null;
    this.dispatchEvent(new Event(what));
  }

  private async setSpoken(chosen: Language): Promise<void> {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.error = null;
    const outcome = await change(routes.setLanguage, { language: chosen }, isSessionState);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      this.whenTold(outcome.answer);
    } else {
      this.error = reasonOf(outcome);
    }
  }

  protected override render(): TemplateResult {
    return this.doing === null ? this.account() : this.done(this.doing);
  }

  private done(doing: Doing): TemplateResult {
    switch (doing.kind) {
      case "adding":
        return html`<vilicus-confirm-passkey .asked=${doing.asked} @confirmed=${this.hasChanged}></vilicus-confirm-passkey>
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
            @changed=${this.hasChanged}
            @exhausted=${this.isExhausted}
            @unproven=${this.isUnproven}
            @over=${this.isOver}
          ></vilicus-change-passphrase>
          ${this.wayBack()}`;
      case "destination":
        return html`<h1 tabindex="-1">${text("alerts.change")}</h1>
          <p>${text("alerts.change.explanation")}</p>
          <vilicus-setup-destination .ofMember=${this.member !== undefined} @kept=${this.destinationIsKept}></vilicus-setup-destination>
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
      <div class="said" role="status">
        ${this.isTrying ? html`<p class="quiet">${text("profile.trying")}</p>` : nothing}
        ${this.error === null ? nothing : html`<p class="wrong">${text(this.error)}</p>`}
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
      ${passkeys.length === 1 ? html`<p><strong>${text("notice.one_passkey")}</strong></p><p>${text("notice.one_passkey.why")}</p>` : nothing}
      <ul class="passkeys">
        ${passkeys.map(
          (one) => html`<li>
            <strong>${text("profile.passkey.since", { when: new Date(one.registered_at) })}</strong>
            <p>${text(kindOf(one.is_synced))}</p>
            <p class="quiet">
              ${one.signed_in_at === undefined
                ? text("profile.passkey.unused")
                : text("profile.passkey.used", { when: new Date(one.signed_in_at) })}
            </p>
            ${passkeys.length === 1
              ? nothing
              : html`<button type="button" class="other" ?disabled=${this.isTrying} @click=${() => this.takeAway(one)}>
                  ${text("profile.passkey.remove")}
                </button>`}
          </li>`,
        )}
      </ul>
      <p>${text("profile.add.how")}</p>
      <button type="button" ?disabled=${this.isTrying} @click=${this.add}>${text("profile.add")}</button>
      <p class="quiet">${text("profile.devices", { devices })}</p>
    `;
  }

  private passphrase({ unlocked_minutes }: MemberAccount): TemplateResult {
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
              .checked=${one === language()}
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
