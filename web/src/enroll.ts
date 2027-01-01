import { css, html, nothing, type TemplateResult } from "lit";

import { type Cbor, fieldsOf, type Foreign, textOf } from "./api/cbor.ts";
import { enrollmentMinutes, type NewMember, routes, type StepUpPrompt } from "./api/client-api.generated.ts";
import { change, isStepUpPrompt } from "./api/request.ts";
import { Component } from "./component.ts";
import { Confirm } from "./confirm.ts";
import { controls } from "./controls.ts";
import "./foreign.ts";
import { isLanguage, type Language, language } from "./language.ts";
import { beginMember } from "./passkey.ts";
import { enrollErrorKey } from "./setup.ts";
import { forgetTest } from "./setup-destination.ts";
import { steps } from "./setup-style.ts";
import { type TextKey, text } from "./text.ts";

/** What the page calls each language. */
const LANGUAGES = { fr: "enroll.language.french", en: "enroll.language.english" } as const satisfies Record<Language, TextKey>;

interface First {
  readonly called: Foreign;
  readonly spoken: Language;
}

/** Has the administrator confirm who founds the household. It is their own passkey, and that of the member comes next. */
class ConfirmEnrolling extends Confirm<First> {
  protected override readonly actionName: string = "administrator.enroll_member";

  protected override understand(parameters: Cbor): First {
    const field = fieldsOf(parameters, ["name", "language"]);
    const spoken = textOf(field("language")).foreign;
    if (!isLanguage(spoken)) {
      throw new RangeError("no language");
    }
    return { called: textOf(field("name")), spoken };
  }

  protected override describe({ called, spoken }: First): TemplateResult {
    return html`
      <p>${text("enroll.confirm.name")}</p>
      <vilicus-foreign-text .foreign=${called}></vilicus-foreign-text>
      <p>${text("enroll.confirm.language", { language: text(LANGUAGES[spoken]) })}</p>
      <p><strong>${text("enroll.confirm.for_good")}</strong></p>
      <p>${text("enroll.confirm.which")}</p>
    `;
  }
}
customElements.define("vilicus-confirm-enrolling", ConfirmEnrolling);

/** How far it is: what is typed, what the administrator confirms, and the passkey of the member. */
type Stage =
  | { readonly kind: "typing" }
  /** `isOver` when the Core takes no passkey for what it asked any more, and has to ask again. */
  | { readonly kind: "confirming"; readonly member: NewMember; readonly asked: StepUpPrompt; readonly isOver: boolean }
  | { readonly kind: "confirmed" };

/**
 * Has whoever is to be the first member say what they are called and which language they read, has the administrator
 * confirm it, and makes a passkey for the member. It sends `made` once this browser has the session of their enrollment.
 */
class Enroll extends Component {
  static override properties = {
    chosen: { state: true },
    stage: { state: true },
    error: { state: true },
    isMaking: { state: true },
  };

  static override styles = [
    controls,
    steps,
    css`
      input[type=text] {
        font-family: inherit;
      }
      h2:focus {
        outline: none;
      }
    `,
  ];

  /** The language they chose. */
  declare private chosen: Language;
  declare private stage: Stage;
  declare private error: TextKey | null;
  declare private isMaking: boolean;

  constructor() {
    super();
    this.chosen = language();
    this.stage = { kind: "typing" };
    this.error = null;
    this.isMaking = false;
  }

  private readonly takeFrench = (): void => {
    this.chosen = "fr";
  };

  private readonly takeEnglish = (): void => {
    this.chosen = "en";
  };

  private readonly ask = async (submit: Event): Promise<void> => {
    submit.preventDefault();
    await this.askFor({ name: this.renderRoot.querySelector("input")?.value ?? "", language: this.chosen });
  };

  private async askFor(member: NewMember): Promise<void> {
    if (this.isMaking) {
      return;
    }
    this.isMaking = true;
    this.error = null;
    const outcome = await change(routes.beginEnrollment, member, isStepUpPrompt);
    this.isMaking = false;
    if (outcome.kind === "answered") {
      this.stage = { kind: "confirming", member, asked: outcome.answer, isOver: false };
      return;
    }
    this.error = enrollErrorKey(outcome);
    if (this.stage.kind !== "typing") {
      await this.goBack();
    }
  }

  private readonly isOver = (): void => {
    if (this.stage.kind === "confirming") {
      this.stage = { ...this.stage, isOver: true };
    }
  };

  /** Another passkey can confirm it. */
  private readonly askAgain = async (): Promise<void> => {
    if (this.stage.kind === "confirming") {
      await this.askFor(this.stage.member);
      await this.updateComplete;
      await this.renderRoot.querySelector<ConfirmEnrolling>("vilicus-confirm-enrolling")?.focusTitle();
    }
  };

  /** What was typed is there still. */
  private readonly goBack = async (): Promise<void> => {
    this.stage = { kind: "typing" };
    await this.updateComplete;
    this.renderRoot.querySelector("input")?.focus();
  };

  private readonly isConfirmed = async (): Promise<void> => {
    if (this.stage.kind === "confirming") {
      this.stage = { kind: "confirmed" };
      await this.updateComplete;
      this.renderRoot.querySelector("h2")?.focus();
    }
  };

  private readonly make = async (): Promise<void> => {
    if (this.isMaking || this.stage.kind !== "confirmed") {
      return;
    }
    this.isMaking = true;
    this.error = null;
    const made = await beginMember();
    this.isMaking = false;
    if (made.kind === "answered") {
      forgetTest("member");
      this.dispatchEvent(new Event("made"));
      return;
    }
    this.error = enrollErrorKey(made);
    if (made.kind === "refused" && made.error.code === "registration.expired") {
      // It waited too long, and is confirmed again.
      await this.goBack();
    }
  };

  protected override render(): TemplateResult {
    // The form stays, out of sight, with what was typed.
    return html`${this.typing(this.stage.kind !== "typing")}${this.next()}`;
  }

  /** What comes after the form. */
  private next(): TemplateResult {
    switch (this.stage.kind) {
      case "typing":
        return html``;
      case "confirming":
        return html`
          <vilicus-confirm-enrolling .asked=${this.stage.asked} @confirmed=${this.isConfirmed} @over=${this.isOver}></vilicus-confirm-enrolling>
          ${this.stage.isOver
            ? html`<button type="button" ?disabled=${this.isMaking} @click=${this.askAgain}>${text("action.again")}</button>`
            : nothing}
          <button type="button" class="other" @click=${this.goBack}>${text("enroll.confirm.back")}</button>
        `;
      case "confirmed":
        return html`
          <h2 tabindex="-1">${text("enroll.confirmed")}</h2>
          <p>${text("enroll.confirmed.explanation")}</p>
          <div class="said" role="status">${this.said("passkey.asking")}</div>
          <button type="button" ?disabled=${this.isMaking} @click=${this.make}>${text("enroll.make")}</button>
        `;
    }
  }

  private typing(isHidden: boolean): TemplateResult {
    return html`
      <form ?hidden=${isHidden} @submit=${this.ask}>
        <p>
          <label for="name">${text("enroll.name")}</label>
          <input id="name" type="text" required autocomplete="off" spellcheck="false" aria-describedby="name-hint" />
        </p>
        <p id="name-hint" class="quiet">${text("enroll.name.hint")}</p>
        <fieldset>
          <legend>${text("enroll.language")}</legend>
          <label class="choice" for="fr">
            <input id="fr" type="radio" name="language" ?checked=${this.chosen === "fr"} @change=${this.takeFrench} />
            <span>${text("enroll.language.french")}</span>
          </label>
          <label class="choice" for="en">
            <input id="en" type="radio" name="language" ?checked=${this.chosen === "en"} @change=${this.takeEnglish} />
            <span>${text("enroll.language.english")}</span>
          </label>
        </fieldset>
        <h2>${text("enroll.before")}</h2>
        <ul>
          <li>${text("enroll.before.time")}</li>
          <li>${text("enroll.before.ends", enrollmentMinutes)}</li>
          <li>${text("enroll.before.two")}</li>
          <li>${text("enroll.before.administration")}</li>
        </ul>
        <div class="said" role="status">${this.said("setup.secret.trying")}</div>
        <button ?disabled=${this.isMaking}>${text("enroll.ask")}</button>
      </form>
    `;
  }

  private said(meanwhile: TextKey): TemplateResult {
    if (this.isMaking) {
      return html`<p class="quiet">${text(meanwhile)}</p>`;
    }
    return this.error === null ? html`` : html`<p class="wrong">${text(this.error)}</p>`;
  }
}

customElements.define("vilicus-enroll", Enroll);
