import { css, html, type TemplateResult } from "lit";

import { Component } from "./component.ts";
import { controls } from "./controls.ts";
import { type Language, language } from "./language.ts";
import { beginMember } from "./passkey.ts";
import { enrollErrorKey } from "./setup.ts";
import { steps } from "./setup-style.ts";
import { type TextKey, text } from "./text.ts";

/**
 * Has whoever is to be the first member say what they are called and which language they read, and make a passkey. It
 * sends `made` once this browser has the session of their enrollment.
 */
class Enroll extends Component {
  static override properties = {
    chosen: { state: true },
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
    `,
  ];

  /** The language they chose. */
  declare private chosen: Language;
  declare private error: TextKey | null;
  declare private isMaking: boolean;

  constructor() {
    super();
    this.chosen = language();
    this.error = null;
    this.isMaking = false;
  }

  private readonly takeFrench = (): void => {
    this.chosen = "fr";
  };

  private readonly takeEnglish = (): void => {
    this.chosen = "en";
  };

  private readonly make = async (submit: Event): Promise<void> => {
    submit.preventDefault();
    if (this.isMaking) {
      return;
    }
    this.isMaking = true;
    this.error = null;
    const typed = this.renderRoot.querySelector("input")?.value ?? "";
    const made = await beginMember({ name: typed, language: this.chosen });
    this.isMaking = false;
    if (made.kind === "answered") {
      this.dispatchEvent(new Event("made"));
      return;
    }
    this.error = enrollErrorKey(made);
  };

  protected override render(): TemplateResult {
    return html`
      <form @submit=${this.make}>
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
          <li>${text("enroll.before.two")}</li>
          <li>${text("enroll.before.administration")}</li>
        </ul>
        <div class="said" role="status">${this.said()}</div>
        <button ?disabled=${this.isMaking}>${text("enroll.make")}</button>
      </form>
    `;
  }

  private said(): TemplateResult {
    if (this.isMaking) {
      return html`<p class="quiet">${text("passkey.asking")}</p>`;
    }
    return this.error === null ? html`` : html`<p class="wrong">${text(this.error)}</p>`;
  }
}

customElements.define("vilicus-enroll", Enroll);
