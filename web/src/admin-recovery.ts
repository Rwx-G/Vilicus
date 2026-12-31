import { html, type TemplateResult } from "lit";

import { routes } from "./api/client-api.generated.ts";
import { change, isNewPasskey, isRecoveryStep, read } from "./api/request.ts";
import { ByToken } from "./by-token.ts";
import { comeBack, type Made } from "./passkey.ts";
import { keptShut, recoveryErrorKey, unsettledKey } from "./recovery.ts";
import { mayHaveOpened } from "./setup.ts";
import { type TextKey, text } from "./text.ts";

/**
 * Lets an administrator who lost their passkeys make another one, with the admin token that root was given for the
 * recovery code (Story 8.5).
 */
class AdminRecovery extends ByToken {
  protected override readonly words = {
    commandKey: "recovery.command",
    codeKey: "recovery.step.code",
    stepKey: "recovery.step.token",
    labelKey: "recovery.token",
    mistypedKey: "recovery.token.mistyped",
    makeKey: "setup.admin.make",
  } as const;

  /** The passkey that was made and sent, of which it is not known whether it is stored. */
  private unsettled: Made | null = null;

  protected override async whatKeptShut(code: string): Promise<TextKey | null> {
    const outcome = await change(routes.openRecovery, { code }, isRecoveryStep);
    if (outcome.kind === "answered") {
      return null;
    }
    // The answer was lost, or the page was loaded again: this browser may have it all the same.
    const begun = mayHaveOpened(outcome) ? await read(routes.beginRecovery, isNewPasskey) : outcome;
    return begun.kind === "answered" ? null : recoveryErrorKey(keptShut(outcome, begun));
  }

  protected override readonly make = async (): Promise<void> => {
    if (this.isBusy) {
      return;
    }
    this.isBusy = true;
    this.error = null;
    const made = await comeBack(this.unsettled);
    this.isBusy = false;
    this.unsettled = null;
    if (made.kind === "unsettled") {
      this.error = unsettledKey(made);
      // Another try learns it, or the way starts at the server once more.
      this.isOpen = made.why === "no_answer";
      this.unsettled = this.isOpen ? made.made : null;
      return;
    }
    if (made.kind === "answered") {
      this.dispatchEvent(new Event("made"));
      return;
    }
    this.error = recoveryErrorKey(made);
    // The way starts at the server once more.
    this.isOpen = !(made.kind === "refused" && made.error.code === "setup.session_ended");
  };

  protected override beforehand(): TemplateResult {
    return html`
      <h2 tabindex="-1">${text("recovery.passkey")}</h2>
      <ul>
        <li>${text("recovery.passkey.former")}</li>
        <li>${text("recovery.passkey.browser")}</li>
        <li>${text("setup.admin.device")}</li>
      </ul>
    `;
  }
}

customElements.define("vilicus-admin-recovery", AdminRecovery);
