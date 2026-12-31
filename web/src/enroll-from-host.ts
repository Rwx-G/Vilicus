import { html, type TemplateResult } from "lit";

import { enrollmentMinutes, type NewMember, routes } from "./api/client-api.generated.ts";
import { change, isNewMember, isNewPasskey, read } from "./api/request.ts";
import { ByToken } from "./by-token.ts";
import { enrollFromHost } from "./passkey.ts";
import { hostErrorKey, keptShut } from "./recovery.ts";
import { mayHaveOpened } from "./setup.ts";
import { type TextKey, text } from "./text.ts";

/**
 * Lets the first member make their passkey, with the enrollment token that root was given for the admin recovery code
 * (Story 9.2). What comes after it is the enrollment that the administration begins.
 */
class EnrollFromHost extends ByToken {
  protected override readonly words = {
    commandKey: "enroll_host.command",
    codeKey: "enroll_host.step.code",
    stepKey: "enroll_host.step.token",
    labelKey: "enroll_host.token",
    mistypedKey: "enroll_host.token.mistyped",
    makeKey: "enroll_host.make",
  } as const;

  /** Whom root named; not known when the answer to the token was lost. */
  private named: NewMember["name"] | undefined;

  protected override async whatKeptShut(code: string): Promise<TextKey | null> {
    const outcome = await change(routes.openHostEnrollment, { code }, isNewMember);
    if (outcome.kind === "answered") {
      this.named = outcome.answer.name;
      return null;
    }
    // The answer was lost, or the page was loaded again: this browser may have it all the same.
    const begun = mayHaveOpened(outcome) ? await read(routes.beginHostEnrollment, isNewPasskey) : outcome;
    if (begun.kind !== "answered") {
      return hostErrorKey(keptShut(outcome, begun));
    }
    this.named = begun.answer.name;
    return null;
  }

  protected override readonly make = async (): Promise<void> => {
    if (this.isBusy) {
      return;
    }
    this.isBusy = true;
    this.error = null;
    const made = await enrollFromHost(this.named);
    this.isBusy = false;
    if (made.kind === "answered") {
      this.dispatchEvent(new Event("made"));
      return;
    }
    if (made.kind === "other_name") {
      // Another tab of this browser brought another token. Nobody makes a passkey under a name they did not see.
      this.named = made.name;
      this.error = "enroll_host.other_name";
      return;
    }
    this.error = hostErrorKey(made);
    // The way starts at the server once more.
    this.isOpen = !(made.kind === "refused" && made.error.code === "setup.session_ended");
  };

  protected override beforehand(): TemplateResult {
    return html`
      <h2 tabindex="-1">${text("enroll_host.passkey", { name: this.named ?? "" })}</h2>
      <ul>
        <li>${text("enroll_host.passkey.self")}</li>
        <li>${text("enroll.before.time")}</li>
        <li>${text("enroll.before.ends", enrollmentMinutes)}</li>
        <li>${text("enroll_host.passkey.browser")}</li>
      </ul>
    `;
  }
}

customElements.define("vilicus-enroll-from-host", EnrollFromHost);
