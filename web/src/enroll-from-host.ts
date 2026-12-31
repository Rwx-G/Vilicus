import { html, nothing, type TemplateResult } from "lit";

import { enrollmentMinutes, type NewMember, routes } from "./api/client-api.generated.ts";
import { change, isNamedMember, isNewPasskey, read } from "./api/request.ts";
import { ByToken } from "./by-token.ts";
import { hasEnrolledMember } from "./device.ts";
import { enrollFromHost } from "./passkey.ts";
import { hostErrorKey, keptShut } from "./recovery.ts";
import { mayHaveOpened } from "./setup.ts";
import { type TextKey, text } from "./text.ts";
import "./time-left.ts";

/**
 * Lets a new member make their passkey, with the enrollment token that the server gave: the first member, for the admin
 * recovery code (Story 9.2), or an adult who is added, for the passphrase of another one (Story 9.5). What comes after it
 * is the enrollment that the administration begins too.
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
  /**
   * When the time for the whole enrollment is over, by the clock of this device: `null` for the first member, who has none
   * but that of their session, and `undefined` when the answer that says so was lost.
   */
  private overAt: number | null | undefined;

  protected override async whatKeptShut(code: string): Promise<TextKey | null> {
    // The key this browser has for a member is the only one they sign in with here. Nobody else's takes its place, and
    // the token is not spent to say so.
    if (await hasEnrolledMember()) {
      return "enroll_host.taken";
    }
    const outcome = await change(routes.openHostEnrollment, { code }, isNamedMember);
    if (outcome.kind === "answered") {
      const { member, seconds_left } = outcome.answer;
      this.named = member.name;
      this.overAt = seconds_left === undefined ? null : Date.now() + seconds_left * 1000;
      return null;
    }
    // The answer was lost, or the page was loaded again: this browser may have it all the same.
    const begun = mayHaveOpened(outcome) ? await read(routes.beginHostEnrollment, isNewPasskey) : outcome;
    if (begun.kind !== "answered") {
      return hostErrorKey(keptShut(outcome, begun));
    }
    this.named = begun.answer.name;
    this.overAt = undefined;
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
      this.overAt = undefined;
      this.error = "enroll_host.other_name";
      return;
    }
    this.error = hostErrorKey(made);
    // The way starts at the server once more.
    this.isOpen = !(made.kind === "refused" && made.error.code === "setup.session_ended");
  };

  protected override beforehand(): TemplateResult {
    const { overAt } = this;
    return html`
      <h2 tabindex="-1">${text("enroll_host.passkey", { name: this.named ?? "" })}</h2>
      ${typeof overAt === "number" ? html`<vilicus-time-left .overAt=${overAt}></vilicus-time-left>` : nothing}
      <ul>
        <li>${text("enroll_host.passkey.self")}</li>
        <li>${text("enroll.before.time")}</li>
        ${overAt === null ? html`<li>${text("enroll.before.ends", enrollmentMinutes)}</li>` : nothing}
        <li>${text("enroll_host.passkey.browser")}</li>
      </ul>
    `;
  }
}

customElements.define("vilicus-enroll-from-host", EnrollFromHost);
