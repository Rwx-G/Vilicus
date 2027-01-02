import type { AccountNotice, ChosenName, Id, InstanceState, MemberAccount, PushServer } from "./api/client-api.generated.ts";
import type { Outcome } from "./api/request.ts";
import type { Language } from "./language.ts";
import { errorTextKey, type TextKey } from "./text.ts";

/** What the shell shows of the instance. */
export interface InstanceView {
  readonly title: TextKey;
  readonly explanation: TextKey;
  /**
   * Whether it is asked again: by itself after a while, when the page is seen again, when the member says so, or not
   * at all.
   */
  readonly again: "by_itself" | "when_seen" | "on_demand" | "never";
  /** What the member can do here, beside asking again. */
  readonly offer?: "sign_in" | "sign_out" | "prove" | "setup_code" | "setup_name" | "setup_check" | "setup_moved" | "setup_admin" | "setup_made" | "setup_server" | "setup_secret" | "setup_destination" | "change_destination" | "destination_again" | "replace_code" | "finished" | "administers" | "enroll" | "enroll_passphrase" | "enroll_secret" | "enroll_destination" | "unlock" | "unlocked";
  /** How often a member who is signed in is asked for their passkey again. */
  readonly proofMinutes?: number;
  /** The name that was chosen for the instance, to be checked. */
  readonly chosen?: ChosenName;
  /** What root types at the server, for the administrator who finishes the setup there. */
  readonly number?: string;
  /** What the member had better do, and need not. */
  readonly advice?: TextKey;
  /** What the member has to know of this host. */
  readonly warning?: TextKey;
  /** The member this is shown to. */
  readonly member?: MemberAccount;
  /** What every page says to whoever is signed in about their account. */
  readonly notices?: ReadonlyArray<AccountNotice>;
  /** Their id, which the Core names when what is told of them changed. */
  readonly own?: Id;
  /** The push server that a new member is offered. */
  readonly server?: PushServer;
  /** Until when the data of the member is open. */
  readonly unlockedUntil?: Date;
  /** When the time to end the enrollment is over, for a member whom another one adds. By the clock of this device. */
  readonly overAt?: number;
  /** The language this is told in: that of the member, or the one the browser prefers. The one there is, without it. */
  readonly language?: Language | "of_browser";
  /** The name the instance has, for whoever set it up at its address. */
  readonly host?: string;
}

export const asking: InstanceView = {
  title: "instance.asking",
  explanation: "instance.asking.explanation",
  again: "never",
};

/** The instance has no administrator, and the setup is not at this address. */
export const notSetUp: InstanceView = {
  title: "instance.not_set_up",
  explanation: "instance.not_set_up.explanation",
  again: "by_itself",
};

/** Time between two questions. `[ASSUMPTION]`: no document fixes it. */
export const AGAIN_MS = 10_000;

/** How long a page that asked says nothing before its first answer. `[ASSUMPTION]`; web/src/client.css has it too. */
export const SILENCE_MS = 500;

/** The state of an instance that has no administrator, or `null` for one where a member can sign in. */
export function viewOf(outcome: Outcome<InstanceState>): InstanceView | null {
  if (outcome.kind !== "answered") {
    return unavailable(outcome);
  }
  return outcome.answer.bootstrap_complete ? null : notSetUp;
}

/** What a member is told when an answer they need did not come. */
export function unavailable(outcome: Exclude<Outcome<never>, { kind: "answered" }>): InstanceView {
  // Without a signature nothing was asked, where one is needed. That is told by who asked.
  if (outcome.kind !== "refused") {
    return {
      title: "instance.unreachable",
      explanation: "instance.unreachable.explanation",
      again: "by_itself",
    };
  }
  const { retry_class } = outcome.error;
  const explanation = errorTextKey(outcome.error);
  switch (retry_class) {
    case "retryable":
      return { title: "instance.unavailable", explanation, again: "by_itself" };
    case "not_retryable":
      return { title: "instance.failed", explanation, again: "never" };
    default:
      // The request only read, or ended a session: nothing could be done twice, and there is nothing to check first.
      return { title: "instance.failed", explanation: "error.retryable", again: "on_demand" };
  }
}
