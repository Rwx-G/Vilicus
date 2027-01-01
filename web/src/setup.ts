import type { SessionState, SetupMark, SetupState } from "./api/client-api.generated.ts";
import type { Outcome } from "./api/request.ts";
import { type InstanceView, notSetUp, unavailable } from "./instance.ts";
import type { NoAssertion, OtherAccount } from "./passkey.ts";
import { signInView } from "./session.ts";
import { errorTextKey, type TextKey, unsignedTextKey } from "./text.ts";

const codeNeeded: InstanceView = {
  title: "setup.code_needed",
  explanation: "setup.code_needed.explanation",
  again: "when_seen",
  offer: "setup_code",
};

const nameNeeded: InstanceView = {
  title: "setup.name_needed",
  explanation: "setup.name_needed.explanation",
  again: "when_seen",
  offer: "setup_name",
};

/** The operator wants another name than the one they chose. What they type does not go when the page is seen again. */
export const otherName: InstanceView = { ...nameNeeded, again: "never" };

const adminNeeded: InstanceView = {
  title: "setup.admin_needed",
  explanation: "setup.admin_needed.explanation",
  again: "when_seen",
  offer: "setup_admin",
};

/**
 * The instance has its administrator, whom this browser may be. The sign-in shows it, once the host says when, and in a
 * page that the Gateway sent since it was started again: this one offers none.
 */
export const administratorMade: InstanceView = {
  title: "setup.admin_made",
  explanation: "setup.admin_made.explanation",
  again: "never",
  offer: "setup_made",
};

/** The administrator is back, and nothing is theirs before the server checked them. */
export const administratorBack: InstanceView = {
  title: "setup.admin_made",
  explanation: "recovery.made.explanation",
  again: "never",
  offer: "setup_made",
};

/**
 * Whether this page is at the name of the instance. The setup has a port of its own at the address, and browsers write
 * no port of a page on that of HTTPS.
 */
export function isAtName(): boolean {
  return location.port === "";
}

/**
 * What came of a sign-in while root did not confirm yet who the administrator is: nobody but the operator has a passkey
 * here then, so one that is not accepted is no passkey they chose wrong.
 */
export function firstSignInView(outcome: Outcome<SessionState> | NoAssertion | OtherAccount): InstanceView {
  const isAnothers =
    outcome.kind === "refused" && ["login.refused", "device.not_paired", "device.refused"].includes(outcome.error.code);
  return isAnothers
    ? { title: "setup.made.refused", explanation: "setup.made.refused.explanation", again: "never" }
    : signInView(outcome);
}

/** How far the setup is for this browser. The Gateway has it where the instance is set up alone. */
export function setupView(outcome: Outcome<SetupState>): InstanceView {
  if (outcome.kind !== "answered") {
    const isElsewhere = outcome.kind === "refused" && outcome.error.code === "gateway.not_found";
    return isElsewhere ? notSetUp : unavailable(outcome);
  }
  const { answer } = outcome;
  switch (answer.kind) {
    case "code_needed":
      return codeNeeded;
    case "name_needed":
      return nameNeeded;
    case "name_chosen":
      return {
        title: "setup.name_chosen",
        explanation: "setup.name_chosen.explanation",
        again: "when_seen",
        offer: "setup_check",
        chosen: answer.value,
      };
    case "named":
      if (!isAtName()) {
        return named(answer.value.name);
      }
      return answer.value.is_swap_accepted === true ? { ...adminNeeded, warning: "setup.swap_accepted" } : adminNeeded;
  }
}

/** The instance has its name. The page at the address ends, so nothing is asked there any more. */
export function named(host: string): InstanceView {
  return {
    title: "setup.named",
    explanation: "setup.named.explanation",
    again: "never",
    offer: "setup_moved",
    host,
  };
}

/** What a name was understood as, or what is wrong with it. */
export type Understood =
  | { readonly kind: "name"; readonly host: string }
  | { readonly kind: "refused"; readonly why: TextKey };

/**
 * The name in `typed`, as a browser has it in an address: lower case, `xn--` for another script, no final dot. Somebody
 * may paste the whole address, but no port and no path, which the instance would not have. The Core looks at it again.
 */
export function understood(typed: string): Understood {
  const refused = { kind: "refused", why: "error.setup.name_refused" } as const;
  const trimmed = typed.trim();
  const address = trimmed.includes("://") ? trimmed : `https://${trimmed}`;
  if (!URL.canParse(address)) {
    return refused;
  }
  const url = new URL(address);
  if (url.href !== `https://${url.hostname}/`) {
    return refused;
  }
  const host = url.hostname.replaceAll(/\.$/g, "");
  if (/^\[|^[\d.]+$/.test(host)) {
    return { kind: "refused", why: "error.setup.name_is_address" };
  }
  return host.includes(".") ? { kind: "name", host } : refused;
}

/** What the operator is told when no mark came from the name. Whatever kept it away, the browser does not say it. */
export function markErrorKey(outcome: Exclude<Outcome<SetupMark>, { kind: "answered" }>): TextKey {
  return outcome.kind === "refused" ? errorTextKey(outcome.error) : "setup.not_reached";
}

/** What the operator is told of a name that was not taken. */
export function nameErrorKey(outcome: Failure): TextKey {
  return isInDoubt(outcome) ? "setup.name_in_doubt" : refusedKey(outcome);
}

/**
 * Whether a code that did not open the setup may have done so all the same: its answer was lost, or it was sent twice.
 * The setup itself then says whether this browser has it, before anybody is told that somebody else might.
 */
export function mayHaveOpened(outcome: Failure): boolean {
  const isUsed = outcome.kind === "refused" && outcome.error.code === "setup.code_used";
  return isUsed || isInDoubt(outcome);
}

/** Why the first administrator was not made. */
export type AdministratorFailure = Failure | NoAssertion;

/** What the administrator is told when a step of the secret was refused. */
export const secretErrorKey = (outcome: Failure): TextKey => refusedKey(outcome);

/**
 * What a new member is told when a step of their enrollment was refused. They have no account to sign in to yet, and no
 * command gives them the code of a setup. A session that is over does not say that they are no member: the last step may
 * be done in another tab, and root ends the sessions of a member who is checked.
 */
export function enrollStepErrorKey(outcome: Failure): TextKey {
  const isRefused = (code: string): boolean => outcome.kind === "refused" && outcome.error.code === code;
  if (isRefused("setup.code_expired")) {
    return "enroll.too_late";
  }
  const isElsewhere = isRefused("session.ended") || (outcome.kind === "unsigned" && outcome.why === "no_session");
  return isElsewhere ? "enroll.elsewhere" : refusedKey(outcome);
}

/** What a member is told when the passphrase they chose instead of theirs was refused. */
export const passphraseErrorKey = (outcome: Failure): TextKey => refusedKey(outcome);

/** What a member is told when their data was not unlocked, or not locked. */
export const unlockErrorKey = (outcome: Failure): TextKey => refusedKey(outcome);

/** What whoever enrolls the first member is told when there is no passkey for them. */
export function enrollErrorKey(failure: AdministratorFailure): TextKey {
  switch (failure.kind) {
    case "not_given":
      return "setup.admin.not_given";
    case "other_address":
      return "passkey.other_address";
    case "no_passkeys":
      return "passkey.none";
    case "unsigned":
      return unsignedTextKey(failure);
    default:
      return isInDoubt(failure) ? "enroll.in_doubt" : refusedKey(failure);
  }
}

/** What whoever pairs this browser is told when its key was not taken (Story 9.7). */
export function pairErrorKey(failure: Failure): TextKey {
  if (failure.kind === "refused") {
    switch (failure.error.code) {
      case "pairing.code_mistyped":
        return "pair.code.mistyped";
      case "pairing.code_refused":
        return "pair.code.refused";
      case "setup.too_many_tries":
        return "pair.too_many_tries";
    }
  }
  // The same code and key are answered as the first time.
  return failure.kind !== "unsigned" && isInDoubt(failure) ? "pair.in_doubt" : refusedKey(failure);
}

/** So many that a random byte gives each as often, and none that is read as another. */
const SYMBOLS = "abcdefghijkmnpqrstuvwxyz23456789";
const GROUPS = 5;
const GROUP = 5;

/** A topic that nobody guesses: whoever knows it reads the alerts. It is typed on a phone, so it is in groups. */
export function newTopic(): string {
  const groups = Array.from({ length: GROUPS }, () => {
    const random = crypto.getRandomValues(new Uint8Array(GROUP));
    return Array.from(random, (byte) => {
      const place = byte % SYMBOLS.length;
      return SYMBOLS.slice(place, place + 1);
    }).join("");
  });
  return groups.join("-");
}

/** What the administrator is told when nothing goes to where they want to be alerted. */
export const alertsErrorKey = (outcome: Failure): TextKey => refusedKey(outcome);

/** What the operator is told of it. */
export function administratorErrorKey(failure: AdministratorFailure): TextKey {
  switch (failure.kind) {
    case "not_given":
      return "setup.admin.not_given";
    case "other_address":
      return "passkey.other_address";
    case "no_passkeys":
      return "passkey.none";
    case "unsigned":
      return failure.why === "no_storage" ? "setup.admin.no_storage" : unsignedTextKey(failure);
    default:
      return isInDoubt(failure) ? "setup.admin.in_doubt" : refusedKey(failure);
  }
}

/** What the person is told of a code that did not open the setup. */
export function codeErrorKey(outcome: Failure): TextKey {
  return isInDoubt(outcome) ? "setup.code_in_doubt" : refusedKey(outcome);
}

export type Failure = Exclude<Outcome<never>, { kind: "answered" }>;

/** Whether what was asked may have been done. */
export function isInDoubt(outcome: Failure): boolean {
  return outcome.kind === "no_answer" || (outcome.kind === "refused" && outcome.error.retry_class === "unknown_outcome");
}

function refusedKey(outcome: Failure): TextKey {
  switch (outcome.kind) {
    case "unsigned":
      return unsignedTextKey(outcome);
    case "refused":
      // The page at the address, which the general text leads to, ended with the name.
      return outcome.error.code === "setup.too_many_tries" && isAtName()
        ? "setup.too_many_tries.at_name"
        : errorTextKey(outcome.error);
    default:
      return "error.unknown_outcome";
  }
}
