import type { AuditedAction } from "./api/client-api.generated.ts";
import type { TextKey } from "./text.ts";

/** Who acted, where it was not the member who reads. */
const PRINCIPALS = {
  Member: "audit.by.Member",
  Cli: "audit.by.Cli",
  AiTask: "audit.by.AiTask",
  Plugin: "audit.by.Plugin",
  Event: "audit.by.Event",
  Rule: "audit.by.Rule",
  Display: "audit.by.Display",
  Adapter: "audit.by.Adapter",
  Playbook: "audit.by.Playbook",
} as const satisfies Record<AuditedAction["principal"], TextKey>;

/** Of a version that knows more than this one, the kind may be one that this one does not. */
export const isKnown = <Known extends object>(known: Known, key: PropertyKey): key is keyof Known => Object.hasOwn(known, key);

/** Who did what an entry says, for the member who reads it. */
export function whoOf({ principal, whose }: Pick<AuditedAction, "principal" | "whose">): TextKey {
  switch (whose.kind) {
    case "at_host":
      return "audit.by.at_host";
    case "itself":
      return "audit.by.itself";
    case "somebody_else":
      return "audit.by.somebody_else";
    case "own":
    case "administrator":
      if (principal === "Member") {
        return whose.kind === "own" ? "audit.by.you" : "audit.by.administrator";
      }
  }
  return isKnown(PRINCIPALS, principal) ? PRINCIPALS[principal] : "audit.by.Member";
}
