import { type KillSwitchScope, routes } from "./api/client-api.generated.ts";
import { changeAtOnce, isKillSwitchScope } from "./api/request.ts";
import { errorTextKey, type TextKey, unsignedTextKey } from "./text.ts";

const EVERYTHING: KillSwitchScope = { kind: "everything" };

/**
 * Has the Core stop everything that acts for the members, past whatever else this browser asks for (FR-30, Story 10.9).
 * Gives what to say where the Core did not say that it is done and stored. Whoever does not know may ask again: a second
 * time does no harm.
 */
export async function stopEverything(): Promise<TextKey | null> {
  const outcome = await changeAtOnce(routes.triggerKillSwitch, EVERYTHING, isKillSwitchScope);
  switch (outcome.kind) {
    case "answered":
      return null;
    case "refused":
      return outcome.error.retry_class === "unknown_outcome" ? "stop.in_doubt" : errorTextKey(outcome.error);
    case "unsigned":
      return unsignedTextKey(outcome);
    case "no_answer":
      return "stop.in_doubt";
  }
}
