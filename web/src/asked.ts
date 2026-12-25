import { bytesOf, type Cbor, decodeCbor, fieldsOf, textOf } from "./api/cbor.ts";
import type { StepUpPrompt } from "./api/client-api.generated.ts";
import { bytesFromBase64Url } from "./api/values.ts";

/** An action a member confirms, as the bytes the Core executes say it. */
export interface Reading<What> {
  /** The prompt these bytes came in. It is a copy: what is confirmed does not change after it was shown. */
  readonly given: StepUpPrompt;
  readonly what: What;
}

/**
 * What `asked` holds, if it is the action `actionName` and `understand` makes something of its parameters. Otherwise
 * `null`: a client that cannot say what an action does has nothing to have confirmed.
 */
export function readingOf<What>(
  asked: StepUpPrompt,
  actionName: string,
  understand: (parameters: Cbor) => What,
): Reading<What> | null {
  const given = { ...asked };
  try {
    const field = fieldsOf(decodeCbor(bytesFromBase64Url(given.request)), ["id", "member", "action", "parameters"]);
    if (textOf(field("action")).foreign !== actionName) {
      return null;
    }
    return { given, what: understand(decodeCbor(bytesOf(field("parameters")))) };
  } catch {
    return null;
  }
}
