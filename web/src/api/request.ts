import type { ApiError, Id, InstanceState } from "./client-api.generated.ts";

/** What came of a request. */
export type Outcome<Answer> =
  | { readonly kind: "answered"; readonly answer: Answer }
  | { readonly kind: "refused"; readonly error: ApiError }
  /** No answer, or one that is neither of the declared type nor a declared error. */
  | { readonly kind: "no_answer" };

/** A route that changes nothing, so that its request may be sent again whatever came of it. */
export interface ReadingRoute {
  readonly method: "GET";
  readonly path: string;
  readonly takesId: boolean;
  readonly changesState: false;
}

/** How long an answer may take. `[ASSUMPTION]`: longer than the Gateway waits for the Core. */
const ANSWER_MS = 30_000;

/** Asks the Gateway. `isAnswer` is what makes the answer one of its type: the compiler has not seen it. A route
 * that takes an id is given it. */
export async function read<Route extends ReadingRoute, Answer>(
  route: Route,
  isAnswer: (value: unknown) => value is Answer,
  ...id: Route["takesId"] extends true ? [Id] : []
): Promise<Outcome<Answer>> {
  try {
    const response = await fetch([route.path, ...id].join("/"), {
      method: route.method,
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(ANSWER_MS),
    });
    const body: unknown = await response.json();
    if (response.ok) {
      return isAnswer(body) ? { kind: "answered", answer: body } : { kind: "no_answer" };
    }
    return isApiError(body) ? { kind: "refused", error: body } : { kind: "no_answer" };
  } catch {
    return { kind: "no_answer" };
  }
}

export function isInstanceState(value: unknown): value is InstanceState {
  return hasFields(value) && typeof value["bootstrap_complete"] === "boolean";
}

function isApiError(value: unknown): value is ApiError {
  return (
    hasFields(value) &&
    typeof value["code"] === "string" &&
    typeof value["message_key"] === "string" &&
    typeof value["retry_class"] === "string"
  );
}

export function hasFields(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}
