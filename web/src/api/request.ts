import type {
  ApiError,
  Call,
  Id,
  InstanceState,
  LoginChallenge,
  LogoutScope,
  SessionState,
  SetupState,
  StepUpResult,
} from "./client-api.generated.ts";
import { newCallId } from "./values.ts";

/** What came of a request. */
export type Outcome<Answer> =
  | { readonly kind: "answered"; readonly answer: Answer }
  | { readonly kind: "refused"; readonly error: ApiError }
  /** No answer, or one that is neither of the declared type nor a declared error. */
  | { readonly kind: "no_answer" };

/** A route that changes nothing, so that its request may be sent again whatever came of it. */
export interface ReadingRoute {
  readonly method: "GET" | "POST";
  readonly path: string;
  readonly takesId: boolean;
  readonly changesState: false;
}

/** A route that changes something, and is sent a call. */
export interface ChangingRoute {
  readonly method: "POST" | "PUT" | "PATCH" | "DELETE";
  readonly path: string;
  readonly changesState: true;
}

/** How long an answer may take. `[ASSUMPTION]`: longer than the Gateway waits for the Core. */
const ANSWER_MS = 30_000;

/** Asks the Gateway. `isAnswer` is what makes the answer one of its type: the compiler has not seen it. A route
 * that takes an id is given it. */
export function read<Route extends ReadingRoute, Answer>(
  route: Route,
  isAnswer: (value: unknown) => value is Answer,
  ...id: Route["takesId"] extends true ? [Id] : []
): Promise<Outcome<Answer>> {
  return ask(route.method, [route.path, ...id].join("/"), {}, isAnswer);
}

/** Has the Gateway change something, once: it is never sent again by itself. */
export function change<Body, Answer>(
  route: ChangingRoute,
  body: Body,
  isAnswer: (value: unknown) => value is Answer,
): Promise<Outcome<Answer>> {
  const call: Call<Body> = { call_id: newCallId(), body };
  const headers = { "content-type": "application/json" };
  return ask(route.method, route.path, { headers, body: JSON.stringify(call) }, isAnswer);
}

async function ask<Answer>(
  method: string,
  path: string,
  sent: { readonly headers?: Record<string, string>; readonly body?: string },
  isAnswer: (value: unknown) => value is Answer,
): Promise<Outcome<Answer>> {
  try {
    const response = await fetch(path, {
      ...sent,
      method,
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

export function isLoginChallenge(value: unknown): value is LoginChallenge {
  return (
    hasFields(value) &&
    typeof value["token"] === "string" &&
    typeof value["challenge"] === "string" &&
    typeof value["rp_id"] === "string" &&
    typeof value["timeout_seconds"] === "number"
  );
}

export function isSessionState(value: unknown): value is SessionState {
  return hasFields(value) && typeof value["member"] === "string";
}

export function isSetupState(value: unknown): value is SetupState {
  return hasFields(value) && (value["kind"] === "code_needed" || value["kind"] === "open");
}

export function isLogoutScope(value: unknown): value is LogoutScope {
  return hasFields(value) && value["kind"] === "this_session";
}

export function isStepUpResult(value: unknown): value is StepUpResult {
  return hasFields(value) && value["kind"] === "done";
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
