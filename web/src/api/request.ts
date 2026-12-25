import type {
  ApiError,
  Call,
  DeviceNonce,
  Id,
  InstanceState,
  LoggedIn,
  LoginChallenge,
  LogoutScope,
  SessionId,
  SessionState,
  StepUpResult,
} from "./client-api.generated.ts";
import { routes } from "./client-api.generated.ts";
import { type Header, inTurn, type Turn, type Unsigned } from "../device.ts";
import { newCallId } from "./values.ts";

/** What came of a request. */
export type Outcome<Answer> =
  | { readonly kind: "answered"; readonly answer: Answer }
  | { readonly kind: "refused"; readonly error: ApiError }
  /** No answer, or one that is neither of the declared type nor a declared error: what was asked may have been done. */
  | { readonly kind: "no_answer" }
  /** Nothing was sent: this browser has nothing to sign it with. */
  | Unsigned;

/** A route that changes nothing, so that its request may be sent again whatever came of it. */
export interface ReadingRoute {
  readonly method: "GET" | "POST";
  readonly path: string;
  readonly takesId: boolean;
  readonly changesState: false;
  /** Whether it is of a session, and so is signed. */
  readonly inSession: boolean;
}

/** A route that changes something, and is sent a call. */
export interface ChangingRoute {
  readonly method: "POST" | "PUT" | "PATCH" | "DELETE";
  readonly path: string;
  readonly changesState: true;
  readonly inSession: boolean;
}

/**
 * How long an answer may take. `[ASSUMPTION]`: longer than the Gateway waits, first for a place and then for the Core,
 * so that no request is under way any more when the next is sent.
 */
export const ANSWER_MS = 50_000;
/** How long the member waits at most for {@link useNewId}, after what they did. `[ASSUMPTION]` */
const NEW_ID_MS = 10_000;
/** For a request that nobody takes back. */
const never = new AbortController().signal;

/** Asks the Gateway. `isAnswer` is what makes the answer one of its type: the compiler has not seen it. A route
 * that takes an id is given it. */
export function read<Route extends ReadingRoute, Answer>(
  route: Route,
  isAnswer: (value: unknown) => value is Answer,
  ...id: Route["takesId"] extends true ? [Id] : []
): Promise<Outcome<Answer>> {
  return readUntil(never, route, isAnswer, ...id);
}

/** The same, until `signal` says that nobody wants the answer any more: other requests wait for it. */
export function readUntil<Route extends ReadingRoute, Answer>(
  signal: AbortSignal,
  route: Route,
  isAnswer: (value: unknown) => value is Answer,
  ...id: Route["takesId"] extends true ? [Id] : []
): Promise<Outcome<Answer>> {
  return ask(route, [route.path, ...id].join("/"), null, isAnswer, signal);
}

/**
 * Has the Gateway change something, once: this never sends it again. The browser may, when a connection is cut before
 * the answer. The Core then refuses the second as made already, and what became of the first is not known.
 */
export async function change<Body, Answer>(
  route: ChangingRoute,
  body: Body,
  isAnswer: (value: unknown) => value is Answer,
  callId = newCallId(),
): Promise<Outcome<Answer>> {
  const call: Call<Body> = { call_id: callId, body };
  const outcome = await ask(route, route.path, JSON.stringify(call), isAnswer, never);
  return outcome.kind === "refused" && outcome.error.code === "request.replayed" ? { kind: "no_answer" } : outcome;
}

/**
 * Sends a request of the session in this turn. One that only reads, and that the browser sent twice, is asked once
 * more. After a passkey was used in it the session has another id: whoever does not know it asks for it, with the one
 * before, and signs again. The Core did nothing of what it refused for that.
 */
async function sendInTurn(
  turn: Turn,
  method: string,
  path: string,
  json: string | null,
  signal: AbortSignal,
): Promise<Unsigned | { readonly kind: "sent"; readonly response: Response }> {
  const send = sender(method, path, json, signal);
  let mayRepeat = json === null;
  let mayRenew = path !== routes.sessionId.path;
  for (;;) {
    const signed = await turn.sign(method, path, json ?? "");
    if (signed.kind === "unsigned") {
      return signed;
    }
    const response = await send(signed.signature);
    const code = response.ok ? null : await codeOf(response);
    if (code === "request.replayed" && mayRepeat) {
      mayRepeat = false;
    } else if (code === "session.renewed" && mayRenew) {
      mayRenew = false;
      const { sessionId } = routes;
      const told = await sendInTurn(turn, sessionId.method, sessionId.path, null, signal);
      if (told.kind === "unsigned" || !told.response.ok) {
        return told;
      }
      await turn.renew(sessionIdIn(await told.response.json()));
    } else {
      return { kind: "sent", response };
    }
  }
}

/**
 * Uses the id that the session has after a passkey, which a request of the member may do much later: until one does, a
 * copy of what this browser keeps could ask for that id, and shut the browser out by using it first. What comes of it
 * is nothing to anybody: without an answer, the next request does the same.
 */
async function useNewId(turn: Turn): Promise<void> {
  const { method, path } = routes.session;
  try {
    await sendInTurn(turn, method, path, null, AbortSignal.timeout(NEW_ID_MS));
  } catch {
    // No answer.
  }
}

/** Whether a request with this path brings a passkey. */
const bringsPasskey = (path: string): boolean => path === routes.prove.path || path === routes.stepUp.path;

async function codeOf(response: Response): Promise<string | null> {
  const body: unknown = await response.clone().json();
  return isApiError(body) ? body.code : null;
}

function sessionIdIn(value: unknown): SessionId["session"] {
  if (!isSessionId(value)) {
    throw new RangeError("no id of a session");
  }
  return value.session;
}

/** What sends a request with these parts once it is signed. */
function sender(method: string, path: string, json: string | null, signal: AbortSignal) {
  return (signature: ReadonlyArray<Header>): Promise<Response> =>
    fetch(path, {
      headers: json === null ? [...signature] : [["content-type", "application/json"], ...signature],
      body: json,
      method,
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.any([signal, AbortSignal.timeout(ANSWER_MS)]),
    });
}

async function ask<Answer>(
  { method, inSession }: ReadingRoute | ChangingRoute,
  path: string,
  json: string | null,
  isAnswer: (value: unknown) => value is Answer,
  signal: AbortSignal,
): Promise<Outcome<Answer>> {
  try {
    const sent = inSession
      ? await inTurn(async (turn) => {
          const answered = await sendInTurn(turn, method, path, json, signal);
          if (answered.kind === "sent" && bringsPasskey(path)) {
            await useNewId(turn);
          }
          return answered;
        })
      : ({ kind: "sent", response: await sender(method, path, json, signal)([]) } as const);
    if (sent.kind === "unsigned") {
      return sent;
    }
    const { response } = sent;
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
  return hasFields(value) && typeof value["member"] === "string" && typeof value["proof_minutes"] === "number";
}

export function isDeviceNonce(value: unknown): value is DeviceNonce {
  return hasFields(value) && typeof value["token"] === "string" && typeof value["nonce"] === "string";
}

export function isLoggedIn(value: unknown): value is LoggedIn {
  return hasFields(value) && typeof value["session"] === "string" && isSessionState(value["state"]);
}

export function isSessionId(value: unknown): value is SessionId {
  return hasFields(value) && typeof value["session"] === "string";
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
