import type {
  Account,
  AccountNotice,
  AdditionState,
  AnotherPasskey,
  ApiError,
  AuditedAction,
  AuditedFor,
  AuditedOutcome,
  AuditView,
  Call,
  Changed,
  CheckNumber,
  DestinationNext,
  DeviceNonce,
  EnrollmentStep,
  Id,
  InstanceState,
  KillSwitchScope,
  KillSwitchStatus,
  LockScope,
  LoggedIn,
  LoginChallenge,
  LogoutScope,
  MemberAccount,
  NewMember,
  NewPasskey,
  MemberList,
  DeviceList,
  RemovedDevice,
  NamedDestinations,
  AlertList,
  UnseenAlerts,
  NamedMember,
  PairingState,
  PendingDevice,
  ClockStatus,
  PassphraseNext,
  PendingAdditions,
  Profile,
  PushServer,
  RecoveryStep,
  Reenrollment,
  ReenrollmentPasskey,
  ReenrollmentStep,
  SinkStatus,
  SinkTaking,
  SessionId,
  SessionState,
  SetupEnd,
  SetupMark,
  SetupState,
  SetupStep,
  ShownSecret,
  StepUpPrompt,
  StepUpResult,
} from "./client-api.generated.ts";
import { byItself, routes } from "./client-api.generated.ts";
import { atOnce, type Header, inTurn, type Owner, type Turn, type Unsigned } from "../device.ts";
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

/** How long the head of a stream may take once it has the turn: the next request waits for it. `[ASSUMPTION]` */
const OPEN_MS = 5_000;

/** Runs `act` with a signal that comes after `time`, unless `act` has ended by then. */
async function inTime<Result>(time: number, act: (late: AbortSignal) => Promise<Result>): Promise<Result> {
  const late = new AbortController();
  const timer = setTimeout(() => {
    late.abort();
  }, time);
  try {
    return await act(late.signal);
  } finally {
    clearTimeout(timer);
  }
}

/** What is given up after a time, whoever wants it. */
const within = (signal: AbortSignal, time: number): AbortSignal => AbortSignal.any([signal, AbortSignal.timeout(time)]);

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

/** How long a browser may take to reach a name that leads nowhere. `[ASSUMPTION]`. */
const REACHING_MS = 15_000;

/**
 * Asks `route` of the instance under the name `host`, from another origin: the page of the setup at the address does, to learn
 * whether this browser reaches the instance so. It shows no cookie there, and no answer says more than that.
 */
export async function readAtName<Answer>(
  host: string,
  { method, path }: ReadingRoute,
  isAnswer: (value: unknown) => value is Answer,
): Promise<Outcome<Answer>> {
  try {
    const response = await fetch(`https://${host}${path}`, {
      method,
      mode: "cors",
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(REACHING_MS),
    });
    return outcomeOf(response.ok, await response.json(), isAnswer);
  } catch {
    return { kind: "no_answer" };
  }
}

function outcomeOf<Answer>(
  isOk: boolean,
  body: unknown,
  isAnswer: (value: unknown) => value is Answer,
): Outcome<Answer> {
  if (isOk) {
    return isAnswer(body) ? { kind: "answered", answer: body } : { kind: "no_answer" };
  }
  return isApiError(body) ? { kind: "refused", error: body } : { kind: "no_answer" };
}

/**
 * The same, for a page that asks by itself: after a notice, or when the time for it has come. It does not make the
 * session last, so a page that nobody uses does not keep its member signed in (D187). What a member does is asked with
 * {@link read}.
 */
export function readAgain<Route extends ReadingRoute & { readonly inSession: true }, Answer>(
  signal: AbortSignal,
  route: Route,
  isAnswer: (value: unknown) => value is Answer,
  ...id: Route["takesId"] extends true ? [Id] : []
): Promise<Outcome<Answer>> {
  return ask(route, `${[route.path, ...id].join("/")}?${byItself}`, null, isAnswer, signal);
}

/** What came of the question for a stream. */
export type Opened =
  | { readonly kind: "open"; readonly body: ReadableStream<Uint8Array<ArrayBuffer>> }
  /** There is none for this session, now or later. */
  | { readonly kind: "refused" }
  /** There may be one later. */
  | { readonly kind: "unavailable" }
  /** The same, and the requests of the member waited for it: something on the way keeps the whole answer back. */
  | { readonly kind: "no_head" };

/** Opens the stream of `route`, which lasts until `signal`. */
export async function openStream({ method, path }: ReadingRoute, signal: AbortSignal): Promise<Opened> {
  let isLate = false;
  try {
    const sent = await inTurn((turn) =>
      inTime(OPEN_MS, (late) => {
        late.addEventListener("abort", () => {
          isLate = true;
        });
        const both = AbortSignal.any([signal, late]);
        return sendInTurn(turn, method, `${path}?${byItself}`, null, () => both);
      }),
    );
    if (sent.kind === "unsigned") {
      return { kind: sent.why === "busy" ? "unavailable" : "refused" };
    }
    const { response } = sent;
    if (response.ok && response.body !== null) {
      return { kind: "open", body: response.body };
    }
    const error: unknown = await response.json();
    return { kind: isApiError(error) && error.retry_class === "not_retryable" ? "refused" : "unavailable" };
  } catch {
    return { kind: isLate ? "no_head" : "unavailable" };
  }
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

/** How long the answer to {@link changeAtOnce} may take. `[ASSUMPTION]`: whoever waits is in a hurry, and may ask again. */
const AT_ONCE_MS = 15_000;
/** How often it is sent where another request overtook it. `[ASSUMPTION]` */
const AT_ONCE_TIMES = 3;

/**
 * The same for what cannot wait for the other requests of this browser, and does no harm when it is done twice: it is
 * sent again where another request overtook it, which looks like one that the browser sent twice.
 */
export async function changeAtOnce<Body, Answer>(
  { method, path }: ChangingRoute,
  body: Body,
  isAnswer: (value: unknown) => value is Answer,
): Promise<Outcome<Answer>> {
  const late = AbortSignal.timeout(AT_ONCE_MS);
  try {
    for (let time = 1; time <= AT_ONCE_TIMES; time += 1) {
      const call: Call<Body> = { call_id: newCallId(), body };
      const sent = await atOnce((turn) => sendInTurn(turn, method, path, JSON.stringify(call), () => late));
      if (sent.kind === "unsigned") {
        return sent;
      }
      const outcome = outcomeOf(sent.response.ok, await sent.response.json(), isAnswer);
      if (outcome.kind !== "refused" || outcome.error.code !== "request.replayed") {
        return outcome;
      }
    }
  } catch {
    // No answer.
  }
  return { kind: "no_answer" };
}

/**
 * The same for a route that opens a session of `owner` in the place of the one it is asked in. No tab sends a request
 * between the moment the cookie changes and the moment the id of the new session is kept.
 */
export async function changeSession<Body>(
  { method, path }: ChangingRoute,
  body: Body,
  isAnswer: (value: unknown) => value is LoggedIn,
  owner: Owner,
  /** Keeps what the new session is signed with, before anything is sent, or says why nothing is to be sent. */
  keep: () => Promise<Unsigned | null>,
): Promise<Outcome<LoggedIn>> {
  const call: Call<Body> = { call_id: newCallId(), body };
  const limit = () => within(never, ANSWER_MS);
  try {
    return await inTurn(async (turn): Promise<Outcome<LoggedIn>> => {
      const unkept = await keep();
      if (unkept !== null) {
        return unkept;
      }
      const sent = await sendInTurn(turn, method, path, JSON.stringify(call), limit);
      if (sent.kind === "unsigned") {
        return sent;
      }
      const outcome = outcomeOf(sent.response.ok, await sent.response.json(), isAnswer);
      if (outcome.kind === "answered") {
        await turn.open(outcome.answer.session, owner);
      }
      return outcome;
    });
  } catch {
    return { kind: "no_answer" };
  }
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
  limit: () => AbortSignal,
): Promise<Unsigned | { readonly kind: "sent"; readonly response: Response }> {
  const send = (signature: ReadonlyArray<Header>) => sendOnce(method, path, json, signature, limit());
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
      const told = await sendInTurn(turn, sessionId.method, sessionId.path, null, limit);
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
    await inTime(NEW_ID_MS, (late) => sendInTurn(turn, method, path, null, () => late));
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

/** Sends a request with these parts, until `signal`. */
function sendOnce(
  method: string,
  path: string,
  json: string | null,
  signature: ReadonlyArray<Header>,
  signal: AbortSignal,
): Promise<Response> {
  return fetch(path, {
    headers: json === null ? [...signature] : [["content-type", "application/json"], ...signature],
    body: json,
    method,
    cache: "no-store",
    redirect: "error",
    signal,
  });
}

async function ask<Answer>(
  { method, inSession }: ReadingRoute | ChangingRoute,
  path: string,
  json: string | null,
  isAnswer: (value: unknown) => value is Answer,
  signal: AbortSignal,
): Promise<Outcome<Answer>> {
  const limit = () => within(signal, ANSWER_MS);
  try {
    const sent = inSession
      ? await inTurn(async (turn) => {
          const answered = await sendInTurn(turn, method, path, json, limit);
          if (answered.kind === "sent" && bringsPasskey(path)) {
            await useNewId(turn);
          }
          return answered;
        })
      : ({ kind: "sent", response: await sendOnce(method, path, json, [], limit()) } as const);
    if (sent.kind === "unsigned") {
      return sent;
    }
    const { response } = sent;
    return outcomeOf(response.ok, await response.json(), isAnswer);
  } catch {
    return { kind: "no_answer" };
  }
}

export function isInstanceState(value: unknown): value is InstanceState {
  return (
    hasFields(value) &&
    typeof value["bootstrap_complete"] === "boolean" &&
    (value["is_proxy_silent"] === undefined || typeof value["is_proxy_silent"] === "boolean") &&
    (value["is_unconfirmed"] === undefined || typeof value["is_unconfirmed"] === "boolean")
  );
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
  return (
    hasFields(value) &&
    typeof value["member"] === "string" &&
    typeof value["proof_minutes"] === "number" &&
    isAccount(value["account"]) &&
    (value["setup"] === undefined || isSetupStep(value["setup"])) &&
    (value["enrollment"] === undefined || isEnrollmentStep(value["enrollment"])) &&
    isOptionalNumber(value["enrollment_seconds_left"]) &&
    Array.isArray(value["notices"]) &&
    value["notices"].every(isAccountNotice)
  );
}

/** Each kind of an `AccountNotice`, or this does not compile. */
const NOTICE_KINDS = {
  one_passkey: null,
  no_destination: null,
} satisfies Record<AccountNotice["kind"], null>;

const isAccountNotice = (value: unknown): value is AccountNotice =>
  hasFields(value) && typeof value["kind"] === "string" && Object.hasOwn(NOTICE_KINDS, value["kind"]);

function isAccount(value: unknown): value is Account {
  if (!hasFields(value)) {
    return false;
  }
  return value["kind"] === "administrator" || (value["kind"] === "member" && isMemberAccount(value["value"]));
}

function isMemberAccount(value: unknown): value is MemberAccount {
  return (
    hasFields(value) &&
    typeof value["name"] === "string" &&
    typeof value["language"] === "string" &&
    typeof value["window_minutes"] === "number" &&
    typeof value["has_household"] === "boolean" &&
    isOptionalNumber(value["unlocked_minutes"])
  );
}

/** Each kind of an `EnrollmentStep`, or this does not compile. */
const ENROLLMENT_KINDS = {
  passphrase: null,
  recovery_secret: null,
  destination: null,
} satisfies Record<EnrollmentStep["kind"], null>;

function isEnrollmentStep(value: unknown): value is EnrollmentStep {
  if (!hasFields(value) || typeof value["kind"] !== "string" || !Object.hasOwn(ENROLLMENT_KINDS, value["kind"])) {
    return false;
  }
  return value["kind"] !== "destination" || (hasFields(value["value"]) && isOptionalServer(value["value"]["server"]));
}

const isOptionalServer = (value: unknown): value is PushServer | undefined =>
  value === undefined || (hasFields(value) && typeof value["host"] === "string" && typeof value["port"] === "number");

/** Each kind of a `SetupStep`, or this does not compile. */
const STEP_KINDS = {
  server: null,
  signed_in: null,
  destination: null,
  backup_secret: null,
  destination_again: null,
  first_member: null,
  other_household: null,
} satisfies Record<SetupStep["kind"], null>;

function isSetupStep(value: unknown): value is SetupStep {
  if (!hasFields(value) || typeof value["kind"] !== "string" || !Object.hasOwn(STEP_KINDS, value["kind"])) {
    return false;
  }
  return value["kind"] !== "server" || (hasFields(value["value"]) && isOptionalText(value["value"]["number"]) && typeof value["value"]["has_code"] === "boolean");
}

const isOptionalNumber = (value: unknown): value is number | undefined => value === undefined || typeof value === "number";

const isOptionalText = (value: unknown): value is string | undefined => value === undefined || typeof value === "string";

export function isShownSecret(value: unknown): value is ShownSecret {
  return (
    hasFields(value) &&
    typeof value["secret"] === "string" &&
    Array.isArray(value["groups"]) &&
    value["groups"].every((group: unknown) => typeof group === "number")
  );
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

/** Each kind of a `SetupState`, or this does not compile. */
const SETUP_KINDS = {
  code_needed: null,
  name_needed: null,
  name_chosen: null,
  named: null,
} satisfies Record<SetupState["kind"], null>;

export function isCheckNumber(value: unknown): value is CheckNumber {
  return hasFields(value) && typeof value["number"] === "string";
}

export function isSetupEnd(value: unknown): value is SetupEnd {
  return hasFields(value) && value["kind"] === "ended";
}

/** Each kind of a `RecoveryStep`, or this does not compile. */
const RECOVERY_KINDS = {
  passkey_next: null,
  recovered: null,
} satisfies Record<RecoveryStep["kind"], null>;

export function isRecoveryStep(value: unknown): value is RecoveryStep {
  return hasFields(value) && typeof value["kind"] === "string" && Object.hasOwn(RECOVERY_KINDS, value["kind"]);
}

function isNewMember(value: unknown): value is NewMember {
  return hasFields(value) && typeof value["name"] === "string" && typeof value["language"] === "string";
}

export function isNamedMember(value: unknown): value is NamedMember {
  return hasFields(value) && isNewMember(value["member"]) && isOptionalNumber(value["seconds_left"]);
}

export function isNewPasskey(value: unknown): value is NewPasskey {
  return (
    isToMake(value) &&
    typeof value["device"] === "string" &&
    isOptionalText(value["name"]) &&
    isOptionalNumber(value["seconds_left"])
  );
}

export function isAnotherPasskey(value: unknown): value is AnotherPasskey {
  return isToMake(value) && Array.isArray(value["held"]) && value["held"].every((one: unknown) => typeof one === "string");
}

export function isReenrollmentPasskey(value: unknown): value is ReenrollmentPasskey {
  return hasFields(value) && isAnotherPasskey(value["asked"]) && typeof value["device"] === "string";
}

/** Each kind of a `ReenrollmentStep`, or this does not compile. */
const REENROLLMENT_KINDS = {
  passphrase: null,
  passkey: null,
  destination: null,
  keep: null,
  done: null,
} satisfies Record<ReenrollmentStep["kind"], null>;

function isReenrollmentStep(value: unknown): value is ReenrollmentStep {
  if (!hasFields(value) || typeof value["kind"] !== "string" || !Object.hasOwn(REENROLLMENT_KINDS, value["kind"])) {
    return false;
  }
  const { kind, value: of } = value;
  switch (kind) {
    case "destination":
      return hasFields(of) && (of["stored"] === undefined || isOwnDestination(of["stored"])) && isOptionalServer(of["server"]);
    case "keep":
      return hasFields(of) && Array.isArray(of["passkeys"]) && of["passkeys"].every(isOwnPasskey) && isDeviceList(of);
    default:
      return true;
  }
}

export function isReenrollment(value: unknown): value is Reenrollment {
  return (
    hasFields(value) &&
    typeof value["name"] === "string" &&
    typeof value["language"] === "string" &&
    typeof value["seconds_left"] === "number" &&
    isReenrollmentStep(value["step"])
  );
}

/** What every passkey that is to be made has. */
function isToMake(value: unknown): value is Record<string, unknown> {
  return (
    hasFields(value) &&
    typeof value["registration"] === "string" &&
    typeof value["challenge"] === "string" &&
    typeof value["rp_id"] === "string" &&
    typeof value["user_handle"] === "string" &&
    typeof value["timeout_seconds"] === "number" &&
    Array.isArray(value["algorithms"]) &&
    value["algorithms"].every(
      (one: unknown) => hasFields(one) && (one["kind"] === "es256" || one["kind"] === "rs256"),
    )
  );
}

export function isPendingDevice(value: unknown): value is PendingDevice {
  return hasFields(value) && typeof value["device"] === "string";
}

/** Each kind of a `PairingState`, or this does not compile. */
const PAIRING_KINDS = {
  waiting: null,
  paired: null,
  over: null,
} satisfies Record<PairingState["kind"], null>;

export function isPairingState(value: unknown): value is PairingState {
  return (
    hasFields(value) &&
    typeof value["kind"] === "string" &&
    Object.hasOwn(PAIRING_KINDS, value["kind"]) &&
    (value["kind"] !== "paired" || (hasFields(value["value"]) && typeof value["value"]["user_handle"] === "string"))
  );
}

export function isSetupMark(value: unknown): value is SetupMark {
  return hasFields(value) && typeof value["mark"] === "string";
}

export function isSetupState(value: unknown): value is SetupState {
  return hasFields(value) && typeof value["kind"] === "string" && Object.hasOwn(SETUP_KINDS, value["kind"]);
}

export function isChanged(value: unknown): value is Changed {
  return (
    hasFields(value) &&
    typeof value["everything"] === "boolean" &&
    Array.isArray(value["records"]) &&
    value["records"].every(
      (record: unknown) =>
        hasFields(record) && typeof record["id"] === "string" && typeof record["version"] === "string",
    )
  );
}

export function isStepUpPrompt(value: unknown): value is StepUpPrompt {
  return (
    hasFields(value) &&
    typeof value["request_id"] === "string" &&
    typeof value["request"] === "string" &&
    typeof value["challenge"] === "string" &&
    typeof value["rp_id"] === "string" &&
    typeof value["timeout_seconds"] === "number"
  );
}

export function isDestinationNext(value: unknown): value is DestinationNext {
  return hasFields(value) && (value["kind"] === "typed" || (value["kind"] === "confirmed" && isStepUpPrompt(value["value"])));
}

export function isPassphraseNext(value: unknown): value is PassphraseNext {
  return (
    hasFields(value) &&
    ((value["kind"] === "recovery_secret" && isShownSecret(value["value"])) ||
      (value["kind"] === "confirmed" && isStepUpPrompt(value["value"])))
  );
}

const isOwnPasskey = (one: unknown): boolean =>
  hasFields(one) &&
  typeof one["credential"] === "string" &&
  typeof one["registered_at"] === "string" &&
  ["string", "undefined"].includes(typeof one["signed_in_at"]) &&
  typeof one["is_synced"] === "boolean";

const isOwnDestination = (one: unknown): boolean =>
  hasFields(one) &&
  typeof one["host"] === "string" &&
  typeof one["port"] === "number" &&
  typeof one["language"] === "string" &&
  typeof one["confirmed_at"] === "string" &&
  typeof one["is_failing"] === "boolean";

export function isProfile(value: unknown): value is Profile {
  return (
    hasFields(value) &&
    Array.isArray(value["passkeys"]) &&
    value["passkeys"].every(isOwnPasskey) &&
    typeof value["devices"] === "number" &&
    (value["destination"] === undefined || isOwnDestination(value["destination"]))
  );
}

export function isNamedDestinations(value: unknown): value is NamedDestinations {
  const isOne = (one: unknown): boolean =>
    hasFields(one) &&
    typeof one["host"] === "string" &&
    typeof one["port"] === "number" &&
    typeof one["range"] === "string" &&
    typeof one["named_at"] === "string";
  return hasFields(value) && Array.isArray(value["destinations"]) && value["destinations"].every(isOne);
}

/** Each state of an addition, and whether it has an end. */
export const ADDITION_ENDS: Readonly<Record<AdditionState["kind"], boolean>> = {
  delay: true,
  unreached: true,
  adult_suspended: true,
  suspended: false,
  orphaned: false,
  unchecked: false,
  due: false,
};

export function isPendingAdditions(value: unknown): value is PendingAdditions {
  const isState = (state: unknown): boolean =>
    hasFields(state) &&
    Object.entries(ADDITION_ENDS).some(
      ([kind, hasEnd]) =>
        state["kind"] === kind &&
        (!hasEnd || (hasFields(state["value"]) && typeof state["value"]["ends_at"] === "string")),
    );
  const isOne = (one: unknown): boolean =>
    hasFields(one) &&
    typeof one["member"] === "string" &&
    typeof one["name"] === "string" &&
    ["undefined", "string"].includes(typeof one["added_by"]) &&
    typeof one["is_own"] === "boolean" &&
    typeof one["may_refuse"] === "boolean" &&
    typeof one["enrolled_at"] === "string" &&
    typeof one["is_checked"] === "boolean" &&
    isState(one["state"]);
  return hasFields(value) && Array.isArray(value["additions"]) && value["additions"].every(isOne);
}

export function isMemberList(value: unknown): value is MemberList {
  const isOne = (one: unknown): boolean =>
    hasFields(one) &&
    typeof one["name"] === "string" &&
    typeof one["is_unlocked"] === "boolean" &&
    typeof one["is_suspended"] === "boolean" &&
    typeof one["is_waiting"] === "boolean";
  return hasFields(value) && Array.isArray(value["members"]) && value["members"].every(isOne);
}

export function isDeviceList(value: unknown): value is DeviceList {
  const isOne = (one: unknown): boolean =>
    hasFields(one) &&
    typeof one["id"] === "string" &&
    typeof one["paired_at"] === "string" &&
    ["undefined", "string"].includes(typeof one["signed_in_at"]) &&
    typeof one["is_signed_in"] === "boolean" &&
    typeof one["is_this"] === "boolean";
  return hasFields(value) && Array.isArray(value["devices"]) && value["devices"].every(isOne);
}

export function isRemovedDevice(value: unknown): value is RemovedDevice {
  return hasFields(value) && typeof value["was_this"] === "boolean";
}

export function isSinkStatus(value: unknown): value is SinkStatus {
  const isInForce = (sink: unknown): boolean =>
    hasFields(sink) &&
    typeof sink["host"] === "string" &&
    typeof sink["port"] === "number" &&
    typeof sink["set_at"] === "string" &&
    ["undefined", "string"].includes(typeof sink["taken_at"]) &&
    ["undefined", "string"].includes(typeof sink["failing_since"]);
  return hasFields(value) && (value["sink"] === undefined || isInForce(value["sink"]));
}

/** Each kind of whom an entry is of, of an outcome and of what a sink does, or this does not compile. */
const AUDITED_FOR = { own: null, at_host: null, itself: null, nobody: null, administrator: null, somebody_else: null } satisfies Record<AuditedFor["kind"], null>;
const OUTCOMES = { done: null, refused: null, failed: null, unknown: null } satisfies Record<AuditedOutcome["kind"], null>;
const TAKING = { absent: null, not_yet: null, takes: null, takes_nothing: null } satisfies Record<SinkTaking["kind"], null>;

/** Whether `value` has a kind of `kinds`, with a text where the kind has one. */
const isOfKind = (kinds: Readonly<Record<string, null>>, withText: ReadonlyArray<string>, value: unknown): boolean =>
  hasFields(value) &&
  typeof value["kind"] === "string" &&
  Object.hasOwn(kinds, value["kind"]) &&
  (!withText.includes(value["kind"]) || typeof value["value"] === "string");

function isAuditedAction(value: unknown): value is AuditedAction {
  const isServer = (server: unknown): boolean =>
    hasFields(server) &&
    typeof server["host"] === "string" &&
    typeof server["port"] === "number" &&
    isOptionalText(server["range"]);
  return (
    hasFields(value) &&
    typeof value["at"] === "string" &&
    typeof value["principal"] === "string" &&
    typeof value["name"] === "string" &&
    typeof value["tier"] === "string" &&
    isOfKind(AUDITED_FOR, [], value["whose"]) &&
    isOfKind(OUTCOMES, ["refused", "failed"], value["outcome"]) &&
    isOptionalText(value["parameters_hash"]) &&
    (value["server"] === undefined || isServer(value["server"]))
  );
}

export function isAuditView(value: unknown): value is AuditView {
  return (
    hasFields(value) &&
    Array.isArray(value["entries"]) &&
    value["entries"].every(isAuditedAction) &&
    isOptionalText(value["before"]) &&
    typeof value["head_hash"] === "string" &&
    isOfKind(TAKING, ["takes", "takes_nothing"], value["sink"])
  );
}

export function isClockStatus(value: unknown): value is ClockStatus {
  const isOne = (suspended: unknown): boolean =>
    hasFields(suspended) &&
    typeof suspended["suspension"] === "string" &&
    typeof suspended["last_doubt"] === "string" &&
    typeof suspended["cause"] === "string" &&
    ["undefined", "string"].includes(typeof suspended["before"]) &&
    typeof suspended["after"] === "string" &&
    typeof suspended["is_measured"] === "boolean" &&
    typeof suspended["is_own"] === "boolean" &&
    typeof suspended["may_acknowledge"] === "boolean" &&
    Array.isArray(suspended["delays"]);
  return (
    hasFields(value) &&
    typeof value["now"] === "string" &&
    (value["suspended"] === undefined || isOne(value["suspended"]))
  );
}

const isUint64 = (value: unknown): boolean => typeof value === "string" && /^\d{1,20}$/.test(value);

export function isUnseenAlerts(value: unknown): value is UnseenAlerts {
  return hasFields(value) && isUint64(value["all"]) && isUint64(value["security"]);
}

/** What an alert is about is of a kind that this page may not know, if the server is newer. */
export function isAlertList(value: unknown): value is AlertList {
  const isSubject = (subject: unknown): boolean =>
    hasFields(subject) &&
    typeof subject["kind"] === "string" &&
    hasFields(subject["value"]) &&
    typeof subject["value"]["kind"] === "string" &&
    (subject["value"]["value"] === undefined || hasFields(subject["value"]["value"]));
  const isOne = (one: unknown): boolean =>
    hasFields(one) &&
    isUint64(one["id"]) &&
    isSubject(one["subject"]) &&
    typeof one["is_security"] === "boolean" &&
    typeof one["raised_at"] === "string" &&
    typeof one["last_raised_at"] === "string" &&
    isUint64(one["times"]) &&
    ["undefined", "string"].includes(typeof one["over_at"]) &&
    typeof one["is_seen"] === "boolean";
  return (
    hasFields(value) &&
    Array.isArray(value["alerts"]) &&
    value["alerts"].every(isOne) &&
    isUnseenAlerts(value["left_out"]) &&
    isUint64(value["left_out_seen"]) &&
    typeof value["is_waiting"] === "boolean" &&
    isUint64(value["passkeys"]) &&
    isUint64(value["devices"])
  );
}

export function isLogoutScope(value: unknown): value is LogoutScope {
  return hasFields(value) && value["kind"] === "this_session";
}

export function isLockScope(value: unknown): value is LockScope {
  return hasFields(value) && value["kind"] === "own_data";
}

export function isKillSwitchScope(value: unknown): value is KillSwitchScope {
  return hasFields(value) && value["kind"] === "everything";
}

export function isKillSwitchStatus(value: unknown): value is KillSwitchStatus {
  const isOne = (held: unknown): boolean =>
    hasFields(held) &&
    typeof held["switch"] === "string" &&
    ["undefined", "string"].includes(typeof held["since"]) &&
    typeof held["is_kept"] === "boolean" &&
    typeof held["may_lift"] === "boolean";
  return hasFields(value) && (value["in_force"] === undefined || isOne(value["in_force"]));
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
