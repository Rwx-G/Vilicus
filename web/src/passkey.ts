/**
 * What the client asks of a passkey (FR-10; Story 7.6). The browser shows its own dialog and signs; whether what it
 * gives is good is decided by the Core alone.
 */
import {
  type AnotherPasskey,
  type Base64Url,
  type CheckNumber,
  type LoginChallenge,
  type MadePasskey,
  type NewPasskey,
  type PasskeyAssertion,
  type RecoveryStep,
  type Reenrollment,
  routes,
  type SessionState,
  type SetupEnd,
  type StepUpPrompt,
  type StepUpResult,
} from "./api/client-api.generated.ts";
import {
  change,
  changeSession,
  isAnotherPasskey,
  isCheckNumber,
  isDeviceNonce,
  isLoggedIn,
  isLoginChallenge,
  isNewPasskey,
  isRecoveryStep,
  isReenrollment,
  isReenrollmentPasskey,
  isSessionState,
  isSetupEnd,
  isStepUpPrompt,
  isStepUpResult,
  type Outcome,
  read,
  type ReadingRoute,
} from "./api/request.ts";
import { base64UrlFromBytes, bytesFromBase64Url, newCallId } from "./api/values.ts";
import { forgetComingBack, inTurn, keepsAnything, type NewDevice, newDevice, openSession, type OwnDevice, type OwnDevices, ownDevices, type Owner, ownSession, proofFor, type Unsigned } from "./device.ts";
import { text } from "./text.ts";

/** Why there is nothing to send. */
export type NoAssertion =
  /** The member said no or waited too long, or this device has no passkey for the instance: a page cannot tell. */
  | { readonly kind: "not_given" }
  /** The page is not at the name of the instance, for which every passkey is. */
  | { readonly kind: "other_address" }
  /** The browser knows no passkeys. */
  | { readonly kind: "no_passkeys" };

/** The passkey would be of a member with another name than the one that was shown. None was made. */
export interface OtherName {
  readonly kind: "other_name";
  readonly name: string;
  /** What is left for their whole enrollment, if that is counted. */
  readonly secondsLeft: number | undefined;
}

/** The passkey that was given is of the other account this browser has a key for. Nothing was sent. */
export interface OtherAccount {
  readonly kind: "other_account";
  readonly given: Owner;
}

type Asked = Pick<LoginChallenge, "challenge" | "rp_id" | "timeout_seconds">;

async function assertionFor(
  asked: Asked,
  /** What stops the dialog of the browser. */
  options: Pick<CredentialRequestOptions, "signal"> = {},
): Promise<NoAssertion | { readonly kind: "given"; readonly assertion: PasskeyAssertion }> {
  if (typeof PublicKeyCredential === "undefined") {
    return { kind: "no_passkeys" };
  }
  try {
    const credential = await navigator.credentials.get({
      ...options,
      publicKey: {
        challenge: bytesFromBase64Url(asked.challenge),
        rpId: asked.rp_id,
        timeout: asked.timeout_seconds * 1000,
        userVerification: "required",
      },
    });
    if (
      !(credential instanceof PublicKeyCredential) ||
      !(credential.response instanceof AuthenticatorAssertionResponse) ||
      credential.response.userHandle === null
    ) {
      return { kind: "not_given" };
    }
    const { clientDataJSON, authenticatorData, signature, userHandle } = credential.response;
    const encoded = (bytes: ArrayBuffer) => base64UrlFromBytes(new Uint8Array(bytes));
    return {
      kind: "given",
      assertion: {
        credential_id: encoded(credential.rawId),
        client_data: encoded(clientDataJSON),
        authenticator_data: encoded(authenticatorData),
        signature: encoded(signature),
        user_handle: encoded(userHandle),
      },
    };
  } catch (error) {
    const isOfAddress = error instanceof DOMException && error.name === "SecurityError";
    return { kind: isOfAddress ? "other_address" : "not_given" };
  }
}

/** Whose passkey `assertion` is, when it is that of the account of this browser that `owner` is not. */
const otherOf = (assertion: PasskeyAssertion, owner: Owner, devices: OwnDevices): OtherAccount | null => {
  const given = owner === "member" ? "administrator" : "member";
  return assertion.user_handle === deviceOf(devices, given)?.userHandle ? { kind: "other_account", given } : null;
};

/** The same for the account whose session this is. */
async function otherThanSession(assertion: PasskeyAssertion): Promise<OtherAccount | null> {
  const [session, own] = [await ownSession(), await ownDevices()];
  return session !== null && own.kind === "read" ? otherOf(assertion, session.owner, own.devices) : null;
}

const deviceOf = ({ administrator, member }: OwnDevices, owner: Owner): OwnDevice | undefined =>
  owner === "member" ? member : administrator;

/**
 * Signs `owner` in with the passkey they choose, on this device, which the session belongs to from then on. The session
 * is in a cookie that no script sees. An authenticator offers every passkey it has for the instance, whichever button
 * was pressed: one of the other account opens nothing, which the Core sees to as well.
 */
export async function signIn(owner: Owner): Promise<Outcome<SessionState> | NoAssertion | OtherAccount> {
  const own = await ownDevices();
  if (own.kind === "unsigned") {
    return own;
  }
  const device = deviceOf(own.devices, owner);
  if (device === undefined) {
    return { kind: "unsigned", why: "not_paired" };
  }
  const begun = await read(routes.loginChallenge, isLoginChallenge);
  if (begun.kind !== "answered") {
    return begun;
  }
  const given = await assertionFor(begun.answer);
  if (given.kind !== "given") {
    return given;
  }
  const other = otherOf(given.assertion, owner, own.devices);
  if (other !== null) {
    return other;
  }
  // After the passkey: what the device signs is good for a minute, and a member may take longer.
  const nonce = await read(routes.deviceNonce, isDeviceNonce, device.id);
  if (nonce.kind !== "answered") {
    return nonce;
  }
  const { token } = begun.answer;
  try {
    const login = { token, assertion: given.assertion, device: await proofFor(owner, nonce.answer) };
    const opened = await openSession(
      () => change(routes.login, login, isLoggedIn),
      (outcome) => (outcome.kind === "answered" ? outcome.answer.session : null),
      owner,
    );
    return opened.kind === "answered" ? { ...opened, answer: opened.answer.state } : opened;
  } catch {
    // The key went while the member signed in, or the session cannot be kept.
    return { kind: "unsigned", why: "no_storage" };
  }
}

/** What came of a check. */
export type Checked =
  | Outcome<CheckNumber>
  | NoAssertion
  /** This browser has the key of a paired device, so it is one that the old Gateway may have left something in. */
  | { readonly kind: "known_browser" };

/**
 * Has the passkey of the administrator checked, which gives a number and no session (D196). The key of a paired device is
 * looked for to catch a mistake: a page that somebody else left there would not look.
 */
export async function checkPasskey(): Promise<Checked> {
  const own = await ownDevices();
  if (own.kind === "read" && (own.devices.administrator ?? own.devices.member) !== undefined) {
    return { kind: "known_browser" };
  }
  const begun = await read(routes.checkChallenge, isLoginChallenge);
  if (begun.kind !== "answered") {
    return begun;
  }
  const given = await assertionFor(begun.answer);
  if (given.kind !== "given") {
    return given;
  }
  return change(routes.checkPasskey, { token: begun.answer.token, assertion: given.assertion }, isCheckNumber);
}

const algorithms = { es256: -7, rs256: -257 } as const satisfies Record<NewPasskey["algorithms"][number]["kind"], number>;

/** What a browser is told of a passkey it is to have made. */
type ToMake = Pick<NewPasskey, "challenge" | "rp_id" | "user_handle" | "algorithms" | "timeout_seconds">;

/**
 * What the browser made for `asked`: a passkey whose owner is verified each time. `label` is what its owner reads in the
 * list of their device, long after. An authenticator may cut it after 64 bytes, so what tells it apart comes first. One
 * that has a passkey of `held` makes no other, and the browser throws then as it does for all that fails.
 */
async function madeBy(
  asked: ToMake,
  label: string,
  held: AnotherPasskey["held"] = [],
  signal: AbortSignal | null = null,
): Promise<{ readonly id: ArrayBuffer; readonly response: AuthenticatorAttestationResponse } | NoAssertion> {
  const credential = await navigator.credentials.create({
    ...(signal && { signal }),
    publicKey: {
      challenge: bytesFromBase64Url(asked.challenge),
      rp: { id: asked.rp_id, name: "Vilicus" },
      user: {
        id: bytesFromBase64Url(asked.user_handle),
        name: label,
        displayName: label,
      },
      pubKeyCredParams: asked.algorithms.map(({ kind }) => ({ type: "public-key", alg: algorithms[kind] })),
      excludeCredentials: held.map((id) => ({ type: "public-key", id: bytesFromBase64Url(id) })),
      timeout: asked.timeout_seconds * 1000,
      attestation: "none",
      authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
    },
  });
  return credential instanceof PublicKeyCredential && credential.response instanceof AuthenticatorAttestationResponse
    ? { id: credential.rawId, response: credential.response }
    : { kind: "not_given" };
}

const isCalled = (error: unknown, called: string): boolean => error instanceof DOMException && error.name === called;

/** Why the browser made none. */
const whyNone = (error: unknown): NoAssertion => ({ kind: isCalled(error, "SecurityError") ? "other_address" : "not_given" });

async function created(asked: ToMake, label: string): Promise<AuthenticatorAttestationResponse | NoAssertion> {
  try {
    const made = await madeBy(asked, label);
    return "kind" in made ? made : made.response;
  } catch (error) {
    return whyNone(error);
  }
}

/** Why there is no other passkey to confirm. */
export type AnotherFailure =
  | Exclude<Outcome<never>, { kind: "answered" }>
  | NoAssertion
  /** The authenticator that was chosen has one of them. */
  | { readonly kind: "held" };

/** What came of another passkey. */
export interface Another {
  /** What is to be confirmed, or why there is nothing. */
  readonly outcome: Outcome<StepUpPrompt> | AnotherFailure;
  /** The credential id of the passkey, once the authenticator has it. */
  readonly credential?: Base64Url;
}

/**
 * Has whoever is signed in make another passkey (Story 9.9), and gives what they confirm then with one that they have. `ofWhom`
 * is the name of the member, and nothing for the administrator. The key of this browser stays as it is. `signal` ends the
 * dialog of the browser.
 */
export async function makeAnother(ofWhom: string | undefined, signal: AbortSignal): Promise<Another> {
  if (typeof PublicKeyCredential === "undefined") {
    return { outcome: { kind: "no_passkeys" } };
  }
  const begun = await read(routes.beginPasskey, isAnotherPasskey);
  if (begun.kind !== "answered") {
    return { outcome: begun };
  }
  const asked: AnotherPasskey = begun.answer;
  const host = asked.rp_id;
  const label =
    ofWhom === undefined ? text("passkey.name.administration", { host }) : text("passkey.name.member", { name: ofWhom, host });
  let passkey;
  try {
    passkey = await madeBy(asked, label, asked.held, signal);
  } catch (error) {
    return { outcome: isCalled(error, "InvalidStateError") ? { kind: "held" } : whyNone(error) };
  }
  if ("kind" in passkey) {
    return { outcome: passkey };
  }
  const { id, response } = passkey;
  const encoded = (bytes: ArrayBuffer) => base64UrlFromBytes(new Uint8Array(bytes));
  const made = {
    registration: asked.registration,
    client_data: encoded(response.clientDataJSON),
    attestation_object: encoded(response.attestationObject),
  };
  return { outcome: await change(routes.addPasskey, made, isStepUpPrompt), credential: encoded(id) };
}

/** A passkey and the key of this browser, which the Core has not stored yet. */
export interface Made {
  readonly kind: "made";
  readonly passkey: MadePasskey;
  /** Keeps the key of this browser, in the place of the one there was for that account. Whether the browser did. */
  readonly keep: () => Promise<boolean>;
}

/** Makes the passkey that `begin` asks for and the key of this browser for `owner`. */
async function makePasskey(
  owner: Owner,
  begin: () => Promise<Outcome<NewPasskey> | NoAssertion>,
  nameIn: (asked: NewPasskey) => string,
): Promise<Exclude<Outcome<never>, { kind: "answered" }> | NoAssertion | Made> {
  if (typeof PublicKeyCredential === "undefined") {
    return { kind: "no_passkeys" };
  }
  // Before a passkey is made that this browser could not sign in with.
  const refused = await keepsAnything();
  if (refused !== null) {
    return refused;
  }
  const begun = await begin();
  if (begun.kind !== "answered") {
    return begun;
  }
  const { registration, device: id, user_handle: userHandle } = begun.answer;
  const passkey = await created(begun.answer, nameIn(begun.answer));
  if ("kind" in passkey) {
    return passkey;
  }
  const device: NewDevice = await newDevice(bytesFromBase64Url(registration));
  const encoded = (bytes: ArrayBuffer) => base64UrlFromBytes(new Uint8Array(bytes));
  return {
    kind: "made",
    passkey: {
      registration,
      client_data: encoded(passkey.clientDataJSON),
      attestation_object: encoded(passkey.attestationObject),
      device_key: device.key,
      device_proof: device.proof,
    },
    keep: async () => {
      try {
        await device.keep(owner, { id, userHandle, isUnsettled: owner === "member" });
        return true;
      } catch {
        return false;
      }
    },
  };
}

/** The same for the administrator, whom `route` asks for one. */
const makeOfAdministration = (route: ReadingRoute) =>
  makePasskey("administrator", () => read(route, isNewPasskey), ({ rp_id }) => text("passkey.name.administration", { host: rp_id }));

/**
 * Makes the passkey of the first administrator and the key of this browser, which the Core stores together. The browser
 * keeps its key before it sends anything: when the answer is lost it can sign in, if both were stored.
 */
export async function makeAdministrator(): Promise<Outcome<SetupEnd> | NoAssertion> {
  const first = await makeOfAdministration(routes.beginAdministrator);
  if (first.kind !== "made") {
    return first;
  }
  return (await first.keep())
    ? change(routes.makeAdministrator, first.passkey, isSetupEnd)
    : { kind: "unsigned", why: "no_storage" };
}

/** It is not known whether `made` is stored. */
export interface Unsettled {
  readonly kind: "unsettled";
  readonly made: Made;
  /** `"over"` when the Core has nothing of this browser any more, so that no other try says it. */
  readonly why: "no_answer" | "over";
}

/** Whether `outcome` says what became of a passkey that was sent before: the Core looked, and did not store it. */
const isSettled = (outcome: Outcome<RecoveryStep>): boolean =>
  outcome.kind === "answered" || (outcome.kind === "refused" && !/^(gateway|core)\./.test(outcome.error.code));

/**
 * The same for an administrator who comes back (Story 8.5). This browser may have a key of the administrator they were,
 * and it is good until the new one is stored: so the new one takes its place only when the Core said that it is. When the
 * answer is lost the same passkey is sent again, which stores nothing twice: the Core says that it is stored, or stores
 * it now. `before` is the passkey of a try that did not learn it. The key of a member stays as it is.
 */
export async function comeBack(before: Made | null): Promise<Outcome<RecoveryStep> | NoAssertion | Unsettled> {
  const next = before ?? (await makeOfAdministration(routes.beginRecovery));
  if (next.kind !== "made") {
    return next;
  }
  const send = () => change(routes.recover, next.passkey, isRecoveryStep);
  let stored = await send();
  const isInDoubt =
    stored.kind === "no_answer" || (stored.kind === "refused" && stored.error.retry_class === "unknown_outcome");
  if (isInDoubt) {
    stored = await send();
  }
  if (isInDoubt || before !== null) {
    if (stored.kind === "refused" && stored.error.code === "setup.session_ended") {
      return { kind: "unsettled", made: next, why: "over" };
    }
    if (!isSettled(stored)) {
      return { kind: "unsettled", made: next, why: "no_answer" };
    }
  }
  return stored.kind === "answered" && !(await next.keep()) ? { kind: "unsigned", why: "no_storage" } : stored;
}

/**
 * Makes the passkey of the new member, whose enrollment the administrator confirmed in this session, and the key this
 * browser has for them. What they are called is what the Core says: another tab may have confirmed another name since. The session of the administrator ends with it, and that of the enrollment takes its place.
 *
 * The new key takes the place of the one that was here for a member, as long as this browser has the session in which it
 * was begun: the Core begins this only while there is no member, and the dialog of the browser may stay open while
 * another tab enrolls one, whose key is then the one here. It would not do for a member who joins a household.
 */
export async function beginMember(): Promise<Outcome<SessionState> | NoAssertion> {
  let session: Awaited<ReturnType<typeof ownSession>> = null;
  const given = await makePasskey(
    "member",
    async () => {
      const begun = await read(routes.beginMemberPasskey, isNewPasskey);
      // After it: the session may have learned its new id in it.
      session = await ownSession();
      return begun;
    },
    (asked) => text("passkey.name.member", { name: asked.name ?? "", host: asked.rp_id }),
  );
  if (given.kind !== "made") {
    return given;
  }
  const keep = async (): Promise<Unsigned | null> => {
    const now = await ownSession();
    if (now?.owner !== "administrator" || now.id !== session?.id) {
      return { kind: "unsigned", why: "other_session" };
    }
    return (await given.keep()) ? null : { kind: "unsigned", why: "no_storage" };
  };
  const opened = await changeSession(routes.openEnrollment, given.passkey, isLoggedIn, "member", keep);
  return opened.kind === "answered" ? { ...opened, answer: opened.answer.state } : opened;
}

/** The passkey is of a member who comes back, and this browser signs another one in. None was made. */
export interface OtherMember {
  readonly kind: "other_member";
}

/**
 * Makes the passkey of a member who comes back, who is `called` so, and a key of this browser for them (Story 9.12). The Core
 * stores neither before the last step, and may be given others until then. The key is kept beside the one there is, and
 * only once the Core took it: a browser that has none of them makes both again, and never goes on with one that the Core
 * does not know.
 */
export async function makeComingBack(called: string): Promise<Outcome<Reenrollment> | NoAssertion | OtherMember | { readonly kind: "held" }> {
  if (typeof PublicKeyCredential === "undefined") {
    return { kind: "no_passkeys" };
  }
  const refused = await keepsAnything();
  if (refused !== null) {
    return refused;
  }
  const begun = await read(routes.beginReenrollmentPasskey, isReenrollmentPasskey);
  if (begun.kind !== "answered") {
    return begun;
  }
  const { asked, device: id } = begun.answer;
  const { registration, user_handle: userHandle, rp_id: host } = asked;
  const own = await ownDevices();
  if (own.kind === "unsigned") {
    return own;
  }
  if (own.devices.member !== undefined && own.devices.member.userHandle !== userHandle) {
    return { kind: "other_member" };
  }
  let passkey;
  try {
    passkey = await madeBy(asked, text("passkey.name.member", { name: called, host }), asked.held);
  } catch (error) {
    return isCalled(error, "InvalidStateError") ? { kind: "held" } : whyNone(error);
  }
  if ("kind" in passkey) {
    return passkey;
  }
  const { response } = passkey;
  const device = await newDevice(bytesFromBase64Url(registration));
  const encoded = (bytes: ArrayBuffer) => base64UrlFromBytes(new Uint8Array(bytes));
  const made: MadePasskey = {
    registration,
    client_data: encoded(response.clientDataJSON),
    attestation_object: encoded(response.attestationObject),
    device_key: device.key,
    device_proof: device.proof,
  };
  const noStorage: Unsigned = { kind: "unsigned", why: "no_storage" };
  try {
    // No other tab does the same meanwhile: the key that is kept would not be the one that the Core took last.
    return await inTurn(async () => {
      await forgetComingBack();
      const taken = await change(routes.takeReenrollmentPasskey, made, isReenrollment);
      if (taken.kind === "answered") {
        await device.keepComingBack({ id, userHandle });
      }
      return taken;
    });
  } catch {
    return noStorage;
  }
}

/**
 * The same with the enrollment token of the server, in a browser that has no session (Stories 9.2 and 9.5). The Core takes
 * the passkey only as long as this browser has the token's place, of which another tab makes no passkey beside this one. So
 * the new key takes the place of the one that was here for a member only when the Core said that the session is open, and
 * before any other tab has its turn: a dialog that is answered late overwrites nothing. That one is of an enrollment of
 * which this browser does not know that it ended well: the page takes no token where a member is known to sign in, and says
 * beforehand that another one may lose their key. When that answer is lost the key is gone, and nothing was stored: the
 * server gives another token.
 */
export async function enrollFromHost(shown: string | undefined): Promise<Outcome<SessionState> | NoAssertion | OtherName> {
  const found: { other?: OtherName } = {};
  const made = await makePasskey(
    "member",
    async () => {
      const begun = await read(routes.beginHostEnrollment, isNewPasskey);
      if (begun.kind !== "answered" || begun.answer.name === undefined || begun.answer.name === shown) {
        return begun;
      }
      found.other = { kind: "other_name", name: begun.answer.name, secondsLeft: begun.answer.seconds_left };
      return { kind: "not_given" };
    },
    (asked) => text("passkey.name.member", { name: asked.name ?? "", host: asked.rp_id }),
  );
  if (found.other !== undefined) {
    return found.other;
  }
  if (made.kind !== "made") {
    return made;
  }
  const noStorage: Unsigned = { kind: "unsigned", why: "no_storage" };
  try {
    const opened = await openSession(
      async () => {
        const answer = await change(routes.enrollFromHost, made.passkey, isLoggedIn);
        return answer.kind !== "answered" || (await made.keep()) ? answer : noStorage;
      },
      (outcome) => (outcome.kind === "answered" ? outcome.answer.session : null),
      "member",
    );
    return opened.kind === "answered" ? { ...opened, answer: opened.answer.state } : opened;
  } catch {
    // The session cannot be kept.
    return noStorage;
  }
}

/** Has the member of the session show with their passkey that it is still them: the session goes on. */
export async function proveSession(): Promise<Outcome<SessionState> | NoAssertion | OtherAccount> {
  const begun = await read(routes.proofChallenge, isLoginChallenge);
  if (begun.kind !== "answered") {
    return begun;
  }
  const given = await assertionFor(begun.answer);
  if (given.kind !== "given") {
    return given;
  }
  const other = await otherThanSession(given.assertion);
  if (other !== null) {
    return other;
  }
  const proof = { token: begun.answer.token, assertion: given.assertion };
  const proven = await change(routes.prove, proof, isSessionState);
  // Whether it was taken is what the session itself says.
  return proven.kind === "no_answer" ? read(routes.session, isSessionState) : proven;
}

/**
 * Has the member confirm what `asked` holds, which the Core then does. The hash is made here, of the bytes that came
 * with the prompt, from which `Confirm` also takes what it shows: the Core executes nothing else. `null` when `signal`
 * came before anything was sent; afterwards it stops nothing. When no answer comes, the Core is asked once what became
 * of the call: it knows one of a step-up again by its id, and does nothing twice.
 */
export async function confirmWithPasskey(
  asked: StepUpPrompt,
  signal: AbortSignal,
): Promise<Outcome<StepUpResult> | NoAssertion | OtherAccount | null> {
  const hash = await crypto.subtle.digest("SHA-256", bytesFromBase64Url(asked.request));
  const given = await assertionFor(asked, { signal });
  if (signal.aborted) {
    return null;
  }
  if (given.kind !== "given") {
    return given;
  }
  const other = await otherThanSession(given.assertion);
  if (other !== null) {
    return other;
  }
  const stepUp = {
    request_id: asked.request_id,
    request_hash: base64UrlFromBytes(new Uint8Array(hash)),
    assertion: given.assertion,
  };
  const callId = newCallId();
  const first = await change(routes.stepUp, stepUp, isStepUpResult, callId);
  if (first.kind !== "no_answer") {
    return first;
  }
  const again = await change(routes.stepUp, stepUp, isStepUpResult, callId);
  return again.kind === "answered" || (again.kind === "refused" && saysWhatBecame(again.error.code)) ? again : first;
}

/** Whether a refusal with this code is about the call, and not about the session or a request nobody remembers. */
const saysWhatBecame = (code: string): boolean =>
  code === "passkey.changed" || (code.startsWith("step_up.") && code !== "step_up.unknown");
